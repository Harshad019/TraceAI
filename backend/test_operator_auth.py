import os
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID

from fastapi import HTTPException, Request, Response

from backend import main
from backend.operator_auth import (
    InvalidCredentials,
    LoginRateLimited,
    OperatorAuthConfigurationError,
    OperatorAuthConfig,
    OperatorAuthService,
    OperatorAuthStoreUnavailable,
    SESSION_COOKIE_NAME,
    hash_password,
    token_hash,
    validate_browser_origin,
    verify_password,
)


ORIGIN = "https://localhost:5173"


class MemorySessionStore:
    """Test double for the PostgreSQL store; never opens a connection."""

    def __init__(self):
        self.attempts = {}
        self.sessions = {}

    def consume_login_attempt(self, bucket_hash, now, window_seconds):
        previous = self.attempts.get(bucket_hash)
        if previous is None or now - previous[0] >= timedelta(seconds=window_seconds):
            self.attempts[bucket_hash] = (now, 1)
        else:
            self.attempts[bucket_hash] = (previous[0], previous[1] + 1)
        return self.attempts[bucket_hash][1]

    def create_session(self, *, session_id_hash, csrf_token, operator_id, permissions,
                       now, idle_expires_at, absolute_expires_at,
                       old_session_id_hash=None, login_bucket_hash=None):
        if old_session_id_hash in self.sessions:
            self.sessions[old_session_id_hash]["revoked_at"] = now
        self.sessions[session_id_hash] = {
            "operator_id": operator_id, "permissions": tuple(permissions),
            "csrf_token": csrf_token, "last_seen_at": now,
            "idle_expires_at": idle_expires_at,
            "absolute_expires_at": absolute_expires_at, "revoked_at": None,
        }
        if login_bucket_hash:
            self.attempts.pop(login_bucket_hash, None)

    def get_and_touch_session(self, session_id_hash, *, now, idle_seconds):
        row = self.sessions.get(session_id_hash)
        if row is None or row["revoked_at"] is not None:
            return None
        if now >= row["idle_expires_at"] or now >= row["absolute_expires_at"]:
            row["revoked_at"] = now
            return None
        row["last_seen_at"] = now
        row["idle_expires_at"] = min(now + timedelta(seconds=idle_seconds), row["absolute_expires_at"])
        return {key: row[key] for key in (
            "operator_id", "permissions", "csrf_token", "idle_expires_at", "absolute_expires_at"
        )}

    def revoke_session(self, session_id_hash, now):
        row = self.sessions.get(session_id_hash)
        if row is not None and row["revoked_at"] is None:
            row["revoked_at"] = now


class BrokenStore:
    def consume_login_attempt(self, *_args, **_kwargs):
        raise OperatorAuthStoreUnavailable("not exposed")


class OperatorAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password = "correct horse battery staple - local demo"
        cls.password_hash = hash_password(cls.password)

    def setUp(self):
        self.now = datetime(2026, 11, 6, 12, 0, tzinfo=timezone.utc)
        self.store = MemorySessionStore()
        self.config = OperatorAuthConfig(
            enabled=True, password_hash=self.password_hash,
            allowed_origins=(ORIGIN,), idle_seconds=300, absolute_seconds=900,
        )
        self.service = OperatorAuthService(
            store=self.store, config_provider=lambda: self.config, clock=lambda: self.now,
        )

    def test_password_verifier_uses_salted_pbkdf2_and_rejects_invalid_password(self):
        self.assertTrue(verify_password(self.password, self.password_hash))
        self.assertFalse(verify_password("wrong password", self.password_hash))
        self.assertFalse(verify_password(self.password, "sha256$not-a-valid-verifier"))
        self.assertNotIn(self.password, self.password_hash)

    def test_auth_is_disabled_by_default_and_invalid_config_fails_closed(self):
        self.assertFalse(OperatorAuthConfig.from_env({}).enabled)
        with self.assertRaises(OperatorAuthConfigurationError):
            OperatorAuthConfig.from_env({
                "LIGHTRCA_OPERATOR_AUTH_ENABLED": "true",
                "LIGHTRCA_OPERATOR_PASSWORD_HASH": self.password_hash,
                "LIGHTRCA_OPERATOR_ALLOWED_ORIGINS": "http://localhost:5173",
            })

    def test_session_status_reports_anonymous_and_disabled_login_is_503(self):
        config_disabled = OperatorAuthService(
            store=self.store, config_provider=lambda: OperatorAuthConfig(enabled=False),
        )
        request = _request("GET", "/auth/session")
        with patch.object(main, "operator_auth_service", self.service):
            self.assertEqual(main.operator_session_status(request, Response()), {"authenticated": False})
        with patch.object(main, "operator_auth_service", config_disabled):
            with self.assertRaises(HTTPException) as disabled:
                main.operator_login(
                    _request("POST", "/auth/login", headers={"origin": ORIGIN, "host": "localhost:8000"}),
                    Response(), {"password": self.password},
                )
        self.assertEqual(disabled.exception.status_code, 503)

    def test_login_stores_only_hashes_and_creates_expiring_operator_session(self):
        raw_session, csrf, session = self.service.login(self.password, bucket_key="127.0.0.1")
        self.assertEqual(session.operator_id, "local-operator")
        self.assertEqual(session.permissions, frozenset({"incident:read", "incident:write", "failure-injection:run"}))
        self.assertEqual(set(self.store.sessions), {token_hash(raw_session)})
        stored = self.store.sessions[session.session_id_hash]
        self.assertNotIn(raw_session, stored.values())
        self.assertEqual(stored["csrf_token"], csrf)
        self.assertEqual(session.absolute_expires_at - self.now, timedelta(seconds=900))

    def test_invalid_login_is_generic_and_repeated_attempts_are_rate_limited(self):
        for _ in range(5):
            with self.assertRaises(InvalidCredentials):
                self.service.login("wrong", bucket_key="127.0.0.1")
        with self.assertRaises(LoginRateLimited):
            self.service.login(self.password, bucket_key="127.0.0.1")

    def test_session_validation_slides_idle_expiry_but_never_absolute_expiry(self):
        raw_session, _, created = self.service.login(self.password, bucket_key="127.0.0.1")
        self.now += timedelta(seconds=120)
        validated = self.service.validate_session(raw_session)
        self.assertEqual(validated.operator_id, created.operator_id)
        self.assertEqual(validated.idle_expires_at, self.now + timedelta(seconds=300))
        self.now = created.absolute_expires_at
        self.assertIsNone(self.service.validate_session(raw_session))

    def test_revocation_and_logout_invalidate_existing_session(self):
        raw_session, _, session = self.service.login(self.password, bucket_key="127.0.0.1")
        self.service.logout(session)
        self.assertIsNone(self.service.validate_session(raw_session))

    def test_login_rotation_revokes_old_session_and_issues_new_random_id(self):
        old_session_id, _, _ = self.service.login(self.password, bucket_key="127.0.0.1")
        new_session_id, _, _ = self.service.login(
            self.password, bucket_key="127.0.0.1", old_session_id=old_session_id,
        )
        self.assertNotEqual(old_session_id, new_session_id)
        self.assertIsNone(self.service.validate_session(old_session_id))
        self.assertIsNotNone(self.service.validate_session(new_session_id))

    def test_csrf_token_is_bound_to_session_and_retrievable_after_page_reload(self):
        raw_a, csrf_a, session_a = self.service.login(self.password, bucket_key="127.0.0.1")
        _, csrf_b, session_b = self.service.login(self.password, bucket_key="127.0.0.1")
        self.assertTrue(self.service.verify_csrf(session_a, csrf_a))
        self.assertFalse(self.service.verify_csrf(session_a, csrf_b))
        returned_again = self.service.issue_csrf_token(session_a)
        updated = self.service.validate_session(raw_a)
        self.assertEqual(returned_again, csrf_a)
        self.assertTrue(self.service.verify_csrf(updated, csrf_a))
        self.assertNotEqual(session_a.session_id_hash, session_b.session_id_hash)

    def test_session_store_outage_fails_closed(self):
        broken = OperatorAuthService(store=BrokenStore(), config_provider=lambda: self.config, clock=lambda: self.now)
        with self.assertRaises(OperatorAuthStoreUnavailable):
            broken.login(self.password, bucket_key="127.0.0.1")

    def test_database_unavailable_login_endpoint_returns_safe_503(self):
        broken = OperatorAuthService(store=BrokenStore(), config_provider=lambda: self.config, clock=lambda: self.now)
        request = _request("POST", "/auth/login", headers={"origin": ORIGIN, "host": "localhost:8000"})
        with patch.object(main, "operator_auth_service", broken):
            with self.assertRaises(HTTPException) as failure:
                main.operator_login(request, Response(), {"password": self.password})
        self.assertEqual(failure.exception.status_code, 503)
        self.assertEqual(failure.exception.detail, "Operator authentication is unavailable.")

    def test_exact_https_origin_and_direct_request_are_required(self):
        self.assertTrue(validate_browser_origin(
            origin=ORIGIN, scheme="https", host="localhost:8000",
            forwarded=False, allowed_origins=(ORIGIN,),
        ))
        for values in (
            {"origin": "http://localhost:5173", "scheme": "http", "host": "localhost:8000", "forwarded": False},
            {"origin": "https://localhost.evil:5173", "scheme": "https", "host": "localhost:8000", "forwarded": False},
            {"origin": ORIGIN, "scheme": "https", "host": "localhost:8000", "forwarded": True},
            {"origin": ORIGIN, "scheme": "https", "host": "evil.example", "forwarded": False},
        ):
            self.assertFalse(validate_browser_origin(**values, allowed_origins=(ORIGIN,)))

    def test_login_endpoint_sets_required_host_only_secure_cookie(self):
        request = _request("POST", "/auth/login", headers={"origin": ORIGIN, "host": "localhost:8000"})
        response = Response()
        with patch.object(main, "operator_auth_service", self.service):
            result = main.operator_login(request, response, {"password": self.password})
        cookie = response.headers["set-cookie"].lower()
        self.assertTrue(result["authenticated"])
        self.assertIn(f"{SESSION_COOKIE_NAME.lower()}=", cookie)
        self.assertIn("secure", cookie)
        self.assertIn("httponly", cookie)
        self.assertIn("samesite=strict", cookie)
        self.assertIn("path=/", cookie)
        self.assertNotIn("domain=", cookie)
        self.assertEqual(response.headers["cache-control"], "no-store")

    def test_authentication_routes_are_registered(self):
        routes = {(route.path, method) for route in main.app.routes
                  for method in getattr(route, "methods", set())}
        self.assertIn(("/auth/login", "POST"), routes)
        self.assertIn(("/auth/session", "GET"), routes)
        self.assertIn(("/auth/logout", "POST"), routes)

    def test_login_endpoint_rejects_http_and_untrusted_origin(self):
        request = _request("POST", "/auth/login", scheme="http", headers={
            "origin": "http://localhost:5173", "host": "localhost:8000",
        })
        with patch.object(main, "operator_auth_service", self.service):
            with self.assertRaises(HTTPException) as rejected:
                main.operator_login(request, Response(), {"password": self.password})
        self.assertEqual(rejected.exception.status_code, 403)
        self.assertFalse(self.store.sessions)

    def test_logout_revokes_session_and_clears_cookie(self):
        raw_session, csrf, _ = self.service.login(self.password, bucket_key="127.0.0.1")
        request = _request("POST", "/auth/logout", headers={
            "origin": ORIGIN, "host": "localhost:8000", "x-csrf-token": csrf,
            "cookie": f"{SESSION_COOKIE_NAME}={raw_session}",
        })
        response = Response()
        with patch.object(main, "operator_auth_service", self.service):
            result = main.operator_logout(request, response)
        self.assertFalse(result["authenticated"])
        self.assertIn("max-age=0", response.headers["set-cookie"].lower())
        self.assertIsNone(self.service.validate_session(raw_session))

    def test_mutation_requires_session_csrf_and_uses_session_operator_actor(self):
        raw_session, csrf, _ = self.service.login(self.password, bucket_key="127.0.0.1")
        request = _request("PATCH", f"/incidents/{UUID(int=1)}", headers={
            "origin": ORIGIN, "host": "localhost:8000", "x-csrf-token": csrf,
            "cookie": f"{SESSION_COOKIE_NAME}={raw_session}",
        })
        fake_lifecycle = _MutationLifecycle()
        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "true"}), \
             patch.object(main, "operator_auth_service", self.service), \
             patch.object(main, "incident_lifecycle_service", fake_lifecycle):
            result = main.patch_persisted_incident(
                UUID(int=1), request, {"status": "investigating", "expected_version": 1},
                idempotency_key="stage7-test-idempotency",
            )
            self.assertEqual(result["status"], "investigating")
            self.assertEqual(fake_lifecycle.actor, "local-operator")

            bad_request = _request("PATCH", f"/incidents/{UUID(int=1)}", headers={
                "origin": ORIGIN, "host": "localhost:8000", "x-csrf-token": "bad",
                "cookie": f"{SESSION_COOKIE_NAME}={raw_session}",
            })
            with self.assertRaises(HTTPException) as rejected:
                main.patch_persisted_incident(
                    UUID(int=1), bad_request,
                    {"status": "investigating", "expected_version": 1},
                    idempotency_key="stage7-test-idempotency-2",
                )
            self.assertEqual(rejected.exception.status_code, 403)

    def test_missing_permission_returns_403(self):
        config = self.config
        session = SimpleNamespace(operator_id="reader", permissions=frozenset({"incident:read"}))
        request = _request("PATCH", "/incidents/not-used", headers={
            "origin": ORIGIN, "host": "localhost:8000", "cookie": f"{SESSION_COOKIE_NAME}=opaque",
        })
        with patch.object(main, "_operator_auth_config", return_value=config), \
             patch.object(main, "operator_auth_service", self.service), \
             patch.object(self.service, "validate_session", return_value=session):
            with self.assertRaises(HTTPException) as failure:
                main._require_operator_session(request, permission="incident:write", csrf=False)
        self.assertEqual(failure.exception.status_code, 403)

    def test_incident_read_access_is_unchanged_when_auth_off_and_gated_when_enabled(self):
        request = _request("GET", "/incident-history")
        disabled = OperatorAuthService(store=self.store, config_provider=lambda: OperatorAuthConfig(enabled=False))
        with patch.object(main, "operator_auth_service", disabled):
            self.assertIsNone(main._require_incident_read_access(request))

        session = SimpleNamespace(operator_id="reader", permissions=frozenset({"incident:read"}))
        request = _request("GET", "/incident-history", headers={
            "cookie": f"{SESSION_COOKIE_NAME}=opaque-session",
        })
        with patch.object(main, "operator_auth_service", self.service), \
             patch.object(self.service, "validate_session", return_value=None):
            with self.assertRaises(HTTPException) as missing:
                main._require_incident_read_access(request)
            self.assertEqual(missing.exception.status_code, 401)
        with patch.object(main, "operator_auth_service", self.service), \
             patch.object(self.service, "validate_session", return_value=session):
            self.assertEqual(main._require_incident_read_access(request), session)

    def test_failure_injection_mutation_requires_operator_session_as_well_as_local_checks(self):
        request = _request("POST", "/failure-injection/start", scheme="http", headers={
            "origin": "http://localhost:5173", "host": "localhost:8000",
        })
        with patch.object(main, "_operator_auth_config", return_value=self.config), \
             patch.object(main.failure_injection_manager, "start") as runner:
            with self.assertRaises(HTTPException) as failure:
                main.start_failure_injection(
                    request, {"scenario": "ProductCatalog", "duration_seconds": 90,
                              "confirmation_token": "not-used"},
                )
        self.assertEqual(failure.exception.status_code, 403)
        runner.assert_not_called()


class _MutationLifecycle:
    actor = None

    def transition_status(self, _incident_id, status, **kwargs):
        self.actor = kwargs["actor"]
        return {"status": status}


def _request(method, path, *, scheme="https", headers=None):
    headers = headers or {}
    encoded = [(key.lower().encode("ascii"), value.encode("ascii")) for key, value in headers.items()]
    return Request({
        "type": "http", "method": method, "path": path,
        "headers": encoded, "client": ("127.0.0.1", 49152),
        "server": ("localhost", 8000), "scheme": scheme, "query_string": b"",
    })


if __name__ == "__main__":
    unittest.main()
