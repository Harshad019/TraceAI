"""Opt-in integration tests for Stage 7B auth against one disposable PG cluster.

Set LIGHTRCA_STAGE7B1_PG_TEST=true only for the dedicated Stage 7B.1 database.
Every connection proves its server/database identity before running test SQL.
No dotenv loader, normal database config, service, or Kubernetes resource is used.
"""

from __future__ import annotations

import os
import subprocess
import sys
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import psycopg
from fastapi import HTTPException, Request

from backend import main
from backend.operator_auth import (
    InvalidCredentials,
    LoginRateLimited,
    OperatorAuthConfig,
    OperatorAuthService,
    PostgresOperatorSessionStore,
    SESSION_COOKIE_NAME,
    hash_password,
    token_hash,
)


PG_HOST = "127.0.0.1"
PG_PORT = 55434
PG_DATABASE = "lighrca_stage7b1_auth_disposable"
PG_USER = "postgres"
PG_PASSWORD = "unused-test-value-with-trust-auth"
PG_DATA_DIRECTORY = r"C:\Users\Sneha\AppData\Local\LightRCA-PG-Test-Stage7B1"
PG_VERSION_PREFIX = "PostgreSQL 17.10 "
TEST_PASSWORD = "stage7b1 synthetic password only"
TEST_ORIGIN = "https://localhost:5173"
REPO_ROOT = Path(__file__).resolve().parents[1]


def _same_windows_path(actual: str) -> bool:
    return os.path.normcase(os.path.normpath(actual)) == os.path.normcase(os.path.normpath(PG_DATA_DIRECTORY))


def _assert_identity(connection) -> tuple:
    with connection.cursor() as cursor:
        cursor.execute(
            """SELECT current_database(), host(inet_server_addr()), inet_server_port(),
                      current_setting('data_directory'), version()"""
        )
        identity = cursor.fetchone()
    if not (
        identity[0] == PG_DATABASE
        and identity[1] == PG_HOST
        and identity[2] == PG_PORT
        and _same_windows_path(identity[3])
        and identity[4].startswith(PG_VERSION_PREFIX)
    ):
        connection.close()
        raise AssertionError("Refusing PostgreSQL test connection: server/database identity mismatch.")
    return identity


def _verified_connection():
    """Use only the hard-coded test endpoint; verify identity before test SQL."""
    connection = psycopg.connect(
        host=PG_HOST, port=PG_PORT, dbname=PG_DATABASE, user=PG_USER,
        password=PG_PASSWORD, connect_timeout=3,
    )
    _assert_identity(connection)
    return connection


def _child_environment(**extra) -> dict[str, str]:
    # Whitelist OS necessities and Stage 7B.1 test configuration; never inherit
    # arbitrary user environment values or read a dotenv/credential file.
    env = {}
    for key in ("SYSTEMROOT", "WINDIR", "PATH"):
        value = os.environ.get(key)
        if value:
            env[key] = value
    env.update({
        "DB_HOST": PG_HOST,
        "DB_PORT": str(PG_PORT),
        "DB_NAME": PG_DATABASE,
        "DB_USER": PG_USER,
        "DB_PASSWORD": PG_PASSWORD,
        "LIGHTRCA_OPERATOR_AUTH_ENABLED": "true",
        "LIGHTRCA_OPERATOR_PASSWORD_HASH": hash_password(TEST_PASSWORD),
        "LIGHTRCA_OPERATOR_ALLOWED_ORIGINS": TEST_ORIGIN,
        "LIGHTRCA_OPERATOR_SESSION_IDLE_SECONDS": "300",
        "LIGHTRCA_OPERATOR_SESSION_ABSOLUTE_SECONDS": "900",
    })
    env.update({key: str(value) for key, value in extra.items()})
    return env


_CHILD_CONNECT = r'''
import os, psycopg
from backend.operator_auth import OperatorAuthService, PostgresOperatorSessionStore

def connect_verified():
    conn = psycopg.connect(host=os.environ["DB_HOST"], port=int(os.environ["DB_PORT"]),
        dbname=os.environ["DB_NAME"], user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"], connect_timeout=3)
    row = conn.execute("SELECT current_database(), host(inet_server_addr()), inet_server_port(), current_setting('data_directory'), version()").fetchone()
    expected_dir = os.path.normcase(os.path.normpath(r"C:\Users\Sneha\AppData\Local\LightRCA-PG-Test-Stage7B1"))
    if not (row[0] == "lighrca_stage7b1_auth_disposable" and row[1] == "127.0.0.1"
            and row[2] == 55434 and os.path.normcase(os.path.normpath(row[3])) == expected_dir
            and row[4].startswith("PostgreSQL 17.10 ")):
        conn.close()
        raise RuntimeError("test database identity mismatch")
    return conn

service = OperatorAuthService(store=PostgresOperatorSessionStore(connect_verified))
'''


@unittest.skipUnless(
    os.environ.get("LIGHTRCA_STAGE7B1_PG_TEST") == "true",
    "requires explicit opt-in to the dedicated Stage 7B.1 disposable PostgreSQL database",
)
class OperatorAuthPostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.test_config = OperatorAuthConfig(
            enabled=True, password_hash=hash_password(TEST_PASSWORD),
            allowed_origins=(TEST_ORIGIN,), idle_seconds=300, absolute_seconds=900,
        )
        cls.store = PostgresOperatorSessionStore(_verified_connection)
        cls.service = OperatorAuthService(
            store=cls.store, config_provider=lambda: cls.test_config,
        )
        cls.created_session_hashes: set[str] = set()
        cls.created_bucket_hashes: set[str] = set()
        connection = _verified_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT table_name FROM information_schema.tables
                       WHERE table_schema = 'public' AND table_name IN
                       ('operator_sessions', 'operator_login_attempts')"""
                )
                tables = {row[0] for row in cursor.fetchall()}
                if tables != {"operator_sessions", "operator_login_attempts"}:
                    raise AssertionError("Migration 004 auth tables are missing from the verified test database.")
                cursor.execute("SELECT COUNT(*) FROM public.operator_sessions")
                sessions = cursor.fetchone()[0]
                cursor.execute("SELECT COUNT(*) FROM public.operator_login_attempts")
                attempts = cursor.fetchone()[0]
                if sessions or attempts:
                    raise AssertionError("Refusing to run: the dedicated test auth tables are not empty.")
            connection.commit()
        finally:
            connection.close()

    @classmethod
    def tearDownClass(cls):
        # Only delete exact hashes returned/created by this test run.
        connection = _verified_connection()
        try:
            with connection.cursor() as cursor:
                for session_hash in cls.created_session_hashes:
                    cursor.execute(
                        "DELETE FROM public.operator_sessions WHERE session_id_hash = %s",
                        (session_hash,),
                    )
                for bucket_hash in cls.created_bucket_hashes:
                    cursor.execute(
                        "DELETE FROM public.operator_login_attempts WHERE bucket_hash = %s",
                        (bucket_hash,),
                    )
                cursor.execute("SELECT COUNT(*) FROM public.operator_sessions")
                remaining_sessions = cursor.fetchone()[0]
                cursor.execute("SELECT COUNT(*) FROM public.operator_login_attempts")
                remaining_attempts = cursor.fetchone()[0]
                connection.commit()
                if remaining_sessions or remaining_attempts:
                    raise AssertionError("Auth integration cleanup verification found remaining test rows.")
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _bucket(self) -> str:
        return f"stage7b1-{uuid.uuid4()}"

    def _login(self, bucket: str | None = None):
        bucket = bucket or self._bucket()
        raw_session, csrf, session = self.service.login(TEST_PASSWORD, bucket_key=bucket)
        self.created_session_hashes.add(session.session_id_hash)
        self.created_bucket_hashes.add(token_hash(bucket))
        return raw_session, csrf, session, bucket

    def _expire_session(self, session_hash: str, *, absolute: bool = False) -> None:
        connection = _verified_connection()
        try:
            with connection.cursor() as cursor:
                if absolute:
                    cursor.execute(
                        """UPDATE public.operator_sessions SET
                             created_at = now() - INTERVAL '5 seconds',
                             last_seen_at = now() - INTERVAL '4 seconds',
                             idle_expires_at = now() - INTERVAL '3 seconds',
                             absolute_expires_at = now() - INTERVAL '2 seconds'
                           WHERE session_id_hash = %s""",
                        (session_hash,),
                    )
                else:
                    cursor.execute(
                        """UPDATE public.operator_sessions SET
                             created_at = now() - INTERVAL '5 seconds',
                             last_seen_at = now() - INTERVAL '3 seconds',
                             idle_expires_at = now() - INTERVAL '2 seconds'
                           WHERE session_id_hash = %s""",
                        (session_hash,),
                    )
            connection.commit()
        finally:
            connection.close()

    def _run_child(self, body: str, **extra) -> str:
        process = subprocess.run(
            [sys.executable, "-c", _CHILD_CONNECT + "\n" + body],
            cwd=REPO_ROOT, env=_child_environment(**extra),
            text=True, capture_output=True, timeout=30, check=False,
        )
        self.assertEqual(process.returncode, 0, "child backend process failed identity/auth checks")
        return process.stdout.strip()

    def test_migration_identity_and_session_id_hash_only_persistence(self):
        raw_session, csrf, session, _ = self._login()
        self.assertEqual(len(session.session_id_hash), 64)
        self.assertNotEqual(session.session_id_hash, raw_session)
        connection = _verified_connection()
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT session_id_hash, csrf_token FROM public.operator_sessions
                       WHERE session_id_hash = %s""",
                    (session.session_id_hash,),
                )
                row = cursor.fetchone()
                cursor.execute(
                    """SELECT column_name FROM information_schema.columns
                       WHERE table_schema='public' AND table_name='operator_sessions'"""
                )
                columns = {item[0] for item in cursor.fetchall()}
            self.assertEqual(row[0].strip(), token_hash(raw_session))
            self.assertEqual(row[1], csrf)
            self.assertNotIn("session_id", columns)
        finally:
            connection.close()

    def test_session_lookup_and_revocation_are_visible_in_independent_process(self):
        raw_session, _, session, _ = self._login()
        self.assertEqual(self._run_child(
            "session = service.validate_session(os.environ['STAGE7_SESSION']); print('valid' if session else 'invalid')",
            STAGE7_SESSION=raw_session,
        ), "valid")
        self.assertEqual(self._run_child(
            "session = service.validate_session(os.environ['STAGE7_SESSION']); "
            "service.logout(session) if session else None; print('revoked' if session else 'missing')",
            STAGE7_SESSION=raw_session,
        ), "revoked")
        self.assertIsNone(self.service.validate_session(raw_session))
        self.assertEqual(session.session_id_hash, token_hash(raw_session))

    def test_idle_and_absolute_expiry_are_enforced_from_postgres_rows(self):
        for expiry_column in ("idle_expires_at", "absolute_expires_at"):
            raw_session, _, session, _ = self._login()
            self._expire_session(session.session_id_hash, absolute=expiry_column == "absolute_expires_at")
            self.assertIsNone(self.service.validate_session(raw_session), expiry_column)

    def test_session_rotation_and_login_throttle_are_shared_across_processes(self):
        old_session, _, old_record, _ = self._login()
        rotated_hash = self._run_child(
            "old = os.environ['STAGE7_OLD_SESSION']; "
            "new, _, record = service.login(os.environ['LIGHTRCA_TEST_PASSWORD'], "
            "bucket_key=os.environ['STAGE7_BUCKET'], old_session_id=old); "
            "assert service.validate_session(new) is not None; "
            "assert service.validate_session(old) is None; print(record.session_id_hash)",
            STAGE7_OLD_SESSION=old_session,
            STAGE7_BUCKET=self._bucket(),
            LIGHTRCA_TEST_PASSWORD=TEST_PASSWORD,
        )
        self.created_session_hashes.add(rotated_hash)
        self.assertIsNone(self.service.validate_session(old_session))

        bucket = self._bucket()
        bucket_hash = token_hash(bucket)
        self.created_bucket_hashes.add(bucket_hash)
        for _ in range(5):
            self.store.consume_login_attempt(bucket_hash, datetime.now(timezone.utc), 900)
        result = self._run_child(
            "from backend.operator_auth import LoginRateLimited\n"
            "try: service.login(os.environ['LIGHTRCA_TEST_PASSWORD'], bucket_key=os.environ['STAGE7_BUCKET'])\n"
            "except LoginRateLimited: print('rate-limited')\n"
            "else: raise AssertionError('database throttle was not enforced')",
            STAGE7_BUCKET=bucket,
            LIGHTRCA_TEST_PASSWORD=TEST_PASSWORD,
        )
        self.assertEqual(result, "rate-limited")
        self.assertNotEqual(old_record.session_id_hash, rotated_hash)

    def test_csrf_and_protected_operation_check_use_real_session_rows(self):
        raw_session, csrf, session, _ = self._login()
        validated = self.service.validate_session(raw_session)
        self.assertTrue(self.service.verify_csrf(validated, csrf))
        self.assertFalse(self.service.verify_csrf(validated, "wrong-csrf-token"))

        request = _request_with_session(raw_session, csrf)
        with patch.object(main, "operator_auth_service", self.service):
            self.assertEqual(
                main._require_operator_session(request, permission="incident:write", csrf=True).operator_id,
                "local-operator",
            )
            with self.assertRaises(HTTPException) as csrf_failure:
                main._require_operator_session(
                    _request_with_session(raw_session, "bad-token"), permission="incident:write", csrf=True,
                )
        self.assertEqual(csrf_failure.exception.status_code, 403)

        # Expired/unknown sessions must not reach the lifecycle service at all.
        raw_expired, csrf_expired, expired_record, _ = self._login()
        self._expire_session(expired_record.session_id_hash)
        fake = _NoMutationLifecycle()
        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "true"}), \
             patch.object(main, "operator_auth_service", self.service), \
             patch.object(main, "incident_lifecycle_service", fake):
            for candidate in (raw_expired, "unknown-session-id"):
                with self.assertRaises(HTTPException) as denied:
                    main.patch_persisted_incident(
                        UUID(int=1), _request_with_session(candidate, csrf_expired),
                        {"status": "investigating", "expected_version": 1},
                        idempotency_key="stage7b1-protected-op-test",
                    )
                self.assertEqual(denied.exception.status_code, 401)
        self.assertEqual(fake.calls, 0)
        self.assertEqual(session.session_id_hash, token_hash(raw_session))

    def test_auth_disabled_read_compatibility_and_store_outage_fail_closed(self):
        disabled = OperatorAuthService(
            store=self.store, config_provider=lambda: OperatorAuthConfig(enabled=False),
        )
        with patch.object(main, "operator_auth_service", disabled), \
             patch.object(main, "build_incidents", return_value=[{"incident_id": 42}]):
            self.assertIsNone(main._require_incident_read_access(_request_with_session(None, None)))
            self.assertEqual(main.get_incidents(limit=50), [{"incident_id": 42}])

        unavailable = OperatorAuthService(
            store=PostgresOperatorSessionStore(lambda: (_ for _ in ()).throw(psycopg.OperationalError("offline"))),
            config_provider=lambda: self.test_config,
        )
        with self.assertRaises(Exception) as failure:
            unavailable.validate_session("synthetic-session-token")
        from backend.operator_auth import OperatorAuthStoreUnavailable
        self.assertIsInstance(failure.exception, OperatorAuthStoreUnavailable)


class _NoMutationLifecycle:
    calls = 0

    def transition_status(self, *_args, **_kwargs):
        self.calls += 1
        raise AssertionError("expired auth reached lifecycle write")


def _request_with_session(session_id: str | None, csrf: str | None) -> Request:
    headers = [
        (b"host", b"localhost:8000"),
        (b"origin", TEST_ORIGIN.encode("ascii")),
    ]
    if session_id:
        headers.append((b"cookie", f"{SESSION_COOKIE_NAME}={session_id}".encode("ascii")))
    if csrf:
        headers.append((b"x-csrf-token", csrf.encode("ascii")))
    return Request({
        "type": "http", "method": "PATCH", "path": "/incidents/00000000-0000-0000-0000-000000000001",
        "headers": headers, "client": ("127.0.0.1", 49152),
        "server": ("localhost", 8000), "scheme": "https", "query_string": b"",
    })


if __name__ == "__main__":
    unittest.main()
