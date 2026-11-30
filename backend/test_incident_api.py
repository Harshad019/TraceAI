import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID

from fastapi import HTTPException, Request
from fastapi.encoders import jsonable_encoder

try:
    from fastapi.testclient import TestClient
except RuntimeError as error:
    # Keep non-HTTP route-handler regressions collectable in the project venv,
    # where neither httpx nor httpx2 is installed.
    TestClient = None
    TESTCLIENT_IMPORT_ERROR = str(error)
else:
    TESTCLIENT_IMPORT_ERROR = ""

from backend import main
from backend.operator_auth import OperatorAuthConfig


INCIDENT_ID = UUID("41d92e45-568d-41cf-94e1-8fe06d8ef239")


class _FakeLifecycle:
    def __init__(self):
        self.calls = []
        self.incident = {"incident_id": INCIDENT_ID, "status": "detected", "version": 1}
        self.listing = {"items": [self.incident], "next_cursor": None}

    def verify_schema(self):
        self.calls.append(("verify_schema",))
        return {"ready": True}

    def reconcile_candidates(self, candidates):
        self.calls.append(("reconcile", candidates))
        return {"persisted": len(candidates), "skipped": False}

    def list_incidents(self, **kwargs):
        self.calls.append(("list", kwargs))
        return self.listing

    def get_incident(self, incident_id):
        self.calls.append(("get", incident_id))
        return self.incident if incident_id == INCIDENT_ID else None

    def get_history(self, incident_id):
        self.calls.append(("history", incident_id))
        return [{"event_type": "detected"}]

    def get_evidence(self, incident_id):
        self.calls.append(("evidence", incident_id))
        return [{"evidence_key": "telemetry_log:1"}]

    def transition_status(self, incident_id, status, **kwargs):
        self.calls.append(("transition", incident_id, status, kwargs))
        self.incident = {**self.incident, "status": status, "version": self.incident["version"] + 1}
        return self.incident

    def list_failure_injection_runs(self, incident_id):
        self.calls.append(("runs", incident_id))
        return []

    def link_failure_injection_run(self, incident_id, run_id, **kwargs):
        self.calls.append(("link", incident_id, run_id, kwargs))
        return {"run_id": run_id, "causation_claim": False}


class IncidentApiTests(unittest.TestCase):
    def setUp(self):
        self.fake = _FakeLifecycle()
        self.service_patch = patch.object(main, "incident_lifecycle_service", self.fake)
        self.service_patch.start()
        self.addCleanup(self.service_patch.stop)
        # Do not enter the TestClient context manager: that would start the
        # persistence scheduler when a test temporarily enables the flag.
        self.client = TestClient(main.app) if TestClient is not None else None
        if self.client is not None:
            self.addCleanup(self.client.close)

    @unittest.skipIf(TestClient is None, f"FastAPI HTTP client unavailable: {TESTCLIENT_IMPORT_ERROR}")
    def test_http_disabled_live_list_and_integer_candidate_routes(self):
        candidate = {
            "incident_id": 17, "severity": "warning", "status": "active",
            "affected_service": "frontend", "root_cause": "catalog hypothesis",
            "confidence": 0.7, "started_at": "2026-11-06T10:00:00Z",
            "latest_event_at": "2026-11-06T10:01:00Z", "recovery_state": "not_verified",
            "failure_type": "http_failure", "suspected_service": "productcatalogservice",
            "causal_chain": ["frontend request failed"], "explanation": "hypothesis",
            "recommended_action": "inspect catalog", "metrics": [{"label": "CPU"}],
            "timeline": [{"event": "HTTP 500"}], "evidence": [{"type": "log", "log_id": 4}],
        }
        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "false"}), \
             patch.object(main, "build_incidents", return_value=[candidate]) as builder:
            response = self.client.get("/incidents")
            history = self.client.get("/incident-history")
            detail = self.client.get("/incidents/17")
            rca = self.client.get("/incidents/17/rca")
            evidence = self.client.get("/incidents/17/evidence")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), [candidate])
        self.assertIs(type(response.json()[0]["incident_id"]), int)
        self.assertEqual(history.status_code, 503)
        self.assertEqual(history.json(), {"detail": "Persistent incident lifecycle is disabled."})
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json(), candidate)
        self.assertEqual(rca.status_code, 200)
        self.assertEqual(rca.json()["root_cause"], candidate["root_cause"])
        self.assertEqual(rca.json()["metrics"], candidate["metrics"])
        self.assertEqual(rca.json()["timeline"], candidate["timeline"])
        self.assertEqual(evidence.status_code, 200)
        self.assertEqual(evidence.json(), {"evidence": candidate["evidence"]})
        builder.assert_called()
        self.assertEqual(self.fake.calls, [])

    @unittest.skipIf(TestClient is None, f"FastAPI HTTP client unavailable: {TESTCLIENT_IMPORT_ERROR}")
    def test_http_enabled_history_list_filters_cursor_and_uuid_serialization(self):
        older = {"incident_id": UUID("11d92e45-568d-41cf-94e1-8fe06d8ef239"),
                 "status": "investigating", "last_updated_at": "2026-11-06T10:00:00Z"}
        newer = {"incident_id": INCIDENT_ID, "status": "detected",
                 "last_updated_at": "2026-11-06T10:02:00Z"}
        self.fake.listing = {"items": [newer, older], "next_cursor": "next-page"}
        live = [{"incident_id": 18, "affected_service": "cartservice", "evidence": []}]
        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "true"}), \
             patch.object(main, "build_incidents", return_value=live) as builder:
            candidate_response = self.client.get("/incidents")
            history_response = self.client.get(
                "/incident-history?status=active&service=frontend&namespace=default"
                "&since=2026-11-06T09%3A00%3A00Z&limit=2&cursor=cursor-token"
            )
        self.assertEqual(candidate_response.status_code, 200)
        self.assertEqual(candidate_response.json(), live)
        self.assertIs(type(candidate_response.json()[0]["incident_id"]), int)
        builder.assert_called_once_with()
        self.assertEqual(history_response.status_code, 200)
        payload = history_response.json()
        self.assertEqual(payload, {
            "items": [
                {"incident_id": str(INCIDENT_ID), "status": "detected", "last_updated_at": "2026-11-06T10:02:00Z"},
                {"incident_id": str(older["incident_id"]), "status": "investigating", "last_updated_at": "2026-11-06T10:00:00Z"},
            ],
            "next_cursor": "next-page",
        })
        self.assertEqual(self.fake.calls, [("list", {
            "status": "active", "service": "frontend", "namespace": "default",
            "since": "2026-11-06T09:00:00Z", "limit": 2,
            "cursor_token": "cursor-token",
        })])

    @unittest.skipIf(TestClient is None, f"FastAPI HTTP client unavailable: {TESTCLIENT_IMPORT_ERROR}")
    def test_http_uuid_integer_route_matching_and_mutation_authorization(self):
        candidate = {"incident_id": 17, "root_cause": "integer candidate"}
        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "true",
                                     "LIGHTRCA_OPERATOR_AUTH_ENABLED": "false"}), \
             patch.object(main, "build_incidents", return_value=[candidate]):
            integer = self.client.get("/incidents/17")
            uuid_detail = self.client.get(f"/incidents/{INCIDENT_ID}")
            uuid_history = self.client.get(f"/incidents/{INCIDENT_ID}/history")
            uuid_evidence = self.client.get(f"/incidents/{INCIDENT_ID}/evidence")
            uuid_as_integer = self.client.get(f"/incidents/{INCIDENT_ID}/rca")
            integer_as_uuid = self.client.get("/incidents/not-a-uuid")
            unauthorized = self.client.patch(
                f"/incidents/{INCIDENT_ID}",
                json={"status": "investigating", "expected_version": 1},
                headers={"Idempotency-Key": "unauthorized-key-123"},
            )
            authorized = self.client.patch(
                f"/incidents/{INCIDENT_ID}",
                json={"status": "investigating", "expected_version": 1},
                headers={
                    "Authorization": f"Bearer {'t' * 48}",
                    "Idempotency-Key": "authorized-key-123",
                },
            )

        self.assertEqual(integer.status_code, 200)
        self.assertEqual(integer.json(), candidate)
        self.assertEqual(uuid_detail.status_code, 200)
        self.assertEqual(uuid_detail.json()["incident_id"], str(INCIDENT_ID))
        self.assertEqual(uuid_history.status_code, 200)
        self.assertEqual(uuid_history.json(), {"events": [{"event_type": "detected"}]})
        self.assertEqual(uuid_evidence.status_code, 200)
        self.assertEqual(uuid_evidence.json(), {"evidence": [{"evidence_key": "telemetry_log:1"}]})
        self.assertEqual(uuid_as_integer.status_code, 404)
        self.assertEqual(integer_as_uuid.status_code, 404)
        self.assertEqual(unauthorized.status_code, 503)
        self.assertEqual(authorized.status_code, 503)
        self.assertEqual(self.fake.calls, [("get", INCIDENT_ID), ("history", INCIDENT_ID), ("evidence", INCIDENT_ID)])

    def test_candidate_api_remains_live_and_read_only_when_persistence_disabled(self):
        expected = [{"incident_id": 17, "affected_service": "frontend", "evidence": []}]
        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "false"}), \
             patch.object(main, "build_incidents", return_value=expected) as builder:
            self.assertEqual(main.get_incidents(limit=50), expected)
            builder.assert_called_once_with()
        self.assertEqual(self.fake.calls, [])

    def test_candidate_api_keeps_integer_response_when_persistence_is_enabled(self):
        expected = [{"incident_id": 17, "affected_service": "frontend", "evidence": []}]
        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "true"}), \
             patch.object(main, "build_incidents", return_value=expected) as builder:
            self.assertEqual(main.get_incidents(limit=50), expected)
            builder.assert_called_once_with()
        self.assertEqual(self.fake.calls, [])

    def test_route_contract_separates_live_integer_candidates_and_persisted_uuid_history(self):
        live = [{"incident_id": 17, "affected_service": "frontend", "evidence": []}]
        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "true"}), \
             patch.object(main, "build_incidents", return_value=live):
            response = main.get_incidents(limit=50)
        self.assertEqual(response, live)
        self.assertIs(type(response[0]["incident_id"]), int)

        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "true"}):
            history_response = main.get_incident_history(status="active", limit=25)
        self.assertEqual(jsonable_encoder(history_response), {
            "items": [{"incident_id": str(INCIDENT_ID), "status": "detected", "version": 1}],
            "next_cursor": None,
        })
        self.assertEqual(self.fake.calls[-1], ("list", {
            "status": "active", "service": None, "namespace": None,
            "since": None, "limit": 25, "cursor_token": None,
        }))

    def test_history_disabled_is_503_and_never_falls_back_to_candidates(self):
        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "false"}), \
             patch.object(main, "build_incidents") as builder:
            with self.assertRaises(HTTPException) as failure:
                main.get_incident_history()
        self.assertEqual(failure.exception.status_code, 503)
        self.assertEqual(failure.exception.detail, "Persistent incident lifecycle is disabled.")
        builder.assert_not_called()
        self.assertEqual(self.fake.calls, [])

    def test_uuid_detail_history_evidence_and_integer_detail_keep_distinct_contracts(self):
        candidate = {"incident_id": 17, "root_cause": "catalog hypothesis"}
        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "true"}), \
             patch.object(main, "build_incidents", return_value=[candidate]):
            candidate_response = main.get_incident(17)
            uuid_response = main.get_persisted_incident(INCIDENT_ID)
            history_response = main.get_persisted_incident_history(INCIDENT_ID)
            evidence_response = main.get_persisted_incident_evidence(INCIDENT_ID)
        self.assertEqual(candidate_response, candidate)
        self.assertEqual(jsonable_encoder(uuid_response)["incident_id"], str(INCIDENT_ID))
        self.assertEqual(history_response, {"events": [{"event_type": "detected"}]})
        self.assertEqual(evidence_response, {"evidence": [{"evidence_key": "telemetry_log:1"}]})

    def test_mutation_authentication_rejects_missing_session(self):
        request = _test_request("PATCH", f"/incidents/{INCIDENT_ID}")
        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "true"}), \
             patch.object(main, "_operator_auth_config", return_value=OperatorAuthConfig(
                 enabled=True, password_hash="unused", allowed_origins=("https://localhost:5173",),
             )):
            with self.assertRaises(HTTPException) as failure:
                main.patch_persisted_incident(
                    INCIDENT_ID, request,
                    {"status": "investigating", "expected_version": 1},
                    idempotency_key="k" * 20,
                )
        self.assertEqual(failure.exception.status_code, 401)
        self.assertEqual(failure.exception.detail, "An authenticated operator session is required.")
        self.assertEqual(self.fake.calls, [])

    def test_persisted_list_filters_and_uuid_details_use_lifecycle_service(self):
        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "true"}):
            listing = main.get_incident_history(status=None, service=None, namespace=None,
                                                since=None, limit=50, cursor=None)
            detail = main.get_persisted_incident(INCIDENT_ID)
            history = main.get_persisted_incident_history(INCIDENT_ID)
            evidence = main.get_persisted_incident_evidence(INCIDENT_ID)
        self.assertEqual(listing["items"][0]["incident_id"], INCIDENT_ID)
        self.assertEqual(self.fake.calls[0][1]["status"], "active")
        self.assertEqual(detail["incident_id"], INCIDENT_ID)
        self.assertEqual(history["events"][0]["event_type"], "detected")
        self.assertEqual(evidence["evidence"][0]["evidence_key"], "telemetry_log:1")

    def test_persisted_history_list_preserves_filters_and_pagination_contract(self):
        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "true"}):
            result = main.get_incident_history(
                status="resolved", service="frontend", namespace="default",
                since="2026-11-01T00:00:00Z", limit=25, cursor="page-token",
            )
        self.assertEqual(result["items"][0]["incident_id"], INCIDENT_ID)
        self.assertEqual(self.fake.calls[0], ("list", {
            "status": "resolved", "service": "frontend", "namespace": "default",
            "since": "2026-11-01T00:00:00Z", "limit": 25,
            "cursor_token": "page-token",
        }))

    def test_uuid_and_integer_routes_are_unambiguous(self):
        paths = {route.path for route in main.app.routes}
        self.assertIn("/incidents", paths)
        self.assertIn("/incident-history", paths)
        self.assertIn("/incidents/{incident_id:int}", paths)
        self.assertIn("/incidents/{incident_id:int}/rca", paths)
        self.assertIn("/incidents/{incident_uuid:uuid}", paths)
        self.assertIn("/incidents/{incident_uuid:uuid}/history", paths)

    def test_mutations_reject_missing_session_and_ignore_legacy_bearer(self):
        request = _test_request("PATCH", f"/incidents/{INCIDENT_ID}")
        association_request = _test_request("POST", f"/incidents/{INCIDENT_ID}/failure-injection-runs",
                                            headers={"authorization": "Bearer legacy-capability"})
        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "true"}), \
             patch.object(main, "_operator_auth_config", return_value=OperatorAuthConfig(
                 enabled=True, password_hash="unused", allowed_origins=("https://localhost:5173",),
             )):
            with self.assertRaises(HTTPException) as missing:
                main.patch_persisted_incident(
                    INCIDENT_ID, request, {"status": "investigating", "expected_version": 1},
                    idempotency_key="k" * 20,
                )
            self.assertEqual(missing.exception.status_code, 401)
            with self.assertRaises(HTTPException) as invalid:
                main.post_incident_failure_run(
                    INCIDENT_ID, association_request,
                    {"run_id": "abc", "link_kind": "operator_association", "rationale": "reviewed"},
                    idempotency_key="k" * 20,
                )
            self.assertEqual(invalid.exception.status_code, 401)
        self.assertEqual(self.fake.calls, [])

    def test_authorized_mutations_require_idempotency_and_forward_operator_actor(self):
        operator = SimpleNamespace(operator_id="test-operator")
        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "true"}), \
             patch.object(main, "_require_operator_session", return_value=operator):
            result = main.patch_persisted_incident(
                INCIDENT_ID, _test_request("PATCH", f"/incidents/{INCIDENT_ID}"),
                {"status": "investigating", "expected_version": 1},
                idempotency_key="i" * 20,
            )
            linked = main.post_incident_failure_run(
                INCIDENT_ID, _test_request("POST", f"/incidents/{INCIDENT_ID}/failure-injection-runs"),
                {"run_id": "run-1", "link_kind": "operator_association", "rationale": "reviewed"},
                idempotency_key="j" * 20,
            )
        self.assertEqual(result["status"], "investigating")
        self.assertFalse(linked["causation_claim"])
        self.assertEqual(self.fake.calls[0][3]["actor"], "test-operator")
        self.assertEqual(self.fake.calls[1][3]["linked_by"], "test-operator")

    def test_persistence_failures_are_reported_as_service_unavailable(self):
        with patch.dict(os.environ, {"LIGHTRCA_ENABLE_INCIDENT_PERSISTENCE": "true"}), \
             patch.object(self.fake, "list_incidents", side_effect=RuntimeError("db down")):
            with self.assertRaises(HTTPException) as failure:
                main.get_incident_history(status=None, service=None, namespace=None,
                                          since=None, limit=50, cursor=None)
        self.assertEqual(failure.exception.status_code, 503)
        self.assertEqual(failure.exception.detail, "Incident persistence is unavailable.")

    def test_explicit_reconciliation_checks_schema_and_persists_candidates(self):
        expected = [{"affected_service": "frontend"}]
        with patch.object(self.fake, "verify_schema", return_value={"ready": True}) as schema, \
             patch.object(main, "build_incidents", return_value=expected) as builder, \
             patch.object(self.fake, "reconcile_candidates", return_value={"persisted": 1, "skipped": False}) as persist:
            result = main._reconcile_incident_candidates()
        schema.assert_called_once_with()
        builder.assert_called_once_with()
        persist.assert_called_once_with(expected)
        self.assertEqual(result["persisted"], 1)

    def test_schema_blocker_prevents_candidate_persistence(self):
        with patch.object(self.fake, "verify_schema", side_effect=RuntimeError("missing migration")), \
             patch.object(main, "build_incidents") as builder, \
             patch.object(self.fake, "reconcile_candidates") as persist:
            with self.assertRaisesRegex(RuntimeError, "missing migration"):
                main._reconcile_incident_candidates()
        builder.assert_not_called()
        persist.assert_not_called()

    def test_reconciliation_lifespan_is_registered_and_persistence_defaults_disabled(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(main._incident_persistence_enabled())
            self.assertIs(main.app.router.lifespan_context, main._app_lifespan)

    def test_database_unavailable_scheduler_records_sanitized_blocker(self):
        main.app.state.incident_persistence_status = {"enabled": True, "status": "starting"}
        main._mark_incident_persistence_failure(
            RuntimeError("database secret details must not escape")
        )
        self.assertEqual(main.app.state.incident_persistence_status["status"], "unavailable")
        self.assertEqual(main.app.state.incident_persistence_status["last_error"], "RuntimeError")
        self.assertNotIn("secret", str(main.app.state.incident_persistence_status))


def _test_request(method, path, headers=None):
    encoded = [(key.lower().encode("ascii"), value.encode("ascii")) for key, value in (headers or {}).items()]
    return Request({
        "type": "http", "method": method, "path": path,
        "headers": encoded, "client": ("127.0.0.1", 49152),
        "server": ("localhost", 8000), "scheme": "https", "query_string": b"",
    })


if __name__ == "__main__":
    unittest.main()
