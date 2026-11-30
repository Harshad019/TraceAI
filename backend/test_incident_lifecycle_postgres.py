"""Real PostgreSQL lifecycle integration tests for the isolated Stage 4 DB.

Run only with LIGHTRCA_RUN_POSTGRES_INTEGRATION=1. Connections are deliberately
fixed to the approved loopback database and each connection asserts identity
before the test or service can issue another statement.
"""

from __future__ import annotations

import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import psycopg
import pytest
from psycopg.errors import ForeignKeyViolation, RaiseException

from backend.incident_lifecycle import (
    IncidentConflict,
    IncidentLifecycleService,
    InvalidTransition,
)


DB_NAME = "lightrca_stage4_disposable"
DB_HOST = "127.0.0.1"
DB_PORT = 55432
DATA_DIRECTORY = "C:/Users/Sneha/AppData/Local/LightRCA-PG-Test"
RUN_TESTS = __import__("os").environ.get("LIGHTRCA_RUN_POSTGRES_INTEGRATION") == "1"
pytestmark = pytest.mark.skipif(
    not RUN_TESTS,
    reason="requires explicit opt-in for the isolated PostgreSQL 17.10 test database",
)


def _connect_test_database():
    """Open a real psycopg connection and reject any unintended target."""
    connection = psycopg.connect(
        host=DB_HOST,
        port=DB_PORT,
        dbname=DB_NAME,
        user="postgres",
        connect_timeout=4,
    )
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """SELECT current_database(), host(inet_server_addr()),
                          inet_server_port(), current_setting('data_directory'),
                          version()"""
            )
            database, address, port, data_dir, version = cursor.fetchone()
        if (
            database != DB_NAME
            or address != DB_HOST
            or port != DB_PORT
            or data_dir.replace("\\", "/") != DATA_DIRECTORY
            or not version.startswith("PostgreSQL 17.10 ")
        ):
            raise RuntimeError("Refusing PostgreSQL integration test on an unexpected server.")
        return connection
    except Exception:
        connection.close()
        raise


class TestPostgresLifecycle:
    def setup_method(self):
        self.namespace = "stage4-" + uuid.uuid4().hex
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.run_lookup = lambda run_id: {"run_id": run_id} if run_id == "test-run-1" else None
        self.service = self._new_service()
        assert self.service.verify_schema()["ready"] is True

    def teardown_method(self):
        # The migration intentionally forbids evidence DELETE. Disable only its
        # user trigger inside one transaction while removing this test's unique
        # namespace, then re-enable it before committing. Rollback restores the
        # trigger automatically if any cleanup statement fails.
        connection = _connect_test_database()
        try:
            with connection.cursor() as cursor:
                cursor.execute("ALTER TABLE public.incident_evidence DISABLE TRIGGER trg_incident_evidence_immutable")
                cursor.execute(
                    """DELETE FROM public.incident_failure_injection_runs
                       WHERE incident_id IN (SELECT incident_id FROM public.incidents WHERE namespace=%s)""",
                    (self.namespace,),
                )
                cursor.execute(
                    "DELETE FROM public.incident_events WHERE incident_id IN (SELECT incident_id FROM public.incidents WHERE namespace=%s)",
                    (self.namespace,),
                )
                cursor.execute(
                    "DELETE FROM public.incident_evidence WHERE incident_id IN (SELECT incident_id FROM public.incidents WHERE namespace=%s)",
                    (self.namespace,),
                )
                cursor.execute("DELETE FROM public.incidents WHERE namespace=%s", (self.namespace,))
                cursor.execute("ALTER TABLE public.incident_evidence ENABLE TRIGGER trg_incident_evidence_immutable")
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _new_service(self):
        return IncidentLifecycleService(
            connection_factory=_connect_test_database,
            clock=lambda: self.now,
            run_lookup=self.run_lookup,
        )

    def _candidate(self, *, event_time=None, log_id=1001, message="HTTP 503 unavailable"):
        event_time = event_time or self.now - timedelta(seconds=5)
        timestamp = event_time.isoformat()
        return {
            "incident_id": 47,
            "affected_service": "frontend",
            "affected_component": "checkoutservice",
            "namespace": self.namespace,
            "started_at": timestamp,
            "latest_event_at": timestamp,
            "failure_type": "dependency_unavailable",
            "detection_source": "telemetry_rules",
            "root_cause": "Possible dependency failure",
            "confidence": 0.63,
            "trust_score": 81,
            "trust_status": "sufficient",
            "evidence": [{
                "type": "log",
                "log_id": log_id,
                "timestamp": timestamp,
                "service": "frontend",
                "namespace": self.namespace,
                "pod_name": "frontend-stage4",
                "severity": "error",
                "message": message,
                "support_reason": "Matched technical signature: http 503",
            }],
            "metrics": [],
        }

    def _rows(self, sql, params=()):
        connection = _connect_test_database()
        try:
            with connection.cursor() as cursor:
                cursor.execute(sql, params)
                return cursor.fetchall()
        finally:
            connection.rollback()
            connection.close()

    def test_real_create_uuid_dedup_jsonb_evidence_and_content_hash(self):
        candidate = self._candidate()
        created = self.service.reconcile_candidates([candidate])["incidents"][0]
        repeated = self.service.reconcile_candidates([candidate])["incidents"][0]

        assert isinstance(created["incident_id"], uuid.UUID)
        assert repeated["incident_id"] == created["incident_id"]
        assert created["created"] is True
        assert repeated["created"] is False
        assert repeated["new_evidence_count"] == 0
        evidence = self.service.get_evidence(created["incident_id"])
        assert len(evidence) == 1
        assert isinstance(evidence[0]["snapshot"], dict)
        assert evidence[0]["snapshot"]["message"] == candidate["evidence"][0]["message"]
        assert len(evidence[0]["content_hash"]) == 64
        events = self.service.get_history(created["incident_id"])
        assert [event["event_type"] for event in events].count("detected") == 1
        assert [event["event_type"] for event in events].count("evidence_added") == 1

    def test_postgres_enforces_evidence_immutability(self):
        incident = self.service.reconcile_candidates([self._candidate()])["incidents"][0]
        evidence_id = self.service.get_evidence(incident["incident_id"])[0]["evidence_id"]
        connection = _connect_test_database()
        try:
            with connection.cursor() as cursor:
                with pytest.raises(RaiseException, match="incident_evidence rows are immutable"):
                    cursor.execute(
                        "UPDATE public.incident_evidence SET snapshot='{}'::jsonb WHERE evidence_id=%s",
                        (evidence_id,),
                    )
            connection.rollback()
        finally:
            connection.close()
        assert self.service.get_evidence(incident["incident_id"])[0]["snapshot"]["message"] == "HTTP 503 unavailable"

    def test_real_event_idempotency_and_optimistic_version(self):
        incident = self.service.reconcile_candidates([self._candidate()])["incidents"][0]
        incident_id = incident["incident_id"]
        first = self.service.transition_status(
            incident_id, "investigating", expected_version=1, actor="integration-test",
            idempotency_key="stage4-transition-idem-001",
        )
        retry = self.service.transition_status(
            incident_id, "investigating", expected_version=1, actor="integration-test",
            idempotency_key="stage4-transition-idem-001",
        )
        assert first["version"] == retry["version"] == 2
        history = self.service.get_history(incident_id)
        assert sum(event["event_type"] == "status_changed" for event in history) == 1
        with pytest.raises(IncidentConflict, match="version is stale"):
            self.service.transition_status(
                incident_id, "resolved", expected_version=1, actor="integration-test",
                idempotency_key="stage4-transition-stale-0001", resolution_kind="manual",
                resolution_reason="stale version must not write",
            )
        with pytest.raises(InvalidTransition):
            self.service.transition_status(
                incident_id, "detected", expected_version=2, actor="integration-test",
                idempotency_key="stage4-transition-invalid-01",
            )

    def test_concurrent_optimistic_updates_allow_only_one_version_winner(self):
        incident = self.service.reconcile_candidates([self._candidate()])["incidents"][0]
        barrier = threading.Barrier(2)

        def transition(index):
            service = self._new_service()
            barrier.wait(timeout=5)
            try:
                row = service.transition_status(
                    incident["incident_id"], "investigating", expected_version=1,
                    actor=f"integration-worker-{index}",
                    idempotency_key=f"stage4-race-version-{index:02d}",
                )
                return ("updated", row["version"])
            except IncidentConflict:
                return ("conflict", None)

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(transition, (1, 2)))
        assert sorted(result[0] for result in results) == ["conflict", "updated"]
        final = self.service.get_incident(incident["incident_id"])
        assert final["status"] == "investigating"
        assert final["version"] == 2
        assert sum(event["event_type"] == "status_changed" for event in self.service.get_history(incident["incident_id"])) == 1

    def test_manual_resolution_with_unverified_recovery_requires_actor_and_reason(self):
        incident = self.service.reconcile_candidates([self._candidate()])["incidents"][0]
        resolved = self.service.transition_status(
            incident["incident_id"], "resolved", expected_version=1,
            actor="guide-operator", idempotency_key="stage4-manual-resolution-01",
            resolution_kind="manual", resolution_reason="Operator confirmed experiment cleanup.",
        )
        assert resolved["status"] == "resolved"
        assert resolved["recovery_status"] == "not_verified"
        assert resolved["resolution_kind"] == "manual"
        assert resolved["resolved_by"] == "guide-operator"

    def test_recurrence_reopens_within_horizon_and_creates_new_uuid_after_horizon(self):
        initial = self.service.reconcile_candidates([self._candidate()])["incidents"][0]
        incident_id = initial["incident_id"]
        resolved = self.service.transition_status(
            incident_id, "resolved", expected_version=1, actor="guide-operator",
            idempotency_key="stage4-resolve-for-recur-01", resolution_kind="manual",
            resolution_reason="Closed for recurrence test.",
        )
        resolved_at = resolved["resolved_at"]
        self.now = resolved_at + timedelta(minutes=30)
        reopened = self.service.reconcile_candidates([self._candidate(
            event_time=self.now - timedelta(seconds=1), log_id=1002,
        )])["incidents"][0]
        assert reopened["incident_id"] == incident_id
        assert reopened["status"] == "investigating"
        self.service.transition_status(
            incident_id, "resolved", expected_version=reopened["version"],
            actor="guide-operator", idempotency_key="stage4-resolve-again-0001",
            resolution_kind="manual", resolution_reason="Closed again for horizon test.",
        )
        self.now += timedelta(minutes=31)
        beyond = self.service.reconcile_candidates([self._candidate(
            event_time=self.now - timedelta(seconds=1), log_id=1003,
        )])["incidents"][0]
        assert beyond["incident_id"] != incident_id
        assert beyond["created"] is True

    def test_concurrent_upserts_from_independent_connections_keep_one_active_incident(self):
        candidate = self._candidate()
        barrier = threading.Barrier(2)

        def reconcile():
            service = self._new_service()
            barrier.wait(timeout=5)
            return service.reconcile_candidates([candidate])

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda _index: reconcile(), range(2)))
        rows = self._rows(
            "SELECT incident_id FROM public.incidents WHERE namespace=%s AND status IN ('detected','investigating')",
            (self.namespace,),
        )
        assert len(rows) == 1
        assert any(result["acquired"] for result in results)
        assert all(result["skipped"] or result["persisted"] == 1 for result in results)

    def test_advisory_lock_skips_second_connection_and_releases_after_commit(self):
        holder = _connect_test_database()
        try:
            with holder.cursor() as cursor:
                cursor.execute("SELECT pg_try_advisory_xact_lock(%s)", (0x4C524341,))
                assert cursor.fetchone()[0] is True
            blocked = self.service.reconcile_candidates([self._candidate()])
            assert blocked["acquired"] is False
            assert blocked["skipped"] is True
            holder.rollback()
        finally:
            holder.close()
        after_release = self.service.reconcile_candidates([self._candidate()])
        assert after_release["acquired"] is True
        assert after_release["persisted"] == 1

    def test_run_association_is_idempotent_and_does_not_claim_causation(self):
        incident = self.service.reconcile_candidates([self._candidate()])["incidents"][0]
        first = self.service.link_failure_injection_run(
            incident["incident_id"], "test-run-1", link_kind="operator_association",
            linked_by="guide-operator", rationale="Manually reviewed related run.",
        )
        repeated = self.service.link_failure_injection_run(
            incident["incident_id"], "test-run-1", link_kind="operator_association",
            linked_by="guide-operator", rationale="Manually reviewed related run.",
        )
        assert first["created"] is True
        assert repeated["created"] is False
        assert first["causation_claim"] is False
        assert len(self.service.list_failure_injection_runs(incident["incident_id"])) == 1

    def test_transaction_rolls_back_after_real_database_trigger_failure(self):
        suffix = uuid.uuid4().hex
        function_name = f"stage4_fail_evidence_{suffix}"
        trigger_name = f"stage4_fail_evidence_trg_{suffix}"
        connection = _connect_test_database()
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"""CREATE FUNCTION public.{function_name}() RETURNS trigger
                        LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'stage4 forced insert failure'; END $$"""
                )
                cursor.execute(
                    f"CREATE TRIGGER {trigger_name} BEFORE INSERT ON public.incident_evidence FOR EACH ROW EXECUTE FUNCTION public.{function_name}()"
                )
            connection.commit()
        finally:
            connection.close()
        try:
            with pytest.raises(RaiseException, match="stage4 forced insert failure"):
                self.service.reconcile_candidates([self._candidate()])
            assert self._rows("SELECT incident_id FROM public.incidents WHERE namespace=%s", (self.namespace,)) == []
            assert self._rows("SELECT event_id FROM public.incident_events e JOIN public.incidents i USING (incident_id) WHERE i.namespace=%s", (self.namespace,)) == []
        finally:
            cleanup = _connect_test_database()
            try:
                with cleanup.cursor() as cursor:
                    cursor.execute(f"DROP TRIGGER IF EXISTS {trigger_name} ON public.incident_evidence")
                    cursor.execute(f"DROP FUNCTION IF EXISTS public.{function_name}()")
                cleanup.commit()
            except Exception:
                cleanup.rollback()
                raise
            finally:
                cleanup.close()

    def test_foreign_key_restrict_prevents_incident_delete_with_evidence(self):
        incident = self.service.reconcile_candidates([self._candidate()])["incidents"][0]
        connection = _connect_test_database()
        try:
            with connection.cursor() as cursor:
                with pytest.raises(ForeignKeyViolation):
                    cursor.execute("DELETE FROM public.incidents WHERE incident_id=%s", (incident["incident_id"],))
            connection.rollback()
        finally:
            connection.close()
