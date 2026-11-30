import copy
import json
import threading
import unittest
from datetime import datetime, timedelta, timezone
from uuid import UUID

from backend.incident_lifecycle import (
    IncidentConflict,
    IncidentLifecycleService,
    IncidentNotFound,
    InvalidTransition,
    RunLookupUnavailable,
    canonical_dedup_key,
)


_NOW = datetime(2026, 11, 6, 12, 0, tzinfo=timezone.utc)


def _candidate(*, timestamp=None, message="HTTP 503 unavailable", **changes):
    timestamp = timestamp or _NOW - timedelta(seconds=5)
    evidence = [{
        "type": "log",
        "log_id": 21,
        "timestamp": timestamp.isoformat(),
        "service": "frontend",
        "namespace": "default",
        "pod_name": "frontend-abc",
        "severity": "error",
        "message": message,
        "support_reason": "Matched technical signature: http 503",
    }]
    result = {
        "incident_id": 42,
        "affected_service": "frontend",
        "namespace": "default",
        "started_at": timestamp.isoformat(),
        "latest_event_at": timestamp.isoformat(),
        "status": "suspected",
        "root_cause": "Possible dependency failure",
        "failure_type": "unclassified",
        "suspected_service": "productcatalogservice",
        "confidence": 0.6,
        "trust_score": 79,
        "trust_status": "insufficient",
        "evidence": evidence,
        "metrics": [],
    }
    result.update(changes)
    return result


class _MemoryDatabase:
    """Small transactional fake for exercising the service's SQL boundaries."""

    def __init__(self):
        self.state = {"incidents": [], "evidence": [], "events": [], "runs": []}
        self.transaction_lock = threading.RLock()
        self.advisory_lock = threading.Lock()
        self.fail_evidence_insert = False

    def connect(self):
        return _MemoryConnection(self)


class _MemoryConnection:
    def __init__(self, database):
        self.database = database
        self.database.transaction_lock.acquire()
        self.working = copy.deepcopy(database.state)
        self.owns_advisory = False
        self.closed = False

    def cursor(self):
        return _MemoryCursor(self)

    def commit(self):
        self.database.state = self.working
        if self.owns_advisory:
            self.database.advisory_lock.release()
            self.owns_advisory = False
        self.database.transaction_lock.release()

    def rollback(self):
        if self.owns_advisory:
            self.database.advisory_lock.release()
            self.owns_advisory = False
        if self.database.transaction_lock._is_owned():
            self.database.transaction_lock.release()

    def close(self):
        if self.database.transaction_lock._is_owned():
            self.rollback()
        self.closed = True


class _MemoryCursor:
    def __init__(self, connection):
        self.connection = connection
        self.result = None
        self.results = []
        self.closed = False

    @staticmethod
    def _sql(query):
        return " ".join(query.lower().split())

    def execute(self, query, params=()):
        sql = self._sql(query)
        state = self.connection.working
        self.result = None
        self.results = []

        if "pg_try_advisory_xact_lock" in sql:
            acquired = self.connection.database.advisory_lock.acquire(blocking=False)
            self.connection.owns_advisory = acquired
            self.result = (acquired,)
            return

        if sql.startswith("select ") and "from public.incidents" in sql:
            if "from public.incident_evidence" in sql and "source_record_id" in sql:
                cand_ids = set(params[0]) if isinstance(params[0], (list, tuple, set)) else {params[0]}
                active_ids = {r["incident_id"] for r in state["incidents"] if r["status"] in {"detected", "investigating"}}
                matched_rows = [
                    r for r in state["incidents"]
                    if r["incident_id"] in active_ids
                    and any(
                        ev["incident_id"] == r["incident_id"]
                        and ev.get("source_kind") == "telemetry_log"
                        and ev.get("source_record_id") in cand_ids
                        for ev in state["evidence"]
                    )
                ]
                if len(params) >= 4:
                    namespace, service, component = params[1], params[2], params[3]
                    matched_rows = [
                        r for r in matched_rows
                        if r["namespace"] == namespace
                        and r["affected_service"] == service
                        and (r.get("affected_component") or "") == (component or "")
                    ]
                matched_rows.sort(key=lambda item: item["created_at"], reverse=True)
                self.result = copy.deepcopy(matched_rows[0]) if matched_rows else None
                return
            if "where dedup_key = %s" in sql:
                key = params[0]
                rows = [item for item in state["incidents"] if item["dedup_key"] == key]
                if "status in ('detected','investigating')" in sql:
                    rows = [item for item in rows if item["status"] in {"detected", "investigating"}]
                elif "status = 'resolved'" in sql:
                    rows = [item for item in rows if item["status"] == "resolved"]
                rows.sort(key=lambda item: item.get("resolved_at") or item["last_updated_at"], reverse=True)
                self.result = copy.deepcopy(rows[0]) if rows else None
                return
            if "where incident_id = %s" in sql:
                incident_id = params[0]
                row = next((item for item in state["incidents"] if item["incident_id"] == incident_id), None)
                self.result = copy.deepcopy(row)
                return
            if "where namespace = %s and affected_service = %s" in sql:
                namespace, service, component = params
                rows = [
                    item for item in state["incidents"]
                    if item["namespace"] == namespace
                    and item["affected_service"] == service
                    and (item.get("affected_component") or "") == (component or "")
                    and item["status"] in {"detected", "investigating"}
                ]
                rows.sort(key=lambda item: item["created_at"], reverse=True)
                self.result = copy.deepcopy(rows[0]) if rows else None
                return
            if "order by created_at desc" in sql:
                rows = list(state["incidents"])
                if "status in ('detected','investigating')" in sql:
                    rows = [r for r in rows if r["status"] in {"detected", "investigating"}]
                elif "status = %s" in sql:
                    st = params[0]
                    rows = [r for r in rows if r["status"] == st]
                rows.sort(key=lambda r: (r["created_at"], str(r["incident_id"])), reverse=True)
                self.results = [copy.deepcopy(r) for r in rows]
                return
            if "where namespace = %s and affected_service = %s" in sql:
                namespace, service, component = params
                rows = [
                    item for item in state["incidents"]
                    if item["namespace"] == namespace
                    and item["affected_service"] == service
                    and (item.get("affected_component") or "") == (component or "")
                    and item["status"] in {"detected", "investigating"}
                ]
                rows.sort(key=lambda item: item["created_at"], reverse=True)
                self.result = copy.deepcopy(rows[0]) if rows else None
                return
            if "order by created_at desc" in sql:
                rows = list(state["incidents"])
                if "status in ('detected','investigating')" in sql:
                    rows = [r for r in rows if r["status"] in {"detected", "investigating"}]
                elif "status = %s" in sql:
                    st = params[0]
                    rows = [r for r in rows if r["status"] == st]
                rows.sort(key=lambda r: (r["created_at"], str(r["incident_id"])), reverse=True)
                self.results = [copy.deepcopy(r) for r in rows]
                return
            if "where namespace = %s and affected_service = %s" in sql:
                namespace, service, component = params
                rows = [
                    item for item in state["incidents"]
                    if item["namespace"] == namespace
                    and item["affected_service"] == service
                    and (item.get("affected_component") or "") == (component or "")
                    and item["status"] in {"detected", "investigating"}
                ]
                rows.sort(key=lambda item: item["created_at"], reverse=True)
                self.result = copy.deepcopy(rows[0]) if rows else None
                return
            if "order by created_at desc" in sql:
                rows = list(state["incidents"])
                if "status in ('detected','investigating')" in sql:
                    rows = [r for r in rows if r["status"] in {"detected", "investigating"}]
                elif "status = %s" in sql:
                    st = params[0]
                    rows = [r for r in rows if r["status"] == st]
                rows.sort(key=lambda r: (r["created_at"], str(r["incident_id"])), reverse=True)
                self.results = [copy.deepcopy(r) for r in rows]
                return

        if sql.startswith("insert into public.incidents"):
            if len(params) == 16:
                (
                    incident_id, dedup_key, service, component, namespace,
                    first_seen, last_seen, root_cause, confidence, trust_score,
                    trust_status, detection_source, created_at, last_updated_at,
                    explanation, ai_explanation,
                ) = params
            elif len(params) == 15:
                (
                    incident_id, dedup_key, service, component, namespace,
                    first_seen, last_seen, root_cause, confidence, trust_score,
                    trust_status, detection_source, created_at, last_updated_at,
                    explanation,
                ) = params
                ai_explanation = None
            else:
                (
                    incident_id, dedup_key, service, component, namespace,
                    first_seen, last_seen, root_cause, confidence, trust_score,
                    trust_status, detection_source, created_at, last_updated_at,
                ) = params
                explanation = None
                ai_explanation = None
            row = dict(
                incident_id=incident_id, dedup_key=dedup_key,
                affected_service=service, affected_component=component,
                namespace=namespace, first_detected_at=first_seen,
                last_evidence_at=last_seen, status="detected",
                root_cause_hypothesis=root_cause, confidence=confidence,
                trust_score=trust_score, trust_status=trust_status,
                detection_source=detection_source, recovery_status="not_verified",
                recovery_verified_at=None, resolved_at=None, resolved_by=None,
                resolution_kind=None, resolution_reason=None, version=1,
                created_at=created_at, last_updated_at=last_updated_at,
                explanation=explanation, ai_explanation=ai_explanation,
            )
            state["incidents"].append(row)
            self.result = None
            return

        if sql.startswith("update public.incidents"):
            if "status = 'investigating'" in sql and "recovery_status = 'not_verified'" in sql:
                if len(params) == 9:
                    root, confidence, trust, trust_status, explanation, ai_explanation, last_seen, now, incident_id = params
                elif len(params) == 8:
                    root, confidence, trust, trust_status, explanation, last_seen, now, incident_id = params
                    ai_explanation = None
                else:
                    root, confidence, trust, trust_status, last_seen, now, incident_id = params
                    explanation = None
                    ai_explanation = None
                row = self._incident(incident_id)
                row.update(
                    status="investigating", root_cause_hypothesis=root,
                    confidence=confidence, trust_score=trust, trust_status=trust_status,
                    explanation=explanation or row.get("explanation"),
                    ai_explanation=ai_explanation or row.get("ai_explanation"),
                    recovery_status="not_verified", recovery_verified_at=None,
                    resolved_at=None, resolved_by=None, resolution_kind=None,
                    resolution_reason=None,
                    last_evidence_at=max(row["last_evidence_at"], last_seen),
                    last_updated_at=now, version=row["version"] + 1,
                )
            elif "status = 'investigating'" in sql:
                now, incident_id = params
                row = self._incident(incident_id)
                row.update(status="investigating", last_updated_at=now, version=row["version"] + 1)
            elif "status = 'resolved'" in sql:
                resolved_at, actor, kind, reason, now, incident_id = params
                row = self._incident(incident_id)
                row.update(
                    status="resolved", resolved_at=resolved_at, resolved_by=actor,
                    resolution_kind=kind, resolution_reason=reason,
                    last_updated_at=now, version=row["version"] + 1,
                )
            elif "recovery_status = 'verified'" in sql:
                verified_at, now, incident_id = params
                row = self._incident(incident_id)
                row.update(
                    recovery_status="verified", recovery_verified_at=verified_at,
                    last_updated_at=now, version=row["version"] + 1,
                )
            elif "set ai_explanation = %s" in sql:
                clean_exp, method, status, gen_at, now, incident_id, exp_ver = params
                row = self._incident(incident_id)
                if row["version"] == exp_ver:
                    row.update(
                        ai_explanation=clean_exp,
                        analysis_method=method,
                        ai_explanation_status=status,
                        ai_explanation_generated_at=gen_at,
                        last_updated_at=now,
                        version=row["version"] + 1,
                    )
            elif "set ai_explanation_status = %s" in sql:
                status, now, incident_id, exp_ver = params
                row = self._incident(incident_id)
                if row["version"] == exp_ver:
                    row.update(
                        ai_explanation_status=status,
                        last_updated_at=now,
                    )
            else:
                if len(params) == 9:
                    root, confidence, trust, trust_status, explanation, ai_explanation, last_seen, now, incident_id = params
                elif len(params) == 8:
                    root, confidence, trust, trust_status, explanation, last_seen, now, incident_id = params
                    ai_explanation = None
                else:
                    root, confidence, trust, trust_status, last_seen, now, incident_id = params
                    explanation = None
                    ai_explanation = None
                row = self._incident(incident_id)
                row.update(
                    root_cause_hypothesis=root, confidence=confidence,
                    trust_score=trust, trust_status=trust_status,
                    explanation=explanation or row.get("explanation"),
                    ai_explanation=ai_explanation or row.get("ai_explanation"),
                    last_evidence_at=max(row["last_evidence_at"], last_seen),
                    last_updated_at=now, version=row["version"] + 1,
                )
            return

        if sql.startswith("insert into public.incident_events"):
            incident_id, key, event_type, from_status, to_status, actor, occurred_at, details = params
            existing = next((event for event in state["events"] if
                             event["incident_id"] == incident_id and event["idempotency_key"] == key), None)
            if existing:
                self.result = None
            else:
                event_id = len(state["events"]) + 1
                state["events"].append(dict(
                    event_id=event_id, incident_id=incident_id, idempotency_key=key,
                    event_type=event_type, from_status=from_status,
                    to_status=to_status, actor=actor, occurred_at=occurred_at,
                    details=json.loads(details),
                ))
                self.result = (event_id,)
            return

        if sql.startswith("select event_id, event_type, from_status, to_status, details"):
            incident_id, key = params
            event = next((event for event in state["events"] if
                          event["incident_id"] == incident_id and event["idempotency_key"] == key), None)
            self.result = (
                (event["event_id"], event["event_type"], event["from_status"],
                 event["to_status"], event["details"])
                if event else None
            )
            return

        if sql.startswith("select event_id, idempotency_key, event_type, from_status"):
            incident_id = params[0]
            names = (
                "event_id", "idempotency_key", "event_type", "from_status",
                "to_status", "actor", "occurred_at", "details",
            )
            evs = [e for e in state["events"] if e["incident_id"] == incident_id]
            evs.sort(key=lambda item: (item["occurred_at"], item["event_id"]))
            self.results = [tuple(e.get(k) for k in names) for e in evs]
            return

        if sql.startswith("insert into public.incident_evidence"):
            if self.connection.database.fail_evidence_insert:
                raise RuntimeError("synthetic evidence insert failure")
            (
                evidence_id, incident_id, evidence_key, source_kind, source_record_id,
                observed_at, service_name, namespace, pod_name, snapshot, content_hash,
                captured_at,
            ) = params
            existing = next((item for item in state["evidence"] if
                             item["incident_id"] == incident_id and item["evidence_key"] == evidence_key), None)
            if existing:
                self.result = None
            else:
                state["evidence"].append(dict(
                    evidence_id=evidence_id, incident_id=incident_id,
                    evidence_key=evidence_key, source_kind=source_kind,
                    source_record_id=source_record_id, observed_at=observed_at,
                    service_name=service_name, namespace=namespace,
                    pod_name=pod_name, snapshot=json.loads(snapshot),
                    content_hash=content_hash, captured_at=captured_at,
                ))
                self.result = (evidence_id,)
            return

        if sql.startswith("select content_hash from public.incident_evidence"):
            incident_id, evidence_key = params
            row = next((item for item in state["evidence"] if
                        item["incident_id"] == incident_id and item["evidence_key"] == evidence_key), None)
            self.result = (row["content_hash"],) if row else None
            return

        if sql.startswith("insert into public.incident_failure_injection_runs"):
            incident_id, run_id, link_kind, linked_at, linked_by, rationale = params
            existing = next((item for item in state["runs"] if
                             item["incident_id"] == incident_id and item["run_id"] == run_id), None)
            if existing:
                self.result = None
            else:
                association = dict(
                    incident_id=incident_id, run_id=run_id, link_kind=link_kind,
                    linked_at=linked_at, linked_by=linked_by, rationale=rationale,
                )
                state["runs"].append(association)
                self.result = tuple(association[key] for key in (
                    "incident_id", "run_id", "link_kind", "linked_at", "linked_by", "rationale"
                ))
            return

        if sql.startswith("select incident_id, run_id, link_kind, linked_at, linked_by, rationale"):
            incident_id, run_id = params
            row = next((item for item in state["runs"] if
                        item["incident_id"] == incident_id and item["run_id"] == run_id), None)
            self.result = tuple(row[key] for key in (
                "incident_id", "run_id", "link_kind", "linked_at", "linked_by", "rationale"
            )) if row else None
            return

        if "from public.incident_evidence" in sql and "where incident_id = %s" in sql:
            incident_id = params[0]
            names = (
                "evidence_id", "evidence_key", "source_kind", "source_record_id",
                "observed_at", "service_name", "namespace", "pod_name", "snapshot",
                "content_hash", "captured_at",
            )
            rows = [item for item in state["evidence"] if item["incident_id"] == incident_id]
            rows.sort(key=lambda item: (item["observed_at"], str(item["evidence_id"])))
            self.results = [tuple(r.get(k) for k in names) for r in rows]
            return

        raise AssertionError(f"Unexpected SQL in fake database: {query}")

    def _incident(self, incident_id):
        return next(item for item in self.connection.working["incidents"] if item["incident_id"] == incident_id)

    def fetchone(self):
        return copy.deepcopy(self.result)

    def fetchall(self):
        return copy.deepcopy(self.results)

    def close(self):
        self.closed = True


class IncidentLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.database = _MemoryDatabase()
        self.now = _NOW
        self.service = IncidentLifecycleService(
            connection_factory=self.database.connect,
            clock=lambda: self.now,
            run_lookup=lambda run_id: run_id == "run-123",
        )

    def persist(self, candidate=None):
        return self.service.reconcile_candidates([candidate or _candidate()])["incidents"][0]

    def test_canonical_key_is_stable_under_normalization_and_candidate_id_changes(self):
        first = _candidate(incident_id=4, namespace=" Default ", affected_service="FRONTEND")
        second = _candidate(incident_id=999, namespace="default", affected_service="frontend")
        self.assertEqual(canonical_dedup_key(first), canonical_dedup_key(second))
        self.assertEqual(len(canonical_dedup_key(first)), 64)

    def test_repeated_candidate_reuses_stable_uuid_and_preserves_investigating_status(self):
        first = self.persist()
        incident_id = first["incident_id"]
        self.assertIsInstance(incident_id, UUID)
        self.service.transition_status(
            incident_id, "investigating", expected_version=1,
            actor="operator", idempotency_key="operator-transition-0001",
        )
        repeated = self.persist(_candidate(incident_id=555))
        self.assertEqual(repeated["incident_id"], incident_id)
        self.assertEqual(repeated["status"], "investigating")
        self.assertEqual(len(self.database.state["incidents"]), 1)

    def test_evidence_and_evidence_added_events_are_idempotent(self):
        self.persist()
        self.persist()
        self.assertEqual(len(self.database.state["evidence"]), 1)
        self.assertEqual(
            len([e for e in self.database.state["events"] if e["event_type"] == "evidence_added"]),
            1,
        )

    def test_event_idempotency_returns_prior_transition_and_rejects_key_reuse(self):
        incident = self.persist()
        result = self.service.transition_status(
            incident["incident_id"], "investigating", expected_version=1,
            actor="operator", idempotency_key="operator-transition-0001",
        )
        again = self.service.transition_status(
            incident["incident_id"], "investigating", expected_version=1,
            actor="operator", idempotency_key="operator-transition-0001",
        )
        self.assertEqual(result["version"], again["version"])
        self.assertEqual(len([e for e in self.database.state["events"] if e["event_type"] == "status_changed"]), 1)
        with self.assertRaises(IncidentConflict):
            self.service.transition_status(
                incident["incident_id"], "resolved", expected_version=1,
                actor="operator", idempotency_key="operator-transition-0001",
                resolution_kind="manual", resolution_reason="different action",
            )

    def test_resolved_and_reopened_events_are_not_duplicated_on_retries(self):
        incident = self.persist()
        resolved = self.service.transition_status(
            incident["incident_id"], "resolved", expected_version=1,
            actor="operator", idempotency_key="operator-resolve-0007",
            resolution_kind="manual", resolution_reason="verified manually",
        )
        retry = self.service.transition_status(
            incident["incident_id"], "resolved", expected_version=1,
            actor="operator", idempotency_key="operator-resolve-0007",
            resolution_kind="manual", resolution_reason="verified manually",
        )
        self.assertEqual(resolved["version"], retry["version"])
        self.assertEqual(sum(e["event_type"] == "resolved" for e in self.database.state["events"]), 1)

        self.now = _NOW + timedelta(minutes=1)
        fresh_at = self.now
        recurrence = _candidate(timestamp=fresh_at, latest_event_at=fresh_at.isoformat())
        recurrence["evidence"][0]["log_id"] = 22
        reopened = self.persist(recurrence)
        retry_reopen = self.persist(recurrence)
        self.assertEqual(reopened["incident_id"], retry_reopen["incident_id"])
        self.assertEqual(sum(e["event_type"] == "reopened" for e in self.database.state["events"]), 1)

    def test_valid_and_invalid_lifecycle_transitions(self):
        incident = self.persist()
        with self.assertRaises(InvalidTransition):
            self.service.transition_status(
                incident["incident_id"], "detected", expected_version=1,
                actor="operator", idempotency_key="operator-transition-detected",
            )
        investigating = self.service.transition_status(
            incident["incident_id"], "investigating", expected_version=1,
            actor="operator", idempotency_key="operator-transition-0002",
        )
        self.assertEqual(investigating["status"], "investigating")
        with self.assertRaises(InvalidTransition):
            self.service.transition_status(
                incident["incident_id"], "investigating", expected_version=2,
                actor="operator", idempotency_key="operator-transition-0003",
            )

    def test_optimistic_version_rejects_stale_update(self):
        incident = self.persist()
        self.service.transition_status(
            incident["incident_id"], "investigating", expected_version=1,
            actor="operator", idempotency_key="operator-transition-0004",
        )
        with self.assertRaises(IncidentConflict):
            self.service.transition_status(
                incident["incident_id"], "resolved", expected_version=1,
                actor="operator", idempotency_key="operator-transition-0005",
                resolution_kind="manual", resolution_reason="no longer needed",
            )

    def test_manual_resolution_allows_unverified_recovery_with_actor_and_reason(self):
        incident = self.persist()
        resolved = self.service.transition_status(
            incident["incident_id"], "resolved", expected_version=1,
            actor="operator", idempotency_key="operator-resolve-0001",
            resolution_kind="manual", resolution_reason="investigation closed manually",
        )
        self.assertEqual(resolved["status"], "resolved")
        self.assertEqual(resolved["recovery_status"], "not_verified")
        self.assertEqual(resolved["resolution_kind"], "manual")

    def test_manual_resolution_requires_a_reason(self):
        incident = self.persist()
        with self.assertRaises(ValueError):
            self.service.transition_status(
                incident["incident_id"], "resolved", expected_version=1,
                actor="operator", idempotency_key="operator-resolve-0008",
                resolution_kind="manual",
            )

    def test_recovery_verification_is_explicit_and_enables_verified_resolution(self):
        incident = self.persist()
        verified = self.service.record_recovery_verification(
            incident["incident_id"],
            {"service": "productcatalogservice", "namespace": "default", "ready_replicas": 1, "desired_replicas": 1},
            verified_at=_NOW - timedelta(seconds=1), expected_version=1,
            actor="recovery-check", idempotency_key="recovery-verification-0001",
        )
        self.assertEqual(verified["recovery_status"], "verified")
        resolved = self.service.transition_status(
            incident["incident_id"], "resolved", expected_version=2,
            actor="recovery-check", idempotency_key="operator-resolve-0002",
            resolution_kind="recovery_verified",
        )
        self.assertEqual(resolved["status"], "resolved")
        self.assertEqual(resolved["resolution_kind"], "recovery_verified")

    def test_no_automatic_resolution_when_candidate_evidence_disappears(self):
        incident = self.persist()
        empty = self.service.reconcile_candidates([])
        self.assertEqual(empty["persisted"], 0)
        self.assertEqual(self.database.state["incidents"][0]["status"], "detected")
        self.assertEqual(self.database.state["incidents"][0]["incident_id"], incident["incident_id"])

    def test_snapshots_are_redacted_before_persistence(self):
        self.persist(_candidate(message="request failed Authorization: Bearer synthetic-bearer-secret"))
        rendered = json.dumps(self.database.state["evidence"][0]["snapshot"])
        self.assertNotIn("synthetic-bearer-secret", rendered)
        self.assertIn("[REDACTED]", rendered)

    def test_same_evidence_key_with_changed_snapshot_is_rejected(self):
        self.persist()
        changed = _candidate(message="a changed payload for the same source row")
        with self.assertRaises(IncidentConflict):
            self.persist(changed)
        self.assertEqual(len(self.database.state["evidence"]), 1)

    def test_resolved_incident_reopens_within_horizon_and_new_uuid_after_horizon(self):
        incident = self.persist()
        self.service.transition_status(
            incident["incident_id"], "resolved", expected_version=1,
            actor="operator", idempotency_key="operator-resolve-0003",
            resolution_kind="manual", resolution_reason="closed after review",
        )
        self.now = _NOW + timedelta(minutes=30, seconds=1)
        recurring_at = _NOW + timedelta(minutes=30)
        recurring = _candidate(timestamp=recurring_at, latest_event_at=recurring_at.isoformat())
        recurring["evidence"][0]["log_id"] = 22
        reopened = self.persist(recurring)
        self.assertEqual(reopened["incident_id"], incident["incident_id"])
        self.assertTrue(reopened["reopened"])
        self.assertEqual(reopened["status"], "investigating")

        second = self.service.transition_status(
            incident["incident_id"], "resolved", expected_version=reopened["version"],
            actor="operator", idempotency_key="operator-resolve-0004",
            resolution_kind="manual", resolution_reason="close recurring event",
        )
        self.now += timedelta(minutes=30, seconds=2)
        outside_horizon = _NOW + timedelta(hours=1, seconds=2)
        recurrence_after_horizon = _candidate(timestamp=outside_horizon, latest_event_at=outside_horizon.isoformat())
        recurrence_after_horizon["evidence"][0]["log_id"] = 23
        new_incident = self.persist(recurrence_after_horizon)
        self.assertNotEqual(new_incident["incident_id"], second["incident_id"])
        self.assertEqual(len(self.database.state["incidents"]), 2)

    def test_delayed_evidence_does_not_reopen_resolved_incident(self):
        incident = self.persist()
        self.service.transition_status(
            incident["incident_id"], "resolved", expected_version=1,
            actor="operator", idempotency_key="operator-resolve-0006",
            resolution_kind="manual", resolution_reason="closed manually",
        )
        delayed_at = _NOW - timedelta(minutes=2)
        late_candidate = _candidate(timestamp=delayed_at, latest_event_at=delayed_at.isoformat())
        late_candidate["evidence"][0]["log_id"] = 22
        delayed = self.persist(late_candidate)
        self.assertEqual(delayed["incident_id"], incident["incident_id"])
        self.assertEqual(delayed["status"], "resolved")
        self.assertFalse(delayed["reopened"])

    def test_concurrent_reconciliations_share_one_active_uuid(self):
        barrier = threading.Barrier(3)
        results = []
        errors = []

        def run(service):
            try:
                barrier.wait()
                results.append(service.reconcile_candidates([_candidate()]))
            except Exception as exc:  # surfaced in the main test thread
                errors.append(exc)

        independent_service = IncidentLifecycleService(
            connection_factory=self.database.connect,
            clock=lambda: self.now,
            run_lookup=lambda run_id: run_id == "run-123",
        )
        services = [self.service, independent_service]
        threads = [threading.Thread(target=run, args=(service,)) for service in services]
        for thread in threads:
            thread.start()
        barrier.wait()
        for thread in threads:
            thread.join(timeout=3)
        self.assertFalse(errors)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        ids = {item["incident_id"] for result in results for item in result["incidents"]}
        self.assertEqual(len(ids), 1)
        self.assertEqual(len(self.database.state["incidents"]), 1)

    def test_transaction_rolls_back_incident_when_evidence_insert_fails(self):
        self.database.fail_evidence_insert = True
        with self.assertRaises(RuntimeError):
            self.persist()
        self.assertEqual(self.database.state["incidents"], [])
        self.assertEqual(self.database.state["evidence"], [])
        self.assertEqual(self.database.state["events"], [])

    def test_failure_run_association_is_idempotent_and_not_causation(self):
        incident = self.persist()
        first = self.service.link_failure_injection_run(
            incident["incident_id"], "run-123", link_kind="temporal_match",
            linked_by="operator", rationale="observed in same demo window",
        )
        duplicate = self.service.link_failure_injection_run(
            incident["incident_id"], "run-123", link_kind="temporal_match",
            linked_by="operator", rationale="observed in same demo window",
        )
        self.assertTrue(first["created"])
        self.assertFalse(duplicate["causation_claim"])
        self.assertEqual(len(self.database.state["runs"]), 1)
        self.assertFalse(duplicate["created"])

    def test_run_association_fails_closed_without_lookup_or_for_unknown_run(self):
        incident = self.persist()
        no_lookup = IncidentLifecycleService(
            connection_factory=self.database.connect, clock=lambda: _NOW, use_advisory_lock=False,
        )
        with self.assertRaises(RunLookupUnavailable):
            no_lookup.link_failure_injection_run(
                incident["incident_id"], "run-123", link_kind="temporal_match", linked_by="operator",
            )
        with self.assertRaises(IncidentNotFound):
            self.service.link_failure_injection_run(
                incident["incident_id"], "missing-run", link_kind="temporal_match", linked_by="operator",
            )


    def test_recovery_verified_incident_starts_new_episode_on_future_failure(self):
        incident = self.persist()
        # Verify recovery on the initial incident
        self.service.record_recovery_verification(
            incident["incident_id"],
            {"service": "productcatalogservice", "namespace": "default", "ready_replicas": 1, "desired_replicas": 1},
            verified_at=self.now, expected_version=1,
            actor="recovery-check", idempotency_key="recovery-verification-test",
        )
        verified = self.service.get_incident(incident["incident_id"])
        self.assertEqual(verified["recovery_status"], "verified")

        # Future failure arrives 10 minutes later
        self.now += timedelta(minutes=10)
        future_candidate = _candidate(timestamp=self.now, latest_event_at=self.now.isoformat())
        future_candidate["evidence"][0]["log_id"] = 99
        new_episode = self.persist(future_candidate)

        self.assertNotEqual(new_episode["incident_id"], incident["incident_id"])
        self.assertTrue(new_episode["created"])
        # Original incident remains intact with recovery verified
        original_after = self.service.get_incident(incident["incident_id"])
        self.assertEqual(original_after["recovery_status"], "verified")
        self.assertEqual(original_after["version"], verified["version"])

    def test_distinct_dependency_candidates_do_not_merge(self):
        cand1 = _candidate()
        cand1["suspected_service"] = "productcatalogservice"
        cand1["root_cause"] = "Possible Product Catalog failure"
        cand1["failure_type"] = "productcatalogservice_failure"

        cand2 = _candidate()
        cand2["suspected_service"] = "recommendationservice"
        cand2["root_cause"] = "Possible Recommendation failure"
        cand2["failure_type"] = "recommendationservice_failure"
        cand2["evidence"][0]["log_id"] = 101

        inc1 = self.persist(cand1)
        inc2 = self.persist(cand2)
        self.assertNotEqual(inc1["incident_id"], inc2["incident_id"])

    def test_list_incidents_ordered_by_created_at_desc_and_supports_all_status(self):
        cand1 = _candidate()
        cand1["evidence"][0]["log_id"] = 10
        inc1 = self.persist(cand1)

        self.now += timedelta(minutes=5)
        cand2 = _candidate()
        cand2["evidence"][0]["log_id"] = 20
        cand2["failure_type"] = "different_failure"
        inc2 = self.persist(cand2)

        # Resolve inc1
        self.service.transition_status(
            inc1["incident_id"], "resolved", expected_version=1,
            actor="operator", idempotency_key="operator-resolve-all-test",
            resolution_kind="manual", resolution_reason="done",
        )

        all_res = self.service.list_incidents(status="all")
        items = all_res["items"]
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["incident_id"], inc2["incident_id"])
        self.assertEqual(items[1]["incident_id"], inc1["incident_id"])

        active_res = self.service.list_incidents(status="active")
        self.assertEqual(len(active_res["items"]), 1)
        self.assertEqual(active_res["items"][0]["incident_id"], inc2["incident_id"])


if __name__ == "__main__":
    unittest.main()
