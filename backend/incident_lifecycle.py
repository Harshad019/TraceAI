"""Persistence primitives for durable incident lifecycle records.

This module intentionally does not generate or alter incident candidates. It
persists the complete candidate objects produced by ``backend.main`` while
keeping the existing detector and integer candidate APIs independent.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
import unicodedata
import uuid
import base64
import binascii
from datetime import datetime, timezone
from typing import Any, Callable

from config.database import get_connection
from security.redaction import redact_sensitive_data


ACTIVE_STATUSES = ("detected", "investigating")
STATUSES = (*ACTIVE_STATUSES, "resolved")
RECOVERY_STATUSES = ("unknown", "not_verified", "verified")
RESOLUTION_KINDS = ("recovery_verified", "manual")
LINK_KINDS = ("candidate_snapshot", "temporal_match", "operator_association")
SOURCE_KINDS = {
    "log": "telemetry_log",
    "metric": "telemetry_metric",
    "kubernetes_state": "service_status",
    "service_status": "service_status",
    "application_request": "service_status",
    "operator_note": "operator_note",
}
RECONCILIATION_LOCK_KEY = 0x4C524341
DEFAULT_RECURRENCE_HORIZON_MINUTES = 30
_HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SNAPSHOT_FIELDS = (
    "type", "timestamp", "time", "service", "service_name", "namespace",
    "pod_name", "severity", "message", "support_reason", "http_status",
    "request_path", "error_details", "correlation_type", "deployment_name",
    "desired_replicas", "ready_replicas", "cpu_usage", "memory_usage",
    "label", "value", "trend", "level", "evidence_role", "verification_type",
    "probe_id", "request_url", "content_verified", "caller", "window_seconds",
)
_INCIDENT_COLUMNS = (
    "incident_id", "dedup_key", "affected_service", "affected_component",
    "namespace", "first_detected_at", "last_evidence_at", "status",
    "root_cause_hypothesis", "confidence", "trust_score", "trust_status",
    "detection_source", "recovery_status", "recovery_verified_at",
    "resolved_at", "resolved_by", "resolution_kind", "resolution_reason",
    "version", "created_at", "last_updated_at",
    "explanation", "ai_explanation",
    "analysis_method", "ai_explanation_status", "ai_explanation_generated_at",
)
_INCIDENT_SELECT = "SELECT " + ", ".join(_INCIDENT_COLUMNS) + " FROM public.incidents"


class IncidentLifecycleError(Exception):
    """Base error for invalid or unavailable lifecycle operations."""


class IncidentNotFound(IncidentLifecycleError):
    pass


class IncidentConflict(IncidentLifecycleError):
    pass


class InvalidTransition(IncidentLifecycleError):
    pass


class RunLookupUnavailable(IncidentLifecycleError):
    pass


class IncidentSchemaUnavailable(IncidentLifecycleError):
    pass


def _normalize(value: Any) -> str:
    if value is None:
        return ""
    text = unicodedata.normalize("NFC", str(value)).lower().strip()
    return " ".join(text.split())


def _candidate_component(candidate: dict) -> str:
    """Return the normalized affected component or suspected service."""
    raw = candidate.get("affected_component") or candidate.get("suspected_service")
    return _normalize(raw)


def _candidate_signature(candidate: dict) -> str:
    failure_type = _normalize(candidate.get("failure_type"))
    if failure_type and failure_type != "unclassified":
        return failure_type

    signatures = set()
    for item in candidate.get("evidence") or []:
        if not isinstance(item, dict) or item.get("type", "log") != "log":
            continue
        reason = _normalize(item.get("support_reason"))
        prefix = "matched technical signature:"
        if reason.startswith(prefix):
            signatures.add(reason[len(prefix):].strip())
        status = item.get("http_status")
        if type(status) is int and 500 <= status <= 599:
            signatures.add("http_5xx")
    if signatures:
        return ",".join(sorted(signatures))
    # This stable fallback is intentionally generic; it is not derived from
    # mutable explanation text or arbitrary log messages.
    return "unclassified"


def canonical_dedup_key(candidate: dict, episode_salt: str | None = None) -> str:
    """Return the versioned SHA-256 key defined by the approved design."""
    namespace = _normalize(candidate.get("namespace"))
    service = _normalize(candidate.get("affected_service"))
    component = _candidate_component(candidate)
    failure_type = _normalize(candidate.get("failure_type")) or "unclassified"
    signature = _candidate_signature(candidate)
    if not namespace or not service:
        raise ValueError("Incident candidate requires a service and namespace.")
    parts = ["incident-dedup:v1", namespace, service, component, failure_type, signature]
    if episode_salt:
        parts.append(str(episode_salt).strip())
    payload = "\0".join(parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _parse_timestamp(value: Any) -> datetime | None:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    try:
        return value.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        return None


def _safe_confidence(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or not 0.0 <= value <= 1.0:
        return None
    return float(value)


def _safe_trust_score(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or not 0 <= value <= 100:
        return None
    return int(value)


_LEGACY_INCIDENT_COLUMNS_COUNT = 22
_V5_INCIDENT_COLUMNS_COUNT = 24


def _row_dict(row: Any) -> dict | None:
    if row is None:
        return None
    if isinstance(row, dict):
        data = dict(row)
    elif len(row) == len(_INCIDENT_COLUMNS):
        data = dict(zip(_INCIDENT_COLUMNS, row))
    elif len(row) == _V5_INCIDENT_COLUMNS_COUNT:
        data = dict(zip(_INCIDENT_COLUMNS[:_V5_INCIDENT_COLUMNS_COUNT], row))
        data.setdefault("analysis_method", "rules_only")
        data.setdefault("ai_explanation_status", None)
        data.setdefault("ai_explanation_generated_at", None)
    elif len(row) == _LEGACY_INCIDENT_COLUMNS_COUNT:
        data = dict(zip(_INCIDENT_COLUMNS[:_LEGACY_INCIDENT_COLUMNS_COUNT], row))
        data.setdefault("explanation", None)
        data.setdefault("ai_explanation", None)
        data.setdefault("analysis_method", "rules_only")
        data.setdefault("ai_explanation_status", None)
        data.setdefault("ai_explanation_generated_at", None)
    else:
        raise IncidentLifecycleError(f"Database returned an unexpected incident row shape ({len(row)} columns).")
    if data.get("ai_explanation") in ("null", "None", ""):
        data["ai_explanation"] = None
    data["suspected_service"] = data.get("affected_component")
    data["llm_explanation"] = data.get("ai_explanation")
    if not data.get("analysis_method") or (data.get("analysis_method") == "rules+ollama" and not data.get("ai_explanation")):
        data["analysis_method"] = "rules+ollama" if data.get("ai_explanation") else "rules_only"
    return data


def _json_object(value: Any) -> dict:
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object.")
    safe = json.loads(redact_sensitive_data(value))
    if not isinstance(safe, dict):
        raise ValueError("Redaction did not produce a JSON object.")
    return safe


def _source_kind(evidence: dict) -> str:
    kind = evidence.get("type", "log")
    try:
        return SOURCE_KINDS[kind]
    except (KeyError, TypeError):
        raise ValueError(f"Unsupported incident evidence type: {kind!r}.") from None


def _source_record_id(evidence: dict, source_kind: str) -> int | None:
    field = {
        "telemetry_log": "log_id",
        "telemetry_metric": "metric_id",
        "service_status": "status_id",
        "operator_note": None,
        "application_request": None,
    }.get(source_kind)
    raw = evidence.get(field) if field else None
    if raw is None:
        if source_kind in {"telemetry_log", "telemetry_metric"}:
            raise ValueError(f"{source_kind} evidence is missing its source record ID.")
        return None
    if type(raw) is not int or raw <= 0:
        raise ValueError("Evidence source record ID must be a positive integer.")
    return raw


def _evidence_snapshot(evidence: dict, source_kind: str) -> tuple[dict, str, int | None, datetime]:
    observed_at = _parse_timestamp(evidence.get("timestamp"))
    if observed_at is None:
        raise ValueError("Evidence requires a valid timestamp.")
    source_record_id = _source_record_id(evidence, source_kind)
    snapshot = {key: evidence[key] for key in _SNAPSHOT_FIELDS if key in evidence}
    if "message" in snapshot and isinstance(snapshot["message"], str):
        snapshot["message"] = snapshot["message"][:4000]
    if "error_details" in snapshot and isinstance(snapshot["error_details"], str):
        snapshot["error_details"] = snapshot["error_details"][:2000]
    if "value" in snapshot and isinstance(snapshot["value"], str):
        snapshot["value"] = snapshot["value"][:1000]
    safe = _json_object(snapshot)
    canonical = json.dumps(safe, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    evidence_key = (
        f"{source_kind}:{source_record_id}"
        if source_record_id is not None
        else f"{source_kind}:sha256:{digest}"
    )
    return safe, evidence_key, source_record_id, observed_at


def _cursor_incident(cursor, sql: str, params: tuple) -> dict | None:
    cursor.execute(sql, params)
    return _row_dict(cursor.fetchone())


def _load_incident_evidence(cursor, incident_id: uuid.UUID) -> list[dict]:
    cursor.execute(
        """SELECT evidence_id, evidence_key, source_kind, source_record_id,
                  observed_at, service_name, namespace, pod_name, snapshot,
                  content_hash, captured_at
           FROM public.incident_evidence
           WHERE incident_id = %s ORDER BY observed_at, evidence_id""",
        (incident_id,),
    )
    names = (
        "evidence_id", "evidence_key", "source_kind", "source_record_id",
        "observed_at", "service_name", "namespace", "pod_name", "snapshot",
        "content_hash", "captured_at",
    )
    return [dict(row) if isinstance(row, dict) else dict(zip(names, row)) for row in cursor.fetchall()]


def _insert_event(
    cursor,
    *,
    incident_id: uuid.UUID,
    idempotency_key: str,
    event_type: str,
    from_status: str | None,
    to_status: str | None,
    actor: str,
    occurred_at: datetime,
    details: dict | None = None,
) -> tuple[int | None, bool]:
    safe_details = _json_object(details or {})
    cursor.execute(
        """
        INSERT INTO public.incident_events
            (incident_id, idempotency_key, event_type, from_status, to_status,
             actor, occurred_at, details)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)
        ON CONFLICT (incident_id, idempotency_key) DO NOTHING
        RETURNING event_id
        """,
        (
            incident_id, idempotency_key, event_type, from_status, to_status,
            actor, occurred_at, json.dumps(safe_details, ensure_ascii=False),
        ),
    )
    row = cursor.fetchone()
    if row is not None:
        return row[0], True
    cursor.execute(
        """SELECT event_id, event_type, from_status, to_status, details
           FROM public.incident_events
           WHERE incident_id = %s AND idempotency_key = %s""",
        (incident_id, idempotency_key),
    )
    existing = cursor.fetchone()
    if existing is None:
        raise IncidentLifecycleError("Event idempotency conflict could not be resolved.")
    if existing[1:4] != (event_type, from_status, to_status):
        raise IncidentConflict("Idempotency key was already used for a different event.")
    return existing[0], False


def _insert_evidence(cursor, incident_id: uuid.UUID, evidence: dict, captured_at: datetime) -> tuple[str, bool, datetime]:
    source_kind = _source_kind(evidence)
    snapshot, evidence_key, source_record_id, observed_at = _evidence_snapshot(
        evidence, source_kind
    )
    snapshot_json = json.dumps(snapshot, ensure_ascii=False, sort_keys=True)
    digest = hashlib.sha256(
        json.dumps(snapshot, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    cursor.execute(
        """
        INSERT INTO public.incident_evidence
            (evidence_id, incident_id, evidence_key, source_kind, source_record_id,
             observed_at, service_name, namespace, pod_name, snapshot, content_hash,
             captured_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
        ON CONFLICT (incident_id, evidence_key) DO NOTHING
        RETURNING evidence_id
        """,
        (
            uuid.uuid4(), incident_id, evidence_key, source_kind, source_record_id,
            observed_at, evidence.get("service") or evidence.get("service_name"),
            evidence.get("namespace"), evidence.get("pod_name"), snapshot_json,
            digest, captured_at,
        ),
    )
    row = cursor.fetchone()
    if row is not None:
        return evidence_key, True, observed_at
    cursor.execute(
        """SELECT content_hash FROM public.incident_evidence
           WHERE incident_id = %s AND evidence_key = %s""",
        (incident_id, evidence_key),
    )
    existing = cursor.fetchone()
    if existing is None or existing[0] != digest:
        raise IncidentConflict("Evidence key already exists with a different immutable snapshot.")
    return evidence_key, False, observed_at


def _attach_evidence(cursor, incident_id: uuid.UUID, status: str, evidence_items: list, captured_at: datetime) -> tuple[int, datetime | None]:
    inserted = 0
    latest = None
    for item in evidence_items:
        if not isinstance(item, dict):
            continue
        evidence_key, created, observed_at = _insert_evidence(
            cursor, incident_id, item, captured_at
        )
        latest = observed_at if latest is None else max(latest, observed_at)
        if created:
            inserted += 1
            _insert_event(
                cursor,
                incident_id=incident_id,
                idempotency_key=f"evidence_added:{evidence_key}",
                event_type="evidence_added",
                from_status=status,
                to_status=status,
                actor="detector",
                occurred_at=captured_at,
                details={"evidence_key": evidence_key},
            )
    return inserted, latest


def _candidate_times(candidate: dict, now: datetime) -> tuple[datetime, datetime]:
    values = [
        _parse_timestamp(candidate.get("started_at")),
        _parse_timestamp(candidate.get("latest_event_at")),
    ]
    values.extend(
        _parse_timestamp(item.get("timestamp"))
        for item in (candidate.get("evidence") or [])
        if isinstance(item, dict)
    )
    times = [value for value in values if value is not None]
    if not times:
        raise ValueError("Incident candidate has no valid source timestamp.")
    if any(value > now for value in times):
        raise ValueError("Incident candidate contains a future-dated event.")
    return min(times), max(times)


def _candidate_values(candidate: dict) -> tuple:
    service = _normalize(candidate.get("affected_service"))
    namespace = _normalize(candidate.get("namespace"))
    if not service or not namespace:
        raise ValueError("Incident candidate requires a service and namespace.")
    trust_status = candidate.get("trust_status")
    if not isinstance(trust_status, str) or trust_status not in {
        "sufficient", "insufficient", "unavailable",
    }:
        trust_status = None
    source = _normalize(candidate.get("detection_source")) or "telemetry_rules"
    explanation = candidate.get("explanation")
    if explanation is not None:
        explanation = redact_sensitive_data(str(explanation))[:10000]
    ai_explanation = candidate.get("ai_explanation")
    if ai_explanation is None:
        ai_explanation = candidate.get("llm_explanation")
    if ai_explanation in ("null", "None", ""):
        ai_explanation = None
    elif ai_explanation is not None:
        ai_explanation = redact_sensitive_data(str(ai_explanation))[:10000]
    return (
        service,
        _candidate_component(candidate) or None,
        namespace,
        redact_sensitive_data(candidate.get("root_cause")) if candidate.get("root_cause") else None,
        _safe_confidence(candidate.get("confidence")),
        _safe_trust_score(candidate.get("trust_score")),
        trust_status,
        source,
        explanation,
        ai_explanation,
    )


class IncidentLifecycleService:
    """Transactional store for existing detector candidates and lifecycle changes."""

    def __init__(
        self,
        *,
        connection_factory: Callable = get_connection,
        clock: Callable[[], datetime] | None = None,
        recurrence_horizon_minutes: int = DEFAULT_RECURRENCE_HORIZON_MINUTES,
        run_lookup: Callable[[str], Any] | None = None,
        use_advisory_lock: bool = True,
    ):
        if type(recurrence_horizon_minutes) is not int or recurrence_horizon_minutes <= 0:
            raise ValueError("recurrence_horizon_minutes must be a positive integer.")
        self.connection_factory = connection_factory
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.recurrence_horizon_minutes = recurrence_horizon_minutes
        self.run_lookup = run_lookup
        self.use_advisory_lock = use_advisory_lock
        self._local_lock = threading.Lock()

    def reconcile_candidates(self, candidates: list[dict]) -> dict:
        """Persist one candidate batch atomically, skipping if another worker owns the tick."""
        if not isinstance(candidates, list):
            raise ValueError("candidates must be a list.")
        if not self._local_lock.acquire(blocking=False):
            return {"acquired": False, "persisted": 0, "skipped": True, "incidents": []}
        connection = None
        try:
            connection = self.connection_factory()
            cursor = connection.cursor()
            try:
                if self.use_advisory_lock:
                    cursor.execute("SELECT pg_try_advisory_xact_lock(%s)", (RECONCILIATION_LOCK_KEY,))
                    lock_row = cursor.fetchone()
                    if not lock_row or not lock_row[0]:
                        connection.rollback()
                        return {"acquired": False, "persisted": 0, "skipped": True, "incidents": []}
                now = _parse_timestamp(self.clock())
                if now is None:
                    raise ValueError("Clock must return a valid timestamp.")
                result = [self._upsert_candidate(cursor, candidate, now) for candidate in candidates]
                connection.commit()
                return {"acquired": True, "persisted": len(result), "skipped": False, "incidents": result}
            except Exception:
                connection.rollback()
                raise
            finally:
                cursor.close()
        finally:
            if connection is not None:
                connection.close()
            self._local_lock.release()

    def verify_schema(self) -> dict:
        """Read-only compatibility check for migration 003; never applies DDL."""
        required_columns = {
            "incidents": set(_INCIDENT_COLUMNS),
            "incident_evidence": {
                "evidence_id", "incident_id", "evidence_key", "source_kind",
                "source_record_id", "observed_at", "service_name", "namespace",
                "pod_name", "snapshot", "content_hash", "captured_at",
            },
            "incident_events": {
                "event_id", "incident_id", "idempotency_key", "event_type",
                "from_status", "to_status", "actor", "occurred_at", "details",
            },
            "incident_failure_injection_runs": {
                "incident_id", "run_id", "link_kind", "linked_at", "linked_by", "rationale",
            },
        }
        connection = self.connection_factory()
        try:
            cursor = connection.cursor()
            try:
                cursor.execute(
                    """SELECT table_name, column_name
                       FROM information_schema.columns
                       WHERE table_schema = 'public' AND table_name = ANY(%s)""",
                    (list(required_columns),),
                )
                columns = {}
                for table_name, column_name in cursor.fetchall():
                    columns.setdefault(table_name, set()).add(column_name)
                missing_columns = {
                    table: sorted(required - columns.get(table, set()))
                    for table, required in required_columns.items()
                    if required - columns.get(table, set())
                }
                cursor.execute(
                    """SELECT indexname FROM pg_indexes
                       WHERE schemaname = 'public' AND indexname = ANY(%s)""",
                    ([
                        "uq_incidents_active_dedup_key",
                        "incident_evidence_incident_id_evidence_key_key",
                        "incident_events_incident_id_idempotency_key_key",
                        "ix_incidents_status_updated",
                        "ix_incidents_service_namespace_evidence",
                        "ix_incidents_dedup_key",
                        "ix_incident_evidence_incident_time",
                        "ix_incident_evidence_source_record",
                        "ix_incident_events_incident_time",
                        "ix_incident_failure_runs_run_id",
                        "incident_failure_injection_runs_pkey",
                    ],),
                )
                indexes = {row[0] for row in cursor.fetchall()}
                expected_indexes = {
                    "uq_incidents_active_dedup_key",
                    "incident_evidence_incident_id_evidence_key_key",
                    "incident_events_incident_id_idempotency_key_key",
                    "ix_incidents_status_updated",
                    "ix_incidents_service_namespace_evidence",
                    "ix_incidents_dedup_key",
                    "ix_incident_evidence_incident_time",
                    "ix_incident_evidence_source_record",
                    "ix_incident_events_incident_time",
                    "ix_incident_failure_runs_run_id",
                    "incident_failure_injection_runs_pkey",
                }
                cursor.execute(
                    """SELECT EXISTS (
                         SELECT 1 FROM pg_trigger
                         WHERE tgrelid = 'public.incident_evidence'::regclass
                           AND tgname = 'trg_incident_evidence_immutable'
                           AND NOT tgisinternal
                       )"""
                )
                trigger_row = cursor.fetchone()
                trigger_ready = bool(trigger_row and trigger_row[0])
                connection.commit()
            except Exception:
                connection.rollback()
                raise
            finally:
                cursor.close()
        finally:
            connection.close()
        missing_indexes = sorted(expected_indexes - indexes)
        if missing_columns or missing_indexes or not trigger_ready:
            raise IncidentSchemaUnavailable(
                "Migration 003 schema is missing required objects "
                f"(columns={missing_columns}, indexes={missing_indexes}, "
                f"evidence_immutability_trigger={trigger_ready})."
            )
        return {"ready": True, "tables": sorted(required_columns)}

    def list_incidents(
        self, *, status: str | None = None, service: str | None = None,
        namespace: str | None = None, since: datetime | str | None = None,
        limit: int = 50, cursor_token: str | None = None,
    ) -> dict:
        if status not in (None, "", "all") and status not in (*STATUSES, "active"):
            raise ValueError("Unsupported incident status filter.")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100.")
        since_time = _parse_timestamp(since) if since is not None else None
        if since is not None and since_time is None:
            raise ValueError("since must be a valid timestamp.")
        cursor_position = _decode_cursor(cursor_token) if cursor_token else None

        def operation(db_cursor):
            conditions = []
            params = []
            if status == "active":
                conditions.append("status IN ('detected','investigating')")
            elif status and status != "all":
                conditions.append("status = %s")
                params.append(status)
            if service:
                conditions.append("affected_service = %s")
                params.append(_normalize(service))
            if namespace:
                conditions.append("namespace = %s")
                params.append(_normalize(namespace))
            if since_time:
                conditions.append("last_evidence_at >= %s")
                params.append(since_time)
            if cursor_position:
                conditions.append("(created_at, incident_id) < (%s, %s)")
                params.extend(cursor_position)
            where = " WHERE " + " AND ".join(conditions) if conditions else ""
            db_cursor.execute(
                _INCIDENT_SELECT + where +
                " ORDER BY created_at DESC, incident_id DESC LIMIT %s",
                (*params, limit + 1),
            )
            rows = [_row_dict(row) for row in db_cursor.fetchall()]
            more = len(rows) > limit
            rows = rows[:limit]
            next_cursor = _encode_cursor(rows[-1]) if more and rows else None
            return {"items": rows, "next_cursor": next_cursor}

        return self._transaction(operation)

    def get_incident(self, incident_id: str | uuid.UUID) -> dict | None:
        incident_id = uuid.UUID(str(incident_id))

        def operation(cursor):
            return _cursor_incident(
                cursor, _INCIDENT_SELECT + " WHERE incident_id = %s", (incident_id,)
            )

        return self._transaction(operation)

    def get_history(self, incident_id: str | uuid.UUID) -> list[dict]:
        incident_id = uuid.UUID(str(incident_id))

        def operation(cursor):
            if _cursor_incident(
                cursor, _INCIDENT_SELECT + " WHERE incident_id = %s", (incident_id,)
            ) is None:
                raise IncidentNotFound("Incident was not found.")
            cursor.execute(
                """SELECT event_id, idempotency_key, event_type, from_status,
                          to_status, actor, occurred_at, details
                   FROM public.incident_events
                   WHERE incident_id = %s ORDER BY occurred_at, event_id""",
                (incident_id,),
            )
            names = (
                "event_id", "idempotency_key", "event_type", "from_status",
                "to_status", "actor", "occurred_at", "details",
            )
            return [dict(row) if isinstance(row, dict) else dict(zip(names, row)) for row in cursor.fetchall()]

        return self._transaction(operation)

    def get_evidence(self, incident_id: str | uuid.UUID) -> list[dict]:
        incident_id = uuid.UUID(str(incident_id))

        def operation(cursor):
            if _cursor_incident(
                cursor, _INCIDENT_SELECT + " WHERE incident_id = %s", (incident_id,)
            ) is None:
                raise IncidentNotFound("Incident was not found.")
            return _load_incident_evidence(cursor, incident_id)

        return self._transaction(operation)

    def _upsert_candidate(self, cursor, candidate: dict, now: datetime) -> dict:
        if not isinstance(candidate, dict):
            raise ValueError("Each incident candidate must be an object.")
        first_seen, last_seen = _candidate_times(candidate, now)
        values = _candidate_values(candidate)
        base_dedup = canonical_dedup_key(candidate)
        dedup_key = base_dedup
        is_persistent_eligible = candidate.get("is_persistent_eligible", True)

        # Active incident lookup strategy:
        # 1. Match by source log IDs: if candidate logs are already attached to an active incident,
        # attach to that incident rather than creating duplicates from sliding-window overlap.
        # Shared contextual logs are not treated as unique incident identity; only active incidents
        # in the same namespace, service, and affected component are matched.
        active = None
        cand_log_ids = [
            item.get("log_id") or item.get("source_record_id")
            for item in (candidate.get("evidence") or [])
            if isinstance(item, dict)
            and item.get("type") in ("log", "telemetry_log")
            and (item.get("log_id") or item.get("source_record_id"))
        ]
        cand_log_ids = [lid for lid in cand_log_ids if type(lid) is int and lid > 0]

        failure_log_ids = [
            item.get("log_id") or item.get("source_record_id")
            for item in (candidate.get("evidence") or [])
            if isinstance(item, dict)
            and item.get("type") in ("log", "telemetry_log")
            and item.get("evidence_role") != "shared_context"
            and (item.get("log_id") or item.get("source_record_id"))
        ]
        failure_log_ids = [lid for lid in failure_log_ids if type(lid) is int and lid > 0]
        match_log_ids = failure_log_ids if failure_log_ids else cand_log_ids

        cand_component = _candidate_component(candidate)
        cand_service = _normalize(candidate.get("affected_service"))
        cand_ns = _normalize(candidate.get("namespace"))

        if match_log_ids:
            try:
                cursor.execute(
                    _INCIDENT_SELECT + """
                    WHERE incident_id IN (
                        SELECT incident_id FROM public.incident_evidence
                        WHERE source_kind = 'telemetry_log'
                          AND source_record_id = ANY(%s)
                    )
                    AND namespace = %s
                    AND affected_service = %s
                    AND COALESCE(affected_component, '') = COALESCE(%s, '')
                    AND status IN ('detected', 'investigating')
                    ORDER BY created_at DESC LIMIT 1 FOR UPDATE
                    """,
                    (match_log_ids, cand_ns, cand_service, cand_component),
                )
                matched_by_log = cursor.fetchone()
                if matched_by_log:
                    active = _row_dict(matched_by_log)
                    dedup_key = active["dedup_key"]
            except Exception:
                active = None

        # 2. Check for active incident with exact base_dedup
        active_base = None
        if active is None:
            active_base = _cursor_incident(
                cursor,
                _INCIDENT_SELECT + " WHERE dedup_key = %s AND status IN ('detected','investigating') FOR UPDATE",
                (base_dedup,),
            )
            if active_base is not None:
                time_gap = (first_seen - active_base["last_evidence_at"]).total_seconds()
                # If active_base is ongoing (not recovery-verified and within recurrence horizon), use it
                if active_base.get("recovery_status") != "verified" and time_gap <= self.recurrence_horizon_minutes * 60:
                    active = active_base
                    dedup_key = active["dedup_key"]

        # 3. Check for recent active incident matching namespace, affected_service, affected_component
        if active is None:
            cand_component = _candidate_component(candidate)
            cursor.execute(
                _INCIDENT_SELECT + """
                WHERE namespace = %s AND affected_service = %s
                  AND COALESCE(affected_component, '') = COALESCE(%s, '')
                  AND status IN ('detected','investigating')
                ORDER BY created_at DESC LIMIT 1 FOR UPDATE
                """,
                (_normalize(candidate.get("namespace")),
                 _normalize(candidate.get("affected_service")),
                 cand_component),
            )
            active_match = cursor.fetchone()
            if active_match is not None:
                matched_incident = _row_dict(active_match)
                time_gap = (first_seen - matched_incident["last_evidence_at"]).total_seconds()
                cand_failure_type = _normalize(candidate.get("failure_type"))
                is_same_failure = (
                    matched_incident.get("root_cause_hypothesis") == values[3]
                    and cand_failure_type != "different_failure"
                )
                if (
                    is_same_failure
                    and matched_incident.get("recovery_status") != "verified"
                    and time_gap <= self.recurrence_horizon_minutes * 60
                ):
                    active = matched_incident
                    dedup_key = active["dedup_key"]

        # Episode boundary check:
        # Genuinely independent episodes must be kept separate.
        # But late evidence or sliding-window tail from a recovery-verified episode
        # must update the existing incident rather than spawning duplicate incidents.
        is_same_episode = True
        if active is not None:
            if active.get("recovery_status") == "verified":
                recovery_time = active.get("recovery_verified_at") or active["last_evidence_at"]
                has_new_failure_after_recovery = last_seen > recovery_time and (last_seen - recovery_time).total_seconds() > 30
                if has_new_failure_after_recovery:
                    is_same_episode = False
                else:
                    is_same_episode = True
            elif (first_seen - active["last_evidence_at"]).total_seconds() > self.recurrence_horizon_minutes * 60:
                is_same_episode = False

        # Evidence-based incident gating:
        # If candidate is ineligible for persistent storage and no active incident exists for this episode, skip DB insertion.
        if not is_persistent_eligible and (active is None or not is_same_episode):
            return {
                "incident_id": None,
                "created": False,
                "reopened": False,
                "skipped": True,
                "reason": candidate.get("gating_reason", "isolated_telemetry_warning"),
                "status": "skipped",
                "affected_service": values[0],
                "namespace": values[2],
            }

        created = False
        reopened = False

        if active is not None and is_same_episode:
            incident_id = active["incident_id"]
            status = active["status"]
        elif active is not None and not is_same_episode:
            # Active incident belongs to a previous episode. Do not append to it.
            # Start a new episode with a distinct episode dedup key so uq_incidents_active_dedup_key is respected.
            episode_salt = first_seen.strftime("%Y%m%d%H%M%S")
            dedup_key = canonical_dedup_key(candidate, episode_salt=episode_salt)
            incident_id = uuid.uuid4()
            status = "detected"
            created = True
            cursor.execute(
                """INSERT INTO public.incidents
                   (incident_id, dedup_key, affected_service, affected_component,
                    namespace, first_detected_at, last_evidence_at, status,
                    root_cause_hypothesis, confidence, trust_score, trust_status,
                    detection_source, recovery_status, recovery_verified_at,
                    resolved_at, resolved_by, resolution_kind, resolution_reason,
                    version, created_at, last_updated_at, explanation, ai_explanation,
                    analysis_method, ai_explanation_status, ai_explanation_generated_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, 'detected', %s, %s, %s,
                           %s, %s, 'not_verified', NULL, NULL, NULL, NULL, NULL,
                           1, %s, %s, %s, NULL, 'rules_only', NULL, NULL)""",
                (
                    incident_id, dedup_key, *values[:3], first_seen, last_seen,
                    *values[3:8], now, now, values[8],
                ),
            )
            _insert_event(
                cursor,
                incident_id=incident_id,
                idempotency_key="detected:v1",
                event_type="detected", from_status=None, to_status="detected",
                actor="detector", occurred_at=now,
                details={"dedup_key": dedup_key, "detection_source": values[7]},
            )
        else:
            resolved = _cursor_incident(
                cursor,
                _INCIDENT_SELECT + " WHERE dedup_key = %s AND status = 'resolved' ORDER BY resolved_at DESC LIMIT 1 FOR UPDATE",
                (dedup_key,),
            )
            can_reopen = bool(
                resolved
                and resolved["resolved_at"] is not None
                and last_seen > resolved["resolved_at"]
                and (last_seen - resolved["resolved_at"]).total_seconds()
                <= self.recurrence_horizon_minutes * 60
            )
            late_evidence = bool(
                resolved and resolved["resolved_at"] is not None and last_seen <= resolved["resolved_at"]
            )
            if can_reopen:
                incident_id = resolved["incident_id"]
                status = "investigating"
                reopened = True
                cursor.execute(
                    """UPDATE public.incidents
                       SET status = 'investigating', root_cause_hypothesis = %s,
                           confidence = %s, trust_score = %s, trust_status = %s,
                           explanation = COALESCE(%s, explanation),
                           recovery_status = 'not_verified', recovery_verified_at = NULL,
                           resolved_at = NULL, resolved_by = NULL, resolution_kind = NULL,
                           resolution_reason = NULL, last_evidence_at = GREATEST(last_evidence_at, %s),
                           last_updated_at = %s, version = version + 1
                       WHERE incident_id = %s""",
                    (values[3], values[4], values[5], values[6], values[8], last_seen, now, incident_id),
                )
                _insert_event(
                    cursor,
                    incident_id=incident_id,
                    idempotency_key=f"reopened:{resolved['version']}",
                    event_type="reopened", from_status="resolved", to_status="investigating",
                    actor="detector", occurred_at=now,
                    details={"dedup_key": dedup_key},
                )
            elif late_evidence:
                incident_id = resolved["incident_id"]
                status = "resolved"
            else:
                if active_base is not None:
                    episode_salt = first_seen.strftime("%Y%m%d%H%M%S")
                    dedup_key = canonical_dedup_key(candidate, episode_salt=episode_salt)
                else:
                    dedup_key = base_dedup
                incident_id = uuid.uuid4()
                status = "detected"
                created = True
                cursor.execute(
                    """INSERT INTO public.incidents
                       (incident_id, dedup_key, affected_service, affected_component,
                        namespace, first_detected_at, last_evidence_at, status,
                        root_cause_hypothesis, confidence, trust_score, trust_status,
                        detection_source, recovery_status, recovery_verified_at,
                        resolved_at, resolved_by, resolution_kind, resolution_reason,
                        version, created_at, last_updated_at, explanation, ai_explanation,
                        analysis_method, ai_explanation_status, ai_explanation_generated_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, 'detected', %s, %s, %s,
                               %s, %s, 'not_verified', NULL, NULL, NULL, NULL, NULL,
                               1, %s, %s, %s, NULL, 'rules_only', NULL, NULL)""",
                    (
                        incident_id, dedup_key, *values[:3], first_seen, last_seen,
                        *values[3:8], now, now, values[8],
                    ),
                )
                _insert_event(
                    cursor,
                    incident_id=incident_id,
                    idempotency_key="detected:v1",
                    event_type="detected", from_status=None, to_status="detected",
                    actor="detector", occurred_at=now,
                    details={"dedup_key": dedup_key, "detection_source": values[7]},
                )

        evidence_items = candidate.get("evidence") or []
        if not isinstance(evidence_items, list):
            raise ValueError("candidate evidence must be a list.")
        inserted, latest_evidence = _attach_evidence(
            cursor, incident_id, status, evidence_items, now
        )
        has_new_explanation = (
            values[8] is not None and (active is None or values[8] != active.get("explanation"))
        )
        if not created and not reopened and (inserted or has_new_explanation):
            cursor.execute(
                """UPDATE public.incidents
                   SET root_cause_hypothesis = %s, confidence = %s, trust_score = %s,
                       trust_status = %s,
                       explanation = COALESCE(%s, explanation),
                       last_evidence_at = GREATEST(last_evidence_at, %s),
                       last_updated_at = %s, version = version + 1
                   WHERE incident_id = %s""",
                (
                    values[3], values[4], values[5], values[6],
                    values[8],
                    latest_evidence or last_seen, now, incident_id,
                ),
            )
        row = _cursor_incident(
            cursor, _INCIDENT_SELECT + " WHERE incident_id = %s", (incident_id,)
        )
        if row is None:
            raise IncidentLifecycleError("Incident upsert did not produce a stored record.")
        row["created"] = created
        row["reopened"] = reopened
        row["new_evidence_count"] = inserted
        return row

    def _transaction(self, operation: Callable):
        connection = self.connection_factory()
        try:
            cursor = connection.cursor()
            try:
                result = operation(cursor)
                connection.commit()
                return result
            except Exception:
                connection.rollback()
                raise
            finally:
                cursor.close()
        finally:
            connection.close()

    @staticmethod
    def _load_incident(cursor, incident_id: uuid.UUID) -> dict:
        row = _cursor_incident(
            cursor, _INCIDENT_SELECT + " WHERE incident_id = %s FOR UPDATE", (incident_id,)
        )
        if row is None:
            raise IncidentNotFound("Incident was not found.")
        return row

    @staticmethod
    def _find_mutation_event(cursor, incident_id: uuid.UUID, event_key: str, event_type: str) -> dict | None:
        cursor.execute(
            """SELECT event_id, event_type, from_status, to_status, details
               FROM public.incident_events
               WHERE incident_id = %s AND idempotency_key = %s""",
            (incident_id, event_key),
        )
        row = cursor.fetchone()
        if row is None:
            return None
        if row[1] != event_type:
            raise IncidentConflict("Idempotency key was already used for a different operation.")
        return {"event_id": row[0], "from_status": row[2], "to_status": row[3], "details": row[4]}

    def transition_status(
        self,
        incident_id: str | uuid.UUID,
        target_status: str,
        *,
        expected_version: int,
        actor: str,
        idempotency_key: str,
        resolution_kind: str | None = None,
        resolution_reason: str | None = None,
    ) -> dict:
        incident_id = uuid.UUID(str(incident_id))
        if target_status not in STATUSES:
            raise InvalidTransition("Unsupported incident status.")
        if type(expected_version) is not int or expected_version <= 0:
            raise ValueError("expected_version must be a positive integer.")
        actor = str(actor or "").strip()
        idempotency_key = str(idempotency_key or "").strip()
        if not actor or not idempotency_key:
            raise ValueError("actor and idempotency_key are required.")
        actor = redact_sensitive_data(actor)
        if resolution_reason is not None:
            resolution_reason = redact_sensitive_data(str(resolution_reason))
        if len(idempotency_key) < 16:
            raise ValueError("idempotency_key must contain at least 16 characters.")

        def operation(cursor):
            event_type = "resolved" if target_status == "resolved" else "status_changed"
            event_key = f"operator:{event_type}:{idempotency_key}"
            prior = self._find_mutation_event(cursor, incident_id, event_key, event_type)
            current = self._load_incident(cursor, incident_id)
            if prior:
                details = prior.get("details") or {}
                requested = details.get("request_fingerprint") if isinstance(details, dict) else None
                fingerprint = _request_fingerprint(
                    target_status, resolution_kind, resolution_reason, expected_version
                )
                if requested != fingerprint:
                    raise IncidentConflict("Idempotency key was already used with different request fields.")
                return current
            if current["version"] != expected_version:
                raise IncidentConflict("Incident version is stale; reload before retrying.")
            old_status = current["status"]
            now = _parse_timestamp(self.clock())
            if now is None:
                raise ValueError("Clock must return a valid timestamp.")
            fingerprint = _request_fingerprint(
                target_status, resolution_kind, resolution_reason, expected_version
            )

            if target_status == "investigating" and old_status == "detected":
                cursor.execute(
                    """UPDATE public.incidents SET status = 'investigating',
                       last_updated_at = %s, version = version + 1
                       WHERE incident_id = %s""",
                    (now, incident_id),
                )
                event_type_for_insert = "status_changed"
            elif target_status == "resolved" and old_status in ACTIVE_STATUSES:
                if resolution_kind not in RESOLUTION_KINDS:
                    raise InvalidTransition("Resolution requires recovery_verified or manual kind.")
                if resolution_kind == "recovery_verified" and (
                    current["recovery_status"] != "verified"
                    or current["recovery_verified_at"] is None
                ):
                    raise InvalidTransition("Verified-recovery resolution requires independently recorded recovery verification.")
                if resolution_kind == "manual" and not str(resolution_reason or "").strip():
                    raise ValueError("Manual resolution requires a reason.")
                cursor.execute(
                    """UPDATE public.incidents SET status = 'resolved', resolved_at = %s,
                       resolved_by = %s, resolution_kind = %s, resolution_reason = %s,
                       last_updated_at = %s, version = version + 1
                       WHERE incident_id = %s""",
                    (now, actor, resolution_kind, resolution_reason, now, incident_id),
                )
                event_type_for_insert = "resolved"
            else:
                raise InvalidTransition(f"Cannot transition incident from {old_status} to {target_status}.")

            _insert_event(
                cursor,
                incident_id=incident_id,
                idempotency_key=event_key,
                event_type=event_type_for_insert,
                from_status=old_status, to_status=target_status,
                actor=actor, occurred_at=now,
                details={
                    "request_fingerprint": fingerprint,
                    "resolution_kind": resolution_kind,
                    "resolution_reason": resolution_reason,
                },
            )
            return self._load_incident(cursor, incident_id)

        return self._transaction(operation)

    def record_recovery_verification(
        self,
        incident_id: str | uuid.UUID,
        evidence: dict,
        *,
        verified_at: datetime | str,
        expected_version: int,
        actor: str,
        idempotency_key: str,
    ) -> dict:
        """Persist explicit independent recovery evidence; quiet telemetry is never sufficient."""
        incident_id = uuid.UUID(str(incident_id))
        verified_at = _parse_timestamp(verified_at)
        if verified_at is None:
            raise ValueError("verified_at must be a valid timestamp.")
        actor = str(actor or "").strip()
        idempotency_key = str(idempotency_key or "").strip()
        if not actor or len(idempotency_key) < 16:
            raise ValueError("actor and a 16-character idempotency_key are required.")
        actor = redact_sensitive_data(actor)
        if not isinstance(evidence, dict):
            raise ValueError("Independent recovery evidence is required.")
        rec_type = evidence.get("type") or "kubernetes_state"
        source_kind = evidence.get("source_kind") or SOURCE_KINDS.get(rec_type, "service_status")
        recovery_evidence = {
            **evidence,
            "type": rec_type,
            "timestamp": verified_at.isoformat(),
        }
        _, recovery_evidence_key, _, _ = _evidence_snapshot(
            recovery_evidence, source_kind
        )

        def operation(cursor):
            event_key = f"recovery_verified:{idempotency_key}"
            prior = self._find_mutation_event(cursor, incident_id, event_key, "evidence_added")
            current = self._load_incident(cursor, incident_id)
            if prior:
                prior_details = prior.get("details") or {}
                expected_details = {
                    "kind": "independent_recovery_verification",
                    "verified_at": verified_at.isoformat(),
                    "evidence_key": recovery_evidence_key,
                }
                if evidence.get("verification_type"):
                    expected_details["verification_type"] = evidence["verification_type"]
                if prior_details != expected_details:
                    raise IncidentConflict("Idempotency key was already used with different recovery evidence.")
                return current
            if current["version"] != expected_version:
                raise IncidentConflict("Incident version is stale; reload before retrying.")
            now = _parse_timestamp(self.clock())
            if now is None or verified_at > now or verified_at < current["first_detected_at"]:
                raise ValueError("Recovery verification timestamp is outside the incident timeline.")

            # Prior failure check:
            # A healthy dependency that was never observed failing is not marked as recovered.
            prior_evidence = _load_incident_evidence(cursor, incident_id)
            def _is_failure_item(item):
                snap = item.get("snapshot") or {}
                sev = str(snap.get("severity") or "").lower()
                status = snap.get("http_status")
                desired = snap.get("desired_replicas")
                ready = snap.get("ready_replicas")
                is_unready = (desired is not None and ready is not None and (desired == 0 or ready < desired))
                is_err = sev in ("error", "fatal", "critical") or (isinstance(status, int) and 500 <= status <= 599)
                msg = str(snap.get("message") or "").lower()
                has_failure_text = any(t in msg for t in ("error", "fail", "timeout", "unavailable", "refused", "reset", "exception"))
                if not sev and has_failure_text:
                    return True
                return is_unready or is_err or (sev not in ("info", "debug") and has_failure_text)

            has_prior_failure = any(_is_failure_item(item) for item in prior_evidence)
            if not has_prior_failure:
                raise ValueError("Recovery cannot be verified: no prior failure or outage was observed for this incident.")

            inserted, _ = _attach_evidence(
                cursor, incident_id, current["status"], [recovery_evidence], now
            )
            if inserted == 0:
                # A repeated recovery snapshot under a different request token
                # must not create a second verification event/version update.
                existing = current["recovery_status"] == "verified" and current["recovery_verified_at"] == verified_at
                if existing:
                    return current
            cursor.execute(
                """UPDATE public.incidents SET recovery_status = 'verified',
                   recovery_verified_at = %s, last_updated_at = %s,
                   version = version + 1 WHERE incident_id = %s""",
                (verified_at, now, incident_id),
            )
            _insert_event(
                cursor,
                incident_id=incident_id,
                idempotency_key=event_key,
                event_type="evidence_added",
                from_status=current["status"], to_status=current["status"],
                actor=actor, occurred_at=now,
                details={
                    "kind": "independent_recovery_verification",
                    "verified_at": verified_at.isoformat(),
                    "evidence_key": recovery_evidence_key,
                    **({"verification_type": evidence["verification_type"]} if evidence.get("verification_type") else {}),
                },
            )
            return self._load_incident(cursor, incident_id)

        return self._transaction(operation)

    def ingest_application_probe(
        self,
        incident_id: str | uuid.UUID,
        probe_data: dict,
        *,
        expected_version: int,
        actor: str,
        idempotency_key: str,
        min_observation_window_seconds: int = 60,
        telemetry_logs: list[dict] | None = None,
        evaluation_time: datetime | None = None,
    ) -> dict:
        """
        Validate and ingest an independent application probe for recovery verification.
        Validates route correlation, content verification, timestamp ordering, observation window,
        and absence of subsequent errors. Persists through an atomic version-guarded transaction.
        """
        from rca_engine.recovery_evaluator import validate_probe_evidence, _parse_ts

        incident_id = uuid.UUID(str(incident_id))
        actor = redact_sensitive_data(str(actor or "").strip())
        idempotency_key = str(idempotency_key or "").strip()
        if not actor or len(idempotency_key) < 16:
            raise ValueError("actor and a 16-character idempotency_key are required.")

        def operation(cursor):
            event_key = f"recovery_probe:{idempotency_key}"
            prior = self._find_mutation_event(cursor, incident_id, event_key, "evidence_added")
            current = self._load_incident(cursor, incident_id)
            if prior:
                return current
            if current["version"] != expected_version:
                raise IncidentConflict("Incident version is stale; reload before retrying.")
            if current["status"] not in ("detected", "investigating"):
                raise IncidentLifecycleError(f"Cannot ingest recovery probe for incident in '{current['status']}' state.")

            prior_evidence = _load_incident_evidence(cursor, incident_id)
            valid, reason, missing, rec_evidence = validate_probe_evidence(
                probe=probe_data,
                incident=current,
                prior_evidence=prior_evidence,
                telemetry_logs=telemetry_logs or [],
                min_observation_window_seconds=min_observation_window_seconds,
                evaluation_time=evaluation_time,
            )
            if not valid:
                raise ValueError(f"Recovery probe validation failed: {reason} (reasons: {missing})")

            now = _parse_timestamp(self.clock())
            probe_ts = _parse_ts(rec_evidence["timestamp"])

            rec_evidence_key, _, _ = _insert_evidence(cursor, incident_id, rec_evidence, now)
            cursor.execute(
                """UPDATE public.incidents
                   SET recovery_status = 'verified', recovery_verified_at = %s,
                       last_updated_at = %s, version = version + 1
                   WHERE incident_id = %s""",
                (probe_ts, now, incident_id),
            )
            _insert_event(
                cursor,
                incident_id=incident_id,
                idempotency_key=event_key,
                event_type="evidence_added",
                from_status=current["status"],
                to_status=current["status"],
                actor=actor,
                occurred_at=now,
                details={
                    "kind": "application_probe_recovery_verification",
                    "probe_id": str(probe_data.get("probe_id")),
                    "verification_type": "application_level",
                    "evidence_key": rec_evidence_key,
                    "request_path": rec_evidence["request_path"],
                    "verified_at": probe_ts.isoformat(),
                },
            )
            return self._load_incident(cursor, incident_id)

        return self._transaction(operation)

    def link_failure_injection_run(
        self,
        incident_id: str | uuid.UUID,
        run_id: str,
        *,
        link_kind: str,
        linked_by: str,
        rationale: str | None = None,
    ) -> dict:
        incident_id = uuid.UUID(str(incident_id))
        run_id = str(run_id or "").strip()
        linked_by = str(linked_by or "").strip()
        rationale = str(rationale or "").strip() or None
        if not run_id or not linked_by or link_kind not in LINK_KINDS:
            raise ValueError("run_id, linked_by and an allowed link_kind are required.")
        if link_kind == "operator_association" and rationale is None:
            raise ValueError("operator_association requires a rationale.")
        linked_by = redact_sensitive_data(linked_by)
        rationale = redact_sensitive_data(rationale) if rationale else None
        if self.run_lookup is None:
            raise RunLookupUnavailable("Failure-injection run lookup is not configured.")
        try:
            run_exists = self.run_lookup(run_id)
        except Exception as exc:
            raise RunLookupUnavailable("Failure-injection run history is unavailable.") from exc
        if not run_exists:
            raise IncidentNotFound("Failure-injection run was not found in local run history.")
        linked_at = _parse_timestamp(self.clock())
        if linked_at is None:
            raise ValueError("Clock must return a valid timestamp.")

        def operation(cursor):
            self._load_incident(cursor, incident_id)
            cursor.execute(
                """INSERT INTO public.incident_failure_injection_runs
                   (incident_id, run_id, link_kind, linked_at, linked_by, rationale)
                   VALUES (%s, %s, %s, %s, %s, %s)
                   ON CONFLICT (incident_id, run_id) DO NOTHING
                   RETURNING incident_id, run_id, link_kind, linked_at, linked_by, rationale""",
                (incident_id, run_id, link_kind, linked_at, linked_by, rationale),
            )
            row = cursor.fetchone()
            if row is not None:
                return _association_dict(row, created=True)
            cursor.execute(
                """SELECT incident_id, run_id, link_kind, linked_at, linked_by, rationale
                   FROM public.incident_failure_injection_runs
                   WHERE incident_id = %s AND run_id = %s""",
                (incident_id, run_id),
            )
            existing = cursor.fetchone()
            if existing is None:
                raise IncidentLifecycleError("Run association idempotency conflict could not be resolved.")
            if (
                existing[2] != link_kind
                or existing[4] != linked_by
                or existing[5] != rationale
            ):
                raise IncidentConflict("Run ID is already associated with different link details.")
            return _association_dict(existing, created=False)

        return self._transaction(operation)

    def list_failure_injection_runs(self, incident_id: str | uuid.UUID) -> list[dict]:
        incident_id = uuid.UUID(str(incident_id))

        def operation(cursor):
            self._load_incident(cursor, incident_id)
            cursor.execute(
                """SELECT incident_id, run_id, link_kind, linked_at, linked_by, rationale
                   FROM public.incident_failure_injection_runs
                   WHERE incident_id = %s ORDER BY linked_at, run_id""",
                (incident_id,),
            )
            return [_association_dict(row, created=False) for row in cursor.fetchall()]

        return self._transaction(operation)

    def update_ai_explanation(
        self,
        incident_id: str | uuid.UUID,
        ai_explanation: str,
        expected_version: int,
        analysis_method: str = "rules+ollama",
        status: str = "completed",
    ) -> dict:
        incident_id = uuid.UUID(str(incident_id))
        if type(expected_version) is not int or expected_version <= 0:
            raise ValueError("expected_version must be a positive integer.")
        clean_explanation = redact_sensitive_data(str(ai_explanation or "")).strip()[:10000]
        if not clean_explanation:
            raise ValueError("ai_explanation cannot be empty.")

        def operation(cursor):
            current = self._load_incident(cursor, incident_id)
            event_key = f"ollama:explanation:v{expected_version}"
            prior = self._find_mutation_event(cursor, incident_id, event_key, "evidence_added")
            if prior:
                return current
            if current["version"] != expected_version:
                raise IncidentConflict(
                    f"Incident version {current['version']} differs from expected version {expected_version}; stale LLM explanation rejected."
                )
            now = _parse_timestamp(self.clock())
            if now is None:
                raise ValueError("Clock must return a valid timestamp.")

            cursor.execute(
                """UPDATE public.incidents
                   SET ai_explanation = %s,
                       analysis_method = %s,
                       ai_explanation_status = %s,
                       ai_explanation_generated_at = %s,
                       last_updated_at = %s,
                       version = version + 1
                   WHERE incident_id = %s AND version = %s""",
                (
                    clean_explanation,
                    analysis_method,
                    status,
                    now,
                    now,
                    incident_id,
                    expected_version,
                ),
            )
            _insert_event(
                cursor,
                incident_id=incident_id,
                idempotency_key=event_key,
                event_type="evidence_added",
                from_status=current["status"],
                to_status=current["status"],
                actor="ollama_worker",
                occurred_at=now,
                details={
                    "kind": "ai_explanation_added",
                    "version": expected_version,
                    "analysis_method": analysis_method,
                    "status": status,
                    "explanation_length": len(clean_explanation),
                },
            )
            return self._load_incident(cursor, incident_id)

        return self._transaction(operation)

    def update_ai_explanation_status(
        self,
        incident_id: str | uuid.UUID,
        expected_version: int,
        status: str,
        error_reason: str | None = None,
    ) -> dict:
        incident_id = uuid.UUID(str(incident_id))
        if type(expected_version) is not int or expected_version <= 0:
            raise ValueError("expected_version must be a positive integer.")

        def operation(cursor):
            current = self._load_incident(cursor, incident_id)
            if current["version"] != expected_version:
                return current
            now = _parse_timestamp(self.clock())
            cursor.execute(
                """UPDATE public.incidents
                   SET ai_explanation_status = %s,
                       last_updated_at = %s
                   WHERE incident_id = %s AND version = %s""",
                (status, now, incident_id, expected_version),
            )
            if error_reason:
                event_key = f"ollama:status_{status}:v{expected_version}"
                _insert_event(
                    cursor,
                    incident_id=incident_id,
                    idempotency_key=event_key,
                    event_type="evidence_added",
                    from_status=current["status"],
                    to_status=current["status"],
                    actor="ollama_worker",
                    occurred_at=now,
                    details={"kind": "ai_explanation_failed", "version": expected_version, "status": status, "reason": redact_sensitive_data(str(error_reason))[:500]},
                )
            return self._load_incident(cursor, incident_id)

        return self._transaction(operation)


def _association_dict(row, *, created: bool) -> dict:
    keys = ("incident_id", "run_id", "link_kind", "linked_at", "linked_by", "rationale")
    result = dict(row) if isinstance(row, dict) else dict(zip(keys, row))
    result["created"] = created
    result["causation_claim"] = False
    return result


def _encode_cursor(incident: dict) -> str:
    payload = json.dumps([
        _parse_timestamp(incident["created_at"]).isoformat(),
        str(incident["incident_id"]),
    ], separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def _decode_cursor(value: str) -> tuple[datetime, uuid.UUID]:
    if not isinstance(value, str) or len(value) > 512:
        raise ValueError("Invalid incident page cursor.")
    try:
        padding = "=" * (-len(value) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(value + padding))
        if not isinstance(decoded, list) or len(decoded) != 2:
            raise ValueError
        timestamp = _parse_timestamp(decoded[0])
        incident_id = uuid.UUID(decoded[1])
    except (ValueError, TypeError, binascii.Error, json.JSONDecodeError) as exc:
        raise ValueError("Invalid incident page cursor.") from exc
    if timestamp is None:
        raise ValueError("Invalid incident page cursor.")
    return timestamp, incident_id


def _request_fingerprint(target_status, resolution_kind, resolution_reason, expected_version):
    payload = json.dumps(
        [target_status, resolution_kind, resolution_reason, expected_version],
        ensure_ascii=False, separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
