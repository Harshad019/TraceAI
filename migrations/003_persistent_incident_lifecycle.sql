-- Additive persistence for incident lifecycle, evidence snapshots and run links.
-- This migration does not alter or delete telemetry tables or records.
BEGIN;

CREATE TABLE IF NOT EXISTS public.incidents (
    incident_id UUID PRIMARY KEY,
    dedup_key TEXT NOT NULL CHECK (dedup_key ~ '^[0-9a-f]{64}$'),
    affected_service TEXT NOT NULL CHECK (length(trim(affected_service)) > 0),
    affected_component TEXT,
    namespace TEXT NOT NULL CHECK (length(trim(namespace)) > 0),
    first_detected_at TIMESTAMPTZ NOT NULL,
    last_evidence_at TIMESTAMPTZ NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('detected', 'investigating', 'resolved')),
    root_cause_hypothesis TEXT,
    confidence NUMERIC(4, 3) CHECK (confidence BETWEEN 0 AND 1),
    trust_score SMALLINT CHECK (trust_score BETWEEN 0 AND 100),
    trust_status TEXT CHECK (
        trust_status IS NULL OR trust_status IN ('sufficient', 'insufficient', 'unavailable')
    ),
    detection_source TEXT NOT NULL CHECK (length(trim(detection_source)) > 0),
    recovery_status TEXT NOT NULL DEFAULT 'unknown'
        CHECK (recovery_status IN ('unknown', 'not_verified', 'verified')),
    recovery_verified_at TIMESTAMPTZ,
    resolved_at TIMESTAMPTZ,
    resolved_by TEXT,
    resolution_kind TEXT CHECK (resolution_kind IN ('recovery_verified', 'manual')),
    resolution_reason TEXT,
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at TIMESTAMPTZ NOT NULL,
    last_updated_at TIMESTAMPTZ NOT NULL,

    CHECK (first_detected_at <= last_evidence_at),
    CHECK (created_at <= last_updated_at),
    CHECK (last_evidence_at <= last_updated_at),
    CHECK (
        (recovery_status = 'verified') = (recovery_verified_at IS NOT NULL)
    ),
    CHECK (
        recovery_verified_at IS NULL OR
        (recovery_verified_at >= first_detected_at AND recovery_verified_at <= last_updated_at)
    ),
    CHECK ((status = 'resolved') = (resolved_at IS NOT NULL)),
    CHECK ((status = 'resolved') = (resolution_kind IS NOT NULL)),
    CHECK (
        resolved_at IS NULL OR
        (resolved_at >= first_detected_at AND resolved_at <= last_updated_at)
    ),
    CHECK (
        status <> 'resolved' OR length(trim(COALESCE(resolved_by, ''))) > 0
    ),
    CHECK (
        resolution_kind <> 'recovery_verified' OR recovery_status = 'verified'
    ),
    CHECK (
        resolution_kind <> 'manual' OR
        (length(trim(COALESCE(resolved_by, ''))) > 0 AND
         length(trim(COALESCE(resolution_reason, ''))) > 0)
    ),
    CHECK (
        status = 'resolved' OR (resolved_by IS NULL AND resolution_reason IS NULL)
    )
);

-- At most one currently active incident may exist for a canonical dedup key.
CREATE UNIQUE INDEX IF NOT EXISTS uq_incidents_active_dedup_key
    ON public.incidents (dedup_key)
    WHERE status IN ('detected', 'investigating');

CREATE INDEX IF NOT EXISTS ix_incidents_status_updated
    ON public.incidents (status, last_updated_at DESC);

CREATE INDEX IF NOT EXISTS ix_incidents_service_namespace_evidence
    ON public.incidents (namespace, affected_service, last_evidence_at DESC);

CREATE INDEX IF NOT EXISTS ix_incidents_dedup_key
    ON public.incidents (dedup_key);

CREATE TABLE IF NOT EXISTS public.incident_evidence (
    evidence_id UUID PRIMARY KEY,
    incident_id UUID NOT NULL
        REFERENCES public.incidents (incident_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    evidence_key TEXT NOT NULL CHECK (length(trim(evidence_key)) > 0),
    source_kind TEXT NOT NULL CHECK (
        source_kind IN ('telemetry_log', 'telemetry_metric', 'service_status', 'operator_note')
    ),
    source_record_id BIGINT CHECK (source_record_id IS NULL OR source_record_id > 0),
    observed_at TIMESTAMPTZ NOT NULL,
    service_name TEXT,
    namespace TEXT,
    pod_name TEXT,
    snapshot JSONB NOT NULL CHECK (jsonb_typeof(snapshot) = 'object'),
    content_hash TEXT NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    captured_at TIMESTAMPTZ NOT NULL,

    UNIQUE (incident_id, evidence_key),
    CHECK (
        (source_kind = 'operator_note' AND source_record_id IS NULL) OR
        (source_kind IN ('telemetry_log', 'telemetry_metric') AND source_record_id IS NOT NULL) OR
        (source_kind = 'service_status' AND
         (source_record_id IS NULL OR source_record_id > 0))
    )
);

CREATE INDEX IF NOT EXISTS ix_incident_evidence_incident_time
    ON public.incident_evidence (incident_id, observed_at, evidence_id);

CREATE INDEX IF NOT EXISTS ix_incident_evidence_source_record
    ON public.incident_evidence (source_kind, source_record_id);

-- Snapshots are append-only so telemetry retention cannot change an RCA record.
CREATE OR REPLACE FUNCTION public.lightrca_003_prevent_incident_evidence_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'incident_evidence rows are immutable';
END;
$$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_trigger
        WHERE tgrelid = 'public.incident_evidence'::regclass
          AND tgname = 'trg_incident_evidence_immutable'
          AND NOT tgisinternal
    ) THEN
        CREATE TRIGGER trg_incident_evidence_immutable
            BEFORE UPDATE OR DELETE ON public.incident_evidence
            FOR EACH ROW
            EXECUTE FUNCTION public.lightrca_003_prevent_incident_evidence_mutation();
    END IF;
END;
$$;

CREATE TABLE IF NOT EXISTS public.incident_events (
    event_id BIGSERIAL PRIMARY KEY,
    incident_id UUID NOT NULL
        REFERENCES public.incidents (incident_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    idempotency_key TEXT NOT NULL CHECK (length(trim(idempotency_key)) > 0),
    event_type TEXT NOT NULL CHECK (
        event_type IN ('detected', 'evidence_added', 'status_changed', 'resolved', 'reopened')
    ),
    from_status TEXT CHECK (
        from_status IS NULL OR from_status IN ('detected', 'investigating', 'resolved')
    ),
    to_status TEXT CHECK (
        to_status IS NULL OR to_status IN ('detected', 'investigating', 'resolved')
    ),
    actor TEXT NOT NULL CHECK (length(trim(actor)) > 0),
    occurred_at TIMESTAMPTZ NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(details) = 'object'),

    UNIQUE (incident_id, idempotency_key),
    CHECK (
        (event_type = 'detected' AND from_status IS NULL AND to_status = 'detected') OR
        (event_type = 'evidence_added' AND from_status = to_status AND from_status IS NOT NULL) OR
        (event_type = 'status_changed' AND from_status = 'detected' AND to_status = 'investigating') OR
        (event_type = 'resolved' AND from_status IN ('detected', 'investigating') AND to_status = 'resolved') OR
        (event_type = 'reopened' AND from_status = 'resolved' AND to_status = 'investigating')
    )
);

CREATE INDEX IF NOT EXISTS ix_incident_events_incident_time
    ON public.incident_events (incident_id, occurred_at, event_id);

CREATE TABLE IF NOT EXISTS public.incident_failure_injection_runs (
    incident_id UUID NOT NULL
        REFERENCES public.incidents (incident_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    run_id TEXT NOT NULL CHECK (length(trim(run_id)) > 0),
    link_kind TEXT NOT NULL CHECK (
        link_kind IN ('candidate_snapshot', 'temporal_match', 'operator_association')
    ),
    linked_at TIMESTAMPTZ NOT NULL,
    linked_by TEXT NOT NULL CHECK (length(trim(linked_by)) > 0),
    rationale TEXT,

    PRIMARY KEY (incident_id, run_id),
    CHECK (
        link_kind <> 'operator_association' OR
        length(trim(COALESCE(rationale, ''))) > 0
    )
);

CREATE INDEX IF NOT EXISTS ix_incident_failure_runs_run_id
    ON public.incident_failure_injection_runs (run_id);

COMMIT;
