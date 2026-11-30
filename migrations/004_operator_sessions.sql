-- Shared operator sessions and cross-worker login throttling.
-- Independent of incident persistence and migration 003.
BEGIN;

CREATE TABLE IF NOT EXISTS public.operator_sessions (
    session_id_hash CHAR(64) PRIMARY KEY
        CHECK (session_id_hash ~ '^[0-9a-f]{64}$'),
    operator_id TEXT NOT NULL CHECK (length(trim(operator_id)) > 0),
    permissions TEXT[] NOT NULL CHECK (
        cardinality(permissions) > 0 AND
        permissions <@ ARRAY['incident:read', 'incident:write', 'failure-injection:run']::TEXT[]
    ),
    csrf_token TEXT NOT NULL CHECK (length(csrf_token) BETWEEN 40 AND 128),
    created_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    idle_expires_at TIMESTAMPTZ NOT NULL,
    absolute_expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CHECK (created_at <= last_seen_at),
    CHECK (last_seen_at <= idle_expires_at),
    CHECK (idle_expires_at <= absolute_expires_at),
    CHECK (created_at < absolute_expires_at),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE INDEX IF NOT EXISTS ix_operator_sessions_active_expiry
    ON public.operator_sessions (idle_expires_at, absolute_expires_at)
    WHERE revoked_at IS NULL;

-- One shared single-operator bucket enforces throttling across backend workers;
-- no client address or username is stored.
CREATE TABLE IF NOT EXISTS public.operator_login_attempts (
    bucket_hash CHAR(64) PRIMARY KEY CHECK (bucket_hash ~ '^[0-9a-f]{64}$'),
    window_started_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL CHECK (attempts > 0)
);

COMMIT;
