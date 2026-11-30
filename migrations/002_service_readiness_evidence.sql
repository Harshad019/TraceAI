-- Additive, timestamped Kubernetes readiness evidence for deployments that may
-- produce no application logs while scaled down or unable to start.
CREATE TABLE IF NOT EXISTS public.telemetry_service_status (
    id BIGSERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    service_name TEXT NOT NULL,
    deployment_name TEXT NOT NULL,
    namespace TEXT NOT NULL,
    desired_replicas INTEGER NOT NULL CHECK (desired_replicas >= 0),
    ready_replicas INTEGER NOT NULL CHECK (ready_replicas >= 0)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_telemetry_service_status_sample
    ON public.telemetry_service_status (namespace, deployment_name, timestamp);

CREATE INDEX IF NOT EXISTS ix_telemetry_service_status_lookup
    ON public.telemetry_service_status (namespace, service_name, timestamp DESC);
