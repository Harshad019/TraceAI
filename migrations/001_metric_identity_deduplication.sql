-- Add container-level identity for new Kubernetes metric samples.
-- Historical rows are intentionally preserved with NULL identity fields.
BEGIN;

ALTER TABLE public.telemetry_metrics
    ADD COLUMN pod_uid character varying,
    ADD COLUMN container_name character varying;

CREATE UNIQUE INDEX uq_telemetry_metrics_sample
    ON public.telemetry_metrics
       (namespace, pod_uid, container_name, "timestamp")
    WHERE namespace IS NOT NULL
      AND pod_uid IS NOT NULL
      AND container_name IS NOT NULL
      AND "timestamp" IS NOT NULL;

COMMIT;
