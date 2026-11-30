-- Migration 005: Add nullable explanation and ai_explanation columns to public.incidents.
-- Fully backward-compatible and additive. Leaves existing rows intact with NULL values.
BEGIN;

ALTER TABLE public.incidents
    ADD COLUMN IF NOT EXISTS explanation TEXT NULL,
    ADD COLUMN IF NOT EXISTS ai_explanation TEXT NULL;

COMMIT;
