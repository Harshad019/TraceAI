-- Migration 006: Add nullable analysis_method, ai_explanation_status, and ai_explanation_generated_at columns to public.incidents.
-- Fully backward-compatible and additive. Leaves existing rows intact with default/NULL values.
BEGIN;

ALTER TABLE public.incidents
    ADD COLUMN IF NOT EXISTS analysis_method TEXT DEFAULT 'rules_only',
    ADD COLUMN IF NOT EXISTS ai_explanation_status TEXT DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS ai_explanation_generated_at TIMESTAMP WITH TIME ZONE DEFAULT NULL;

COMMIT;
