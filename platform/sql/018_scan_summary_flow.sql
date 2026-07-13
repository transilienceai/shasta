-- platform/sql/018_scan_summary_flow.sql
-- Per-scan opened/closed finding counts for the trends "flow" series.
-- Spec: docs/superpowers/specs/2026-06-25-findings-closure-trending-design.md
BEGIN;
ALTER TABLE scan_summaries
  ADD COLUMN IF NOT EXISTS opened_count INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS closed_count INTEGER NOT NULL DEFAULT 0;
COMMIT;
