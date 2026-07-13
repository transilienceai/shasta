-- platform/sql/018_bot_connectors_cursor.sql
-- Audit poller cursor + observability columns on tenant_bot_connectors.
-- First use: gemini_workspace_audit_poller. Generic enough to reuse for
-- any future per-tenant OAuth-bot audit ingestion.
-- Also: add a UNIQUE (tenant_id, cloud_type) constraint to
-- cloud_connections so the synthetic-row pattern (slice 3) can use
-- ON CONFLICT to be idempotent.
-- Refs: docs/superpowers/specs/2026-06-14-google-aispm-coverage-design.md §5.1 + §8.1
ALTER TABLE tenant_bot_connectors
  ADD COLUMN IF NOT EXISTS cursor          TEXT,
  ADD COLUMN IF NOT EXISTS last_polled_at  TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS last_event_at   TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS ix_tenant_bot_connectors_poll
  ON tenant_bot_connectors (last_polled_at)
  WHERE oauth_provider IS NOT NULL;

-- Idempotent synthetic-row insert needs a unique key. Use a PARTIAL
-- unique index WHERE status = 'active' to preserve existing 'pending'
-- duplicates while enforcing uniqueness on active rows only.
-- This matches the partial-index idiom from 007_approval_idempotency.sql.
-- CRITICAL: Any ON CONFLICT (tenant_id, cloud_type) against this index
-- must include WHERE status = 'active' to correctly match the index
-- predicate (see HANDOFF.md punch-list #1).
CREATE UNIQUE INDEX IF NOT EXISTS ux_cloud_connections_tenant_cloud
  ON cloud_connections (tenant_id, cloud_type)
  WHERE status = 'active';
