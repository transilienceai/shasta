-- platform/sql/017_scan_snapshots.sql
-- Scan history snapshots — per-scan summary + per-finding detail
-- Spec: docs/superpowers/specs/2026-06-13-scan-history-picker-design.md
-- Note: migration 016 is reserved for AI Sub-slice 1.4 (tenant_workspace_oauth);
-- this slice deliberately jumps to 017 to avoid clobbering that queued slice.

BEGIN;

CREATE TABLE scan_summaries (
  scan_id          UUID PRIMARY KEY REFERENCES scans(scan_id) ON DELETE CASCADE,
  tenant_id        UUID NOT NULL REFERENCES tenants(tenant_id),
  by_severity      JSONB NOT NULL DEFAULT '{}'::jsonb,
  by_status        JSONB NOT NULL DEFAULT '{}'::jsonb,
  by_cloud         JSONB NOT NULL DEFAULT '{}'::jsonb,
  by_framework     JSONB NOT NULL DEFAULT '{}'::jsonb,   -- CONTROL-grained (see spec §5.2)
  total_findings   INTEGER NOT NULL DEFAULT 0,
  total_entities   INTEGER NOT NULL DEFAULT 0,
  total_edges      INTEGER NOT NULL DEFAULT 0,
  written_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_scan_summaries_tenant ON scan_summaries(tenant_id, scan_id);

CREATE TABLE findings_snapshots (
  scan_id          UUID NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
  finding_id       UUID NOT NULL,
  tenant_id        UUID NOT NULL REFERENCES tenants(tenant_id),
  severity         TEXT NOT NULL,
  status           TEXT NOT NULL,
  check_id         TEXT NOT NULL,
  cloud            TEXT,
  resource_arn     TEXT,
  region           TEXT,
  frameworks       JSONB NOT NULL DEFAULT '{}'::jsonb,
  PRIMARY KEY (scan_id, finding_id)
);
CREATE INDEX idx_findings_snapshots_tenant      ON findings_snapshots(tenant_id, scan_id);
CREATE INDEX idx_findings_snapshots_scan_sev_st ON findings_snapshots(scan_id, severity, status);

COMMIT;
