/**
 * SQLite persistence.
 *
 * Mirrors shasta's local-first choice (data/shasta.db). Secrets are stored in
 * the `credentials` table as sealed blobs — see lib/vault.ts.
 */

import Database from "better-sqlite3";
import { existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { randomUUID } from "node:crypto";
import type { Connection, ConnectionStatus, Finding } from "./types";

const DATA_DIR = process.env.DATA_DIR ?? path.join(process.cwd(), "data");
const DB_PATH = path.join(DATA_DIR, "hub.db");

let db: Database.Database | null = null;

export function getDb(): Database.Database {
  if (db) return db;

  if (!existsSync(DATA_DIR)) mkdirSync(DATA_DIR, { recursive: true });

  db = new Database(DB_PATH);
  db.pragma("journal_mode = WAL");
  db.pragma("foreign_keys = ON");
  migrate(db);
  return db;
}

function migrate(d: Database.Database): void {
  d.exec(`
    CREATE TABLE IF NOT EXISTS connections (
      id                  TEXT PRIMARY KEY,
      org_id              TEXT NOT NULL,
      connector_slug      TEXT NOT NULL,
      status              TEXT NOT NULL,
      external_account_id TEXT,
      display_name        TEXT,
      last_sync_at        TEXT,
      last_error          TEXT,
      settings            TEXT NOT NULL DEFAULT '{}',
      created_at          TEXT NOT NULL,
      updated_at          TEXT NOT NULL,
      UNIQUE (org_id, connector_slug, external_account_id)
    );

    CREATE TABLE IF NOT EXISTS credentials (
      connection_id TEXT PRIMARY KEY
        REFERENCES connections(id) ON DELETE CASCADE,
      sealed        TEXT NOT NULL,
      rotated_at    TEXT NOT NULL
    );

    -- Per-org OAuth app registrations (client id + secret), sealed.
    -- Lets an operator configure a vendor from the UI instead of env vars,
    -- and lets different tenants use their own registered apps.
    CREATE TABLE IF NOT EXISTS oauth_apps (
      org_id         TEXT NOT NULL,
      connector_slug TEXT NOT NULL,
      sealed         TEXT NOT NULL,
      updated_at     TEXT NOT NULL,
      PRIMARY KEY (org_id, connector_slug)
    );

    -- Short-lived OAuth state, consumed once on callback.
    CREATE TABLE IF NOT EXISTS oauth_state (
      state          TEXT PRIMARY KEY,
      connection_id  TEXT NOT NULL
        REFERENCES connections(id) ON DELETE CASCADE,
      code_verifier  TEXT,
      redirect_after TEXT,
      expires_at     TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS findings (
      id            TEXT PRIMARY KEY,
      connection_id TEXT NOT NULL
        REFERENCES connections(id) ON DELETE CASCADE,
      check_id      TEXT NOT NULL,
      title         TEXT NOT NULL,
      description   TEXT NOT NULL,
      severity      TEXT NOT NULL,
      status        TEXT NOT NULL,
      domain        TEXT NOT NULL,
      resource_type TEXT NOT NULL,
      resource_id   TEXT NOT NULL,
      region        TEXT,
      account_id    TEXT,
      source        TEXT NOT NULL,
      remediation   TEXT,
      entity_keys   TEXT NOT NULL DEFAULT '[]',
      observed_at   TEXT NOT NULL,
      details       TEXT NOT NULL DEFAULT '{}'
    );

    CREATE INDEX IF NOT EXISTS idx_findings_conn     ON findings(connection_id);
    CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
    CREATE INDEX IF NOT EXISTS idx_conn_org          ON connections(org_id);

    -- Raw datasets a sync pulls (login history, grants, AI usage, …). One
    -- latest snapshot per (connection, kind) so a dashboard can render without
    -- re-querying the vendor on every page load. Not findings — the source rows.
    CREATE TABLE IF NOT EXISTS snapshots (
      connection_id TEXT NOT NULL
        REFERENCES connections(id) ON DELETE CASCADE,
      kind          TEXT NOT NULL,
      data          TEXT NOT NULL DEFAULT '{}',
      collected_at  TEXT NOT NULL,
      PRIMARY KEY (connection_id, kind)
    );

    -- Append-only audit trail. Every connect/disconnect/rotate lands here.
    CREATE TABLE IF NOT EXISTS audit_log (
      id            INTEGER PRIMARY KEY AUTOINCREMENT,
      org_id        TEXT NOT NULL,
      connection_id TEXT,
      action        TEXT NOT NULL,
      actor         TEXT NOT NULL,
      detail        TEXT,
      created_at    TEXT NOT NULL
    );
  `);
}

// ---------------------------------------------------------------------------
// Row mapping
// ---------------------------------------------------------------------------

interface ConnectionRow {
  id: string;
  org_id: string;
  connector_slug: string;
  status: string;
  external_account_id: string | null;
  display_name: string | null;
  last_sync_at: string | null;
  last_error: string | null;
  settings: string;
  created_at: string;
  updated_at: string;
}

function toConnection(row: ConnectionRow): Connection {
  return {
    id: row.id,
    orgId: row.org_id,
    connectorSlug: row.connector_slug,
    status: row.status as ConnectionStatus,
    externalAccountId: row.external_account_id ?? undefined,
    displayName: row.display_name ?? undefined,
    lastSyncAt: row.last_sync_at ?? undefined,
    lastError: row.last_error ?? undefined,
    settings: JSON.parse(row.settings),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

// ---------------------------------------------------------------------------
// Connections
// ---------------------------------------------------------------------------

export function createConnection(input: {
  orgId: string;
  connectorSlug: string;
  status: ConnectionStatus;
  displayName?: string;
  settings?: Record<string, unknown>;
}): Connection {
  const now = new Date().toISOString();
  const id = randomUUID();

  getDb()
    .prepare(
      `INSERT INTO connections
         (id, org_id, connector_slug, status, display_name, settings, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      id,
      input.orgId,
      input.connectorSlug,
      input.status,
      input.displayName ?? null,
      JSON.stringify(input.settings ?? {}),
      now,
      now,
    );

  return getConnection(id)!;
}

export function getConnection(id: string): Connection | null {
  const row = getDb()
    .prepare("SELECT * FROM connections WHERE id = ?")
    .get(id) as ConnectionRow | undefined;
  return row ? toConnection(row) : null;
}

export function listConnections(orgId: string): Connection[] {
  const rows = getDb()
    .prepare("SELECT * FROM connections WHERE org_id = ? ORDER BY created_at DESC")
    .all(orgId) as ConnectionRow[];
  return rows.map(toConnection);
}

export function updateConnection(
  id: string,
  patch: Partial<
    Pick<
      Connection,
      | "status"
      | "externalAccountId"
      | "displayName"
      | "lastSyncAt"
      | "lastError"
      | "settings"
    >
  >,
): Connection | null {
  const current = getConnection(id);
  if (!current) return null;

  const merged = { ...current, ...patch };
  getDb()
    .prepare(
      `UPDATE connections SET
         status = ?, external_account_id = ?, display_name = ?,
         last_sync_at = ?, last_error = ?, settings = ?, updated_at = ?
       WHERE id = ?`,
    )
    .run(
      merged.status,
      merged.externalAccountId ?? null,
      merged.displayName ?? null,
      merged.lastSyncAt ?? null,
      // An explicit null in the patch clears a previous error.
      patch.lastError === undefined ? (merged.lastError ?? null) : (patch.lastError ?? null),
      JSON.stringify(merged.settings),
      new Date().toISOString(),
      id,
    );

  return getConnection(id);
}

export function deleteConnection(id: string): void {
  // Cascades to credentials, oauth_state and findings.
  getDb().prepare("DELETE FROM connections WHERE id = ?").run(id);
}

// ---------------------------------------------------------------------------
// Credentials (sealed blobs — see lib/vault.ts)
// ---------------------------------------------------------------------------

export function putCredentials(connectionId: string, sealed: string): void {
  getDb()
    .prepare(
      `INSERT INTO credentials (connection_id, sealed, rotated_at)
       VALUES (?, ?, ?)
       ON CONFLICT(connection_id)
       DO UPDATE SET sealed = excluded.sealed, rotated_at = excluded.rotated_at`,
    )
    .run(connectionId, sealed, new Date().toISOString());
}

export function getCredentials(connectionId: string): string | null {
  const row = getDb()
    .prepare("SELECT sealed FROM credentials WHERE connection_id = ?")
    .get(connectionId) as { sealed: string } | undefined;
  return row?.sealed ?? null;
}

// ---------------------------------------------------------------------------
// OAuth app registrations
// ---------------------------------------------------------------------------

export function putOAuthApp(orgId: string, slug: string, sealed: string): void {
  getDb()
    .prepare(
      `INSERT INTO oauth_apps (org_id, connector_slug, sealed, updated_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(org_id, connector_slug)
       DO UPDATE SET sealed = excluded.sealed, updated_at = excluded.updated_at`,
    )
    .run(orgId, slug, sealed, new Date().toISOString());
}

export function getOAuthApp(orgId: string, slug: string): string | null {
  const row = getDb()
    .prepare("SELECT sealed FROM oauth_apps WHERE org_id = ? AND connector_slug = ?")
    .get(orgId, slug) as { sealed: string } | undefined;
  return row?.sealed ?? null;
}

export function listOAuthAppSlugs(orgId: string): string[] {
  const rows = getDb()
    .prepare("SELECT connector_slug FROM oauth_apps WHERE org_id = ?")
    .all(orgId) as { connector_slug: string }[];
  return rows.map((r) => r.connector_slug);
}

export function deleteOAuthApp(orgId: string, slug: string): void {
  getDb()
    .prepare("DELETE FROM oauth_apps WHERE org_id = ? AND connector_slug = ?")
    .run(orgId, slug);
}

// ---------------------------------------------------------------------------
// OAuth state
// ---------------------------------------------------------------------------

export function putOAuthState(input: {
  state: string;
  connectionId: string;
  codeVerifier?: string;
  redirectAfter?: string;
  ttlSeconds?: number;
}): void {
  const expiresAt = new Date(
    Date.now() + (input.ttlSeconds ?? 600) * 1000,
  ).toISOString();

  getDb()
    .prepare(
      `INSERT INTO oauth_state (state, connection_id, code_verifier, redirect_after, expires_at)
       VALUES (?, ?, ?, ?, ?)`,
    )
    .run(
      input.state,
      input.connectionId,
      input.codeVerifier ?? null,
      input.redirectAfter ?? null,
      expiresAt,
    );
}

/** Reads and deletes the state in one transaction — replay is not possible. */
export function consumeOAuthState(state: string): {
  connectionId: string;
  codeVerifier?: string;
  redirectAfter?: string;
} | null {
  const d = getDb();
  const row = d
    .prepare("SELECT * FROM oauth_state WHERE state = ?")
    .get(state) as
    | {
        state: string;
        connection_id: string;
        code_verifier: string | null;
        redirect_after: string | null;
        expires_at: string;
      }
    | undefined;

  if (!row) return null;
  d.prepare("DELETE FROM oauth_state WHERE state = ?").run(state);

  if (new Date(row.expires_at).getTime() < Date.now()) return null;

  return {
    connectionId: row.connection_id,
    codeVerifier: row.code_verifier ?? undefined,
    redirectAfter: row.redirect_after ?? undefined,
  };
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

export function upsertFindings(connectionId: string, findings: Finding[]): number {
  const stmt = getDb().prepare(
    `INSERT INTO findings
       (id, connection_id, check_id, title, description, severity, status, domain,
        resource_type, resource_id, region, account_id, source, remediation,
        entity_keys, observed_at, details)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       severity = excluded.severity,
       status = excluded.status,
       observed_at = excluded.observed_at,
       details = excluded.details`,
  );

  const run = getDb().transaction((batch: Finding[]) => {
    for (const f of batch) {
      stmt.run(
        f.id,
        connectionId,
        f.checkId,
        f.title,
        f.description,
        f.severity,
        f.status,
        f.domain,
        f.resourceType,
        f.resourceId,
        f.region ?? null,
        f.accountId ?? null,
        f.source,
        f.remediation ?? null,
        JSON.stringify(f.entityKeys),
        f.observedAt,
        JSON.stringify(f.details),
      );
    }
  });

  run(findings);
  return findings.length;
}

interface FindingRow {
  id: string;
  check_id: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  domain: string;
  resource_type: string;
  resource_id: string;
  region: string | null;
  account_id: string | null;
  source: string;
  remediation: string | null;
  entity_keys: string;
  observed_at: string;
  details: string;
}

export function listFindings(connectionId: string): Finding[] {
  const rows = getDb()
    .prepare("SELECT * FROM findings WHERE connection_id = ? ORDER BY observed_at DESC")
    .all(connectionId) as FindingRow[];

  return rows.map((r) => ({
    id: r.id,
    checkId: r.check_id,
    title: r.title,
    description: r.description,
    severity: r.severity as Finding["severity"],
    status: r.status as Finding["status"],
    domain: r.domain as Finding["domain"],
    resourceType: r.resource_type,
    resourceId: r.resource_id,
    region: r.region ?? undefined,
    accountId: r.account_id ?? undefined,
    source: r.source,
    remediation: r.remediation ?? undefined,
    entityKeys: JSON.parse(r.entity_keys),
    observedAt: r.observed_at,
    details: JSON.parse(r.details),
  }));
}

/** Replaces all findings for a connection, so a re-sync doesn't leave stale rows. */
export function replaceFindings(connectionId: string, findings: Finding[]): number {
  const d = getDb();
  d.transaction(() => {
    d.prepare("DELETE FROM findings WHERE connection_id = ?").run(connectionId);
  })();
  return upsertFindings(connectionId, findings);
}

// ---------------------------------------------------------------------------
// Snapshots (raw datasets pulled by a sync)
// ---------------------------------------------------------------------------

export interface Snapshot {
  kind: string;
  data: unknown;
  collectedAt: string;
}

export function putSnapshot(connectionId: string, kind: string, data: unknown): void {
  getDb()
    .prepare(
      `INSERT INTO snapshots (connection_id, kind, data, collected_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(connection_id, kind)
       DO UPDATE SET data = excluded.data, collected_at = excluded.collected_at`,
    )
    .run(connectionId, kind, JSON.stringify(data), new Date().toISOString());
}

export function getSnapshots(connectionId: string): Snapshot[] {
  const rows = getDb()
    .prepare("SELECT kind, data, collected_at FROM snapshots WHERE connection_id = ?")
    .all(connectionId) as { kind: string; data: string; collected_at: string }[];
  return rows.map((r) => ({ kind: r.kind, data: JSON.parse(r.data), collectedAt: r.collected_at }));
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

export interface AuditEntry {
  id: number;
  connectionId: string | null;
  action: string;
  actor: string;
  detail: string | null;
  createdAt: string;
}

export function listAudit(orgId: string, limit = 50): AuditEntry[] {
  const rows = getDb()
    .prepare(
      `SELECT id, connection_id, action, actor, detail, created_at
       FROM audit_log WHERE org_id = ? ORDER BY id DESC LIMIT ?`,
    )
    .all(orgId, limit) as {
    id: number;
    connection_id: string | null;
    action: string;
    actor: string;
    detail: string | null;
    created_at: string;
  }[];

  return rows.map((r) => ({
    id: r.id,
    connectionId: r.connection_id,
    action: r.action,
    actor: r.actor,
    detail: r.detail,
    createdAt: r.created_at,
  }));
}

export function audit(input: {
  orgId: string;
  connectionId?: string;
  action: string;
  actor: string;
  detail?: string;
}): void {
  getDb()
    .prepare(
      `INSERT INTO audit_log (org_id, connection_id, action, actor, detail, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
    )
    .run(
      input.orgId,
      input.connectionId ?? null,
      input.action,
      input.actor,
      input.detail ?? null,
      new Date().toISOString(),
    );
}
