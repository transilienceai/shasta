/**
 * Snowflake integration service.
 *
 * A small standalone Node service that carries the Snowflake integration lifted
 * out of the integration-hub prototype: key-pair (JWT) connect, read-only sync
 * over the SQL API, findings + raw snapshots persisted to SQLite, and the
 * dashboard payload the shasta web app renders.
 *
 * The heavy lifting lives verbatim in ./lib (driver, sync, threat analysis, db,
 * vault); this file is only the HTTP surface. Every route is org-scoped by the
 * `x-org-id` header so it stays multi-tenant-ready — shasta passes the tenant id
 * through; a dev caller falls back to a single default org.
 */

import express, { type Request, type Response } from "express";
import cors from "cors";

import { getSnowflakeConnector } from "./lib/snowflake-catalog";
import { validateFields, VerificationError } from "./lib/rest";
import { publicKeyFingerprint, verifySnowflake } from "./lib/snowflake";
import { syncSnowflake, type SnowflakeCreds } from "./lib/snowflake-sync";
import { open, seal } from "./lib/vault";
import {
  audit,
  createConnection,
  deleteConnection,
  getConnection,
  getCredentials,
  getSnapshots,
  listConnections,
  listFindings,
  putCredentials,
  putSnapshot,
  replaceFindings,
  updateConnection,
} from "./lib/db";
import type { Connection } from "./lib/types";

const DEV_ORG = "org_dev";
const PORT = Number(process.env.PORT ?? 8899);

/**
 * Tenant resolution. Mirrors integration-hub's org.ts: the org comes from a
 * header, with a dev default. Fails closed in production so one tenant's
 * connection is never served to another.
 */
function resolveOrgId(req: Request): string {
  const header = req.header("x-org-id");
  if (header) return header;
  if (process.env.NODE_ENV === "production") {
    throw new Error("No organization context on the request.");
  }
  return DEV_ORG;
}

function resolveActor(req: Request): string {
  return req.header("x-actor") ?? "dev@localhost";
}

/** The org's single Snowflake connection, if any. */
function snowflakeConnectionFor(orgId: string): Connection | null {
  return listConnections(orgId).find((c) => c.connectorSlug === "snowflake") ?? null;
}

const app = express();
app.use(express.json({ limit: "2mb" }));
// Comma-separated allowlist; "*" (default) reflects any origin, which is fine
// for local dev since the service holds no ambient session — every request
// carries its own org id. A concrete list restricts to those origins in prod.
const corsEnv = (process.env.CORS_ORIGIN ?? "*").trim();
app.use(
  cors({
    origin: corsEnv === "*" ? true : corsEnv.split(",").map((s) => s.trim()),
  }),
);

app.get("/health", (_req, res) => res.json({ ok: true, service: "snowflake-integration" }));

// ---------------------------------------------------------------------------
// GET /api/snowflake — dashboard payload
// ---------------------------------------------------------------------------

app.get("/api/snowflake", (req: Request, res: Response) => {
  const orgId = resolveOrgId(req);

  let connectionId = (req.query.connectionId as string | undefined) ?? undefined;
  if (!connectionId) connectionId = snowflakeConnectionFor(orgId)?.id;
  if (!connectionId) {
    return res.status(404).json({ error: "No Snowflake connection found." });
  }

  const connection = getConnection(connectionId);
  if (!connection || connection.orgId !== orgId) {
    return res.status(404).json({ error: "Connection not found." });
  }

  // Fingerprint is derived from the sealed key, not stored — cheap and keeps it
  // authoritative. The private key never leaves the vault.
  let fingerprint: string | undefined;
  const sealed = getCredentials(connection.id);
  if (sealed) {
    try {
      const creds = open(sealed) as unknown as { private_key: string; passphrase?: string };
      fingerprint = publicKeyFingerprint(creds.private_key, creds.passphrase?.trim() || undefined);
    } catch {
      /* leave undefined — the dashboard shows "unavailable" */
    }
  }

  const snapshots = Object.fromEntries(getSnapshots(connection.id).map((s) => [s.kind, s]));

  return res.json({
    now: new Date().toISOString(),
    connection: {
      id: connection.id,
      status: connection.status,
      displayName: connection.displayName,
      externalAccountId: connection.externalAccountId,
      settings: connection.settings,
      lastSyncAt: connection.lastSyncAt,
      lastError: connection.lastError,
    },
    fingerprint,
    snapshots,
    findings: listFindings(connection.id),
  });
});

// ---------------------------------------------------------------------------
// POST /api/snowflake/connect — key-pair (JWT) connect
// ---------------------------------------------------------------------------

app.post("/api/snowflake/connect", async (req: Request, res: Response) => {
  const orgId = resolveOrgId(req);
  const actor = resolveActor(req);

  const values = (req.body?.values ?? {}) as Record<string, string>;
  const connector = getSnowflakeConnector();
  if (connector.auth.kind !== "keypair_jwt") {
    return res.status(500).json({ error: "Snowflake connector misconfigured." });
  }

  const fieldErrors = validateFields(connector.auth.fields, values);
  if (Object.keys(fieldErrors).length) {
    return res.status(422).json({ fieldErrors });
  }

  // One Snowflake connection per org: reuse the existing record if present so a
  // reconnect rotates credentials in place rather than piling up duplicates.
  let connection = snowflakeConnectionFor(orgId);
  if (!connection) {
    connection = createConnection({
      orgId,
      connectorSlug: "snowflake",
      status: "pending",
      displayName: connector.name,
    });
  }

  let accountName: string | undefined;
  try {
    const result = await verifySnowflake(connector.auth, values);
    accountName = result.accountName;
  } catch (err) {
    const message =
      err instanceof VerificationError
        ? err.message
        : "Verification failed for an unexpected reason.";
    updateConnection(connection.id, { status: "error", lastError: message });
    audit({ orgId, connectionId: connection.id, action: "connection.verify_failed", actor, detail: message });
    return res.status(400).json({ error: message });
  }

  putCredentials(connection.id, seal(values));

  // Non-secret session context is safe to keep on the connection record; the
  // private key and passphrase stay sealed in the vault.
  const publicSettings: Record<string, unknown> = {};
  for (const field of connector.auth.fields) {
    if (field.type !== "password" && field.type !== "textarea") {
      const v = values[field.name];
      if (v) publicSettings[field.name] = v;
    }
  }

  const updated = updateConnection(connection.id, {
    status: "connected",
    displayName: accountName ?? connection.displayName ?? connector.name,
    externalAccountId: accountName,
    lastError: null as unknown as undefined,
    lastSyncAt: undefined,
    settings: { ...connection.settings, ...publicSettings },
  });

  audit({ orgId, connectionId: connection.id, action: "connection.connected", actor, detail: connector.slug });

  return res.json({ connection: updated });
});

// ---------------------------------------------------------------------------
// POST /api/snowflake/sync — read-only pull + findings
// ---------------------------------------------------------------------------

app.post("/api/snowflake/sync", async (req: Request, res: Response) => {
  const orgId = resolveOrgId(req);
  const actor = resolveActor(req);

  let connectionId = (req.body?.connectionId as string | undefined) ?? undefined;
  if (!connectionId) connectionId = snowflakeConnectionFor(orgId)?.id;
  if (!connectionId) {
    return res.status(404).json({ error: "No Snowflake connection found." });
  }

  const connection = getConnection(connectionId);
  if (!connection || connection.orgId !== orgId) {
    return res.status(404).json({ error: "Connection not found." });
  }
  if (connection.connectorSlug !== "snowflake") {
    return res.status(400).json({ error: "Not a Snowflake connection." });
  }

  const sealed = getCredentials(connection.id);
  if (!sealed) {
    return res.status(409).json({ error: "No stored credentials for this connection." });
  }
  const creds = open(sealed) as unknown as SnowflakeCreds;

  let result;
  try {
    result = await syncSnowflake(connection.id, creds);
  } catch (err) {
    const message = err instanceof Error ? err.message : "Sync failed unexpectedly.";
    updateConnection(connection.id, { status: "error", lastError: message });
    audit({ orgId, connectionId: connection.id, action: "connection.sync_failed", actor, detail: message });
    return res.status(502).json({ error: message });
  }

  replaceFindings(connection.id, result.findings);
  putSnapshot(connection.id, "session", result.session);
  putSnapshot(connection.id, "summary", result.summary);
  for (const [kind, ds] of Object.entries(result.datasets)) {
    putSnapshot(connection.id, kind, ds);
  }

  updateConnection(connection.id, {
    status: "connected",
    lastSyncAt: new Date().toISOString(),
    lastError: null as unknown as undefined,
  });

  audit({
    orgId,
    connectionId: connection.id,
    action: "connection.synced",
    actor,
    detail: `Snowflake: ${result.findings.length} findings`,
  });

  return res.json({ ok: true, findings: result.findings.length, summary: result.summary });
});

// ---------------------------------------------------------------------------
// DELETE /api/snowflake — disconnect
// ---------------------------------------------------------------------------

app.delete("/api/snowflake", (req: Request, res: Response) => {
  const orgId = resolveOrgId(req);
  const actor = resolveActor(req);

  const connection = snowflakeConnectionFor(orgId);
  if (!connection) return res.status(404).json({ error: "No Snowflake connection found." });

  deleteConnection(connection.id);
  audit({ orgId, connectionId: connection.id, action: "connection.disconnected", actor, detail: "snowflake" });
  return res.json({ ok: true });
});

app.listen(PORT, () => {
  // eslint-disable-next-line no-console
  console.log(`snowflake-integration listening on :${PORT}`);
});
