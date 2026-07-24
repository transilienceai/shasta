// Client for the self-contained Snowflake integration service
// (../../integrations/snowflake). Kept separate from lib/api.ts because that
// service is its own origin (Node, not the Cognito-authed Lambda API) — every
// call carries the shasta tenant id as x-org-id so the service stays
// tenant-scoped.

// Optional env var — NOT routed through lib/env.ts (which throws on missing
// required vars). Defaults to the local dev service so the dashboard degrades
// gracefully to "not configured" rather than crashing the whole app.
const BASE_URL =
  (import.meta.env as Record<string, string | undefined>).VITE_SNOWFLAKE_API_URL ??
  "http://localhost:8899";

export interface SnowflakeSnapshot<T = unknown> {
  kind: string;
  data: T;
  collectedAt: string;
}

export interface SnowflakeFinding {
  id: string;
  title: string;
  description: string;
  severity: "critical" | "high" | "medium" | "low" | "informational";
  status: "pass" | "fail" | "warning" | "not_applicable";
  domain: string;
  resourceType: string;
  resourceId: string;
  remediation?: string;
  details: Record<string, unknown>;
}

export interface SnowflakeSummary {
  users: number;
  disabledUsers: number;
  privilegedGrants: number;
  loginFailures30d: number;
  logins30d: number;
  queries7d: number;
  queryFailures7d: number;
  aiCalls30d: number;
  aiTokens30d: number;
  aiQueryHits30d: number;
  aiModels: string[];
  findingsBySeverity: Record<string, number>;
}

export interface SnowflakePayload {
  now: string;
  connection: {
    id: string;
    status: string;
    displayName?: string;
    externalAccountId?: string;
    settings: Record<string, unknown>;
    lastSyncAt?: string;
    lastError?: string;
  };
  fingerprint?: string;
  snapshots: Record<string, SnowflakeSnapshot>;
  findings: SnowflakeFinding[];
}

export type SnowflakeConnectValues = {
  account: string;
  username: string;
  private_key: string;
  passphrase?: string;
  role?: string;
  warehouse?: string;
};

export class SnowflakeNotConfiguredError extends Error {}

function headers(orgId?: string): HeadersInit {
  const h: Record<string, string> = { "content-type": "application/json" };
  if (orgId) h["x-org-id"] = orgId;
  return h;
}

async function parse<T>(res: Response): Promise<T> {
  const text = await res.text();
  let json: unknown;
  try {
    json = text ? JSON.parse(text) : {};
  } catch {
    throw new Error(text || `${res.status} ${res.statusText}`);
  }
  if (!res.ok) {
    const err = json as { error?: string; fieldErrors?: Record<string, string> };
    if (err.fieldErrors) {
      const detail = Object.values(err.fieldErrors).join(" ");
      throw new Error(detail || "Some fields need attention.");
    }
    throw new Error(err.error ?? `${res.status} ${res.statusText}`);
  }
  return json as T;
}

async function request<T>(path: string, orgId?: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BASE_URL}${path}`, { ...init, headers: { ...headers(orgId), ...(init?.headers ?? {}) } });
  } catch {
    // Network-level failure (service not running / unreachable) — surface a
    // typed error so the UI shows "connect" rather than a red crash.
    throw new SnowflakeNotConfiguredError("Snowflake service is unreachable.");
  }
  return parse<T>(res);
}

export const snowflakeApi = {
  /** Dashboard payload. Throws with a 404-message when nothing is connected. */
  get: (orgId?: string) => request<SnowflakePayload>("/api/snowflake", orgId),

  connect: (values: SnowflakeConnectValues, orgId?: string) =>
    request<{ connection: SnowflakePayload["connection"] }>("/api/snowflake/connect", orgId, {
      method: "POST",
      body: JSON.stringify({ values }),
    }),

  sync: (orgId?: string) =>
    request<{ ok: boolean; findings: number; summary: SnowflakeSummary }>("/api/snowflake/sync", orgId, {
      method: "POST",
      body: "{}",
    }),

  disconnect: (orgId?: string) =>
    request<{ ok: boolean }>("/api/snowflake", orgId, { method: "DELETE" }),
};
