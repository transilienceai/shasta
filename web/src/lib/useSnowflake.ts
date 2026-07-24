// Shared Snowflake loader for the common dashboard. Fetches the integration
// service once (tenant-scoped) and derives the rollups that fold into shasta's
// existing widgets — finding status counts, severity distribution, and a
// connection row — so Snowflake reads as part of the one dashboard rather than
// a bolt-on section.

import { useCallback, useEffect, useState } from "react";
import { api } from "./api";
import { isSignedIn } from "./cognito";
import { snowflakeApi, type SnowflakePayload } from "./snowflakeApi";

export type ShastaSeverity = "critical" | "high" | "medium" | "low" | "info";

export interface SnowflakeRollup {
  connected: boolean;
  status: string;
  accountLabel: string;
  findingsTotal: number;
  byStatus: { fail: number; partial: number; pass: number };
  bySeverity: Record<ShastaSeverity, number>;
}

const EMPTY: SnowflakeRollup = {
  connected: false,
  status: "disconnected",
  accountLabel: "Snowflake",
  findingsTotal: 0,
  byStatus: { fail: 0, partial: 0, pass: 0 },
  bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
};

function rollupOf(p: SnowflakePayload | null): SnowflakeRollup {
  if (!p || p.connection.status !== "connected") return EMPTY;
  const byStatus = { fail: 0, partial: 0, pass: 0 };
  const bySeverity: Record<ShastaSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of p.findings) {
    if (f.status === "fail") byStatus.fail++;
    else if (f.status === "warning") byStatus.partial++;
    else if (f.status === "pass") byStatus.pass++;
    const sev: ShastaSeverity = f.severity === "informational" ? "info" : f.severity;
    bySeverity[sev]++;
  }
  return {
    connected: true,
    status: p.connection.status,
    accountLabel: p.connection.externalAccountId ?? p.connection.displayName ?? "Snowflake",
    findingsTotal: p.findings.length,
    byStatus,
    bySeverity,
  };
}

export function useSnowflake() {
  const [payload, setPayload] = useState<SnowflakePayload | null>(null);
  const [orgId, setOrgId] = useState<string | undefined>(undefined);
  const [loaded, setLoaded] = useState(false);

  const load = useCallback((org: string | undefined) => {
    return snowflakeApi
      .get(org)
      .then((p) => setPayload(p))
      .catch(() => setPayload(null))
      .finally(() => setLoaded(true));
  }, []);

  useEffect(() => {
    let active = true;
    // Resolve tenant for org-scoping, but only when signed in (an unauthenticated
    // api.me() triggers signOut's redirect); the service falls back to its
    // default org otherwise.
    const tenantP = isSignedIn()
      ? api.me().then((r) => r.tenant?.tenant_id).catch(() => undefined)
      : Promise.resolve<string | undefined>(undefined);
    tenantP.then((t) => {
      if (!active) return;
      setOrgId(t);
      void load(t);
    });
    return () => {
      active = false;
    };
  }, [load]);

  return { payload, orgId, loaded, rollup: rollupOf(payload), reload: () => load(orgId) };
}
