/**
 * Snowflake posture — rendered as a section of the shasta common dashboard.
 *
 * This is the integration-hub Snowflake dashboard ported into shasta's UI: the
 * same posture score, executive analysis, security-command monitor, Coco
 * AI-agent watch, findings, access review and activity — restyled onto shasta's
 * themed surface/border/severity tokens so it reads as one dashboard, not a
 * bolt-on. All data comes from the Snowflake integration service via
 * lib/snowflakeApi; the heavy analysis runs client-side in lib/snowflakeThreats
 * (the same rules the sync driver uses server-side).
 *
 * There is deliberately no separate route or page — these panels mount inside
 * routes/Dashboard.tsx.
 */

import { useEffect, useMemo, useState } from "react";
import { Badge } from "../components/ui/Badge";
import { api } from "../lib/api";
import { isSignedIn } from "../lib/cognito";
import {
  snowflakeApi,
  SnowflakeNotConfiguredError,
  type SnowflakePayload,
  type SnowflakeSummary,
} from "../lib/snowflakeApi";
import {
  analyseCoco,
  computePosture,
  scanCommands,
  toObjects,
  type CommandCase,
  type CocoReport,
  type CommandScan,
  type Dataset,
  type Posture,
  type Severity,
  type ThreatCategory,
} from "../lib/snowflakeThreats";
import { SnowflakeConnectModal } from "./SnowflakeConnectModal";

const SNOW = "#29B5E8";

// ---------------------------------------------------------------------------
// Wrapper — resolves tenant, loads payload, switches between connect / loaded.
// ---------------------------------------------------------------------------

export function SnowflakeSection({ embedded = false }: { embedded?: boolean } = {}) {
  const [orgId, setOrgId] = useState<string | undefined>(undefined);
  const [data, setData] = useState<SnowflakePayload | null>(null);
  const [state, setState] = useState<"loading" | "disconnected" | "error" | "ready">("loading");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [connectOpen, setConnectOpen] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [note, setNote] = useState<string | null>(null);

  async function load(org: string | undefined) {
    try {
      const payload = await snowflakeApi.get(org);
      setData(payload);
      setState("ready");
    } catch (e) {
      if (e instanceof SnowflakeNotConfiguredError) {
        setState("disconnected");
        return;
      }
      const msg = e instanceof Error ? e.message : "Failed to load Snowflake.";
      // The service returns a 404 with this message when nothing is connected —
      // that's a "connect me" state, not an error.
      if (/no snowflake connection/i.test(msg)) setState("disconnected");
      else {
        setErrorMsg(msg);
        setState("error");
      }
    }
  }

  useEffect(() => {
    let active = true;
    // Resolve the tenant for org-scoping — but only when signed in. Calling
    // api.me() unauthenticated triggers signOut()'s redirect, so guard it; the
    // service falls back to its default org when no tenant is passed.
    const tenantP = isSignedIn()
      ? api.me().then((r) => r.tenant?.tenant_id).catch(() => undefined)
      : Promise.resolve<string | undefined>(undefined);
    tenantP.then((tenant) => {
      if (!active) return;
      setOrgId(tenant);
      void load(tenant);
    });
    return () => {
      active = false;
    };
  }, []);

  async function sync() {
    setSyncing(true);
    setNote(null);
    try {
      const r = await snowflakeApi.sync(orgId);
      setNote(`Synced — ${r.findings} findings.`);
      await load(orgId);
    } catch (e) {
      setNote(e instanceof Error ? e.message : "Sync failed.");
    } finally {
      setSyncing(false);
    }
  }

  async function disconnect() {
    if (!window.confirm("Disconnect Snowflake? Stored credentials and pulled data will be removed.")) return;
    try {
      await snowflakeApi.disconnect(orgId);
      setData(null);
      setState("disconnected");
    } catch (e) {
      window.alert(`Disconnect failed: ${e instanceof Error ? e.message : "unknown error"}`);
    }
  }

  if (state === "loading") {
    return (
      <SectionShell embedded={embedded}>
        <div className="rounded-2xl border border-slate-200 bg-surface p-6 text-sm text-slate-500">Loading Snowflake…</div>
      </SectionShell>
    );
  }

  if (state === "disconnected") {
    return (
      <SectionShell embedded={embedded}>
        <ConnectCard onConnect={() => setConnectOpen(true)} />
        {connectOpen && (
          <SnowflakeConnectModal
            orgId={orgId}
            onClose={() => setConnectOpen(false)}
            onConnected={async () => {
              setConnectOpen(false);
              setState("loading");
              await load(orgId);
              void sync();
            }}
          />
        )}
      </SectionShell>
    );
  }

  if (state === "error" || !data) {
    return (
      <SectionShell embedded={embedded}>
        <div className="rounded-2xl border p-5 text-sm" style={{ borderColor: "color-mix(in srgb, var(--sev-critical) 30%, transparent)", color: "var(--sev-critical)", background: "color-mix(in srgb, var(--sev-critical) 8%, transparent)" }}>
          {errorMsg ?? "Could not load Snowflake."}{" "}
          <button className="underline" onClick={() => { setState("loading"); void load(orgId); }}>Retry</button>
        </div>
      </SectionShell>
    );
  }

  return (
    <SectionShell embedded={embedded}>
      <Loaded data={data} sync={sync} syncing={syncing} note={note} disconnect={disconnect} />
    </SectionShell>
  );
}

function SectionShell({ embedded, children }: { embedded?: boolean; children: React.ReactNode }) {
  // Embedded: rendered as the drill-down under a dashboard connection row, which
  // already labels it — so drop the heading and top margin.
  if (embedded) return <div>{children}</div>;
  return (
    <section className="mt-10">
      <div className="flex items-center gap-2.5 mb-4">
        <span className="grid h-7 w-7 place-items-center rounded-md text-[11px] font-bold text-white" style={{ background: SNOW }}>sf</span>
        <h2 className="font-semibold text-lg text-fg">Snowflake</h2>
      </div>
      {children}
    </section>
  );
}

// ---------------------------------------------------------------------------
// Connect (empty) state
// ---------------------------------------------------------------------------

function ConnectCard({ onConnect }: { onConnect: () => void }) {
  return (
    <div className="rounded-2xl border border-slate-200 bg-surface p-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="max-w-xl">
          <p className="font-medium text-fg">Connect a Snowflake account</p>
          <p className="mt-1 text-sm text-slate-500">
            Read-only via the SQL API with key-pair (JWT) auth. Pulls access review, login &amp; query
            activity and Cortex AI usage, then scores posture, flags suspicious commands and watches the
            account's AI agent for prompt-injection risk.
          </p>
        </div>
        <button
          onClick={onConnect}
          className="rounded-lg px-4 py-2 text-sm font-medium text-white shadow-sm transition"
          style={{ background: SNOW }}
        >
          Connect Snowflake
        </button>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Loaded dashboard
// ---------------------------------------------------------------------------

function Loaded({
  data,
  sync,
  syncing,
  note,
  disconnect,
}: {
  data: SnowflakePayload;
  sync: () => void;
  syncing: boolean;
  note: string | null;
  disconnect: () => void;
}) {
  const summary = (data.snapshots.summary?.data as SnowflakeSummary) ?? null;
  const session = (data.snapshots.session?.data as Record<string, string>) ?? {};
  const settings = data.connection.settings as Record<string, string>;
  const nowMs = Date.parse(data.now);
  const lastSync = data.connection.lastSyncAt ? timeAgo(data.connection.lastSyncAt, nowMs) : "never";
  const queriesDs = data.snapshots.queries?.data as Dataset | undefined;

  const { scan, coco, posture } = useMemo(() => {
    const scan = scanCommands(queriesDs);
    const coco = analyseCoco({
      fn: data.snapshots.cortex_functions?.data as Dataset,
      analyst: data.snapshots.cortex_analyst?.data as Dataset,
      agent: data.snapshots.cortex_agent?.data as Dataset,
      aiQueries: data.snapshots.cortex_queries?.data as Dataset,
      realtime: data.snapshots.cortex_realtime?.data as Dataset,
      allQueries: queriesDs,
      summary,
    });
    const posture = computePosture({ findings: data.findings, scan, coco, summary });
    return { scan, coco, posture };
  }, [data, queriesDs, summary]);

  return (
    <div className="space-y-4">
      {/* Hero */}
      <div className="relative overflow-hidden rounded-2xl border border-slate-200 bg-surface p-6">
        <div className="pointer-events-none absolute -right-24 -top-24 h-72 w-72 rounded-full blur-3xl" style={{ background: `radial-gradient(closest-side, ${SNOW}22, transparent)` }} />
        <div className="relative flex flex-wrap items-start gap-5">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-xl font-semibold text-fg">
                {data.connection.externalAccountId ?? data.connection.displayName ?? "Snowflake"}
              </h3>
              <StatusPill status={data.connection.status} />
            </div>
            <p className="mt-1 text-sm text-slate-500">
              {session.REGION ? `${session.REGION} · ` : ""}
              {settings.account} · signed in as <span className="font-mono text-fg">{settings.username}</span>
              {session.ROLE ? ` (${session.ROLE})` : ""}
            </p>
            <p className="mt-0.5 text-xs text-slate-400">Synced {lastSync} · read-only via the SQL API · key-pair (JWT) auth</p>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <Badge tone={posture.band === "Good" ? "pass" : posture.band === "Guarded" ? "low" : posture.band === "Elevated" ? "medium" : "critical"}>{posture.band} posture</Badge>
              <Badge tone={data.findings.length ? "high" : "pass"}>{data.findings.length} findings</Badge>
              <Badge tone={scan.cases.length ? "medium" : "pass"}>{scan.totalFlagged} flagged commands</Badge>
              <Badge tone={coco.active ? "medium" : "info"}>Coco {coco.active ? "active" : "idle"}</Badge>
            </div>
          </div>
          <div className="flex items-center gap-5">
            <PostureRing posture={posture} />
            <div className="flex flex-col items-end gap-2">
              <button onClick={sync} disabled={syncing} className="rounded-lg px-4 py-2 text-sm font-medium text-white shadow-sm transition disabled:opacity-60" style={{ background: SNOW }}>
                {syncing ? "Syncing…" : "Sync now"}
              </button>
              <button onClick={disconnect} className="text-xs text-slate-400 hover:text-red-600">Disconnect</button>
            </div>
          </div>
        </div>
        {note && <p className="relative mt-3 text-xs text-slate-500">{note}</p>}
      </div>

      {/* KPI tiles */}
      {summary && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          <Kpi label="Open findings" value={data.findings.length} accent={data.findings.length ? "var(--sev-high)" : "var(--pos)"} sub={severityLine(summary.findingsBySeverity)} />
          <Kpi label="Flagged commands" value={scan.totalFlagged} accent={scan.totalFlagged ? "var(--sev-medium)" : "var(--pos)"} sub={`${scan.cases.length} case types`} />
          <Kpi label="Privileged grants" value={summary.privilegedGrants} accent={summary.privilegedGrants ? "var(--sev-medium)" : undefined} sub="ACCOUNTADMIN etc." />
          <Kpi label="Logins (30d)" value={summary.logins30d} sub={`${summary.loginFailures30d} failed`} />
          <Kpi label="Queries (7d)" value={summary.queries7d} sub={`${summary.queryFailures7d} failed`} />
          <Kpi label="Coco AI (30d)" value={coco.invocations.total} accent={SNOW} sub={coco.active ? coco.models.join(", ") || "active" : "idle"} />
        </div>
      )}

      {/* Executive analysis */}
      <Card title="Dashboard analysis" hint="auto-generated from posture, findings & activity">
        <ExecutiveAnalysis posture={posture} />
      </Card>

      {/* Command monitor */}
      <Card title="Security command monitor" hint={scan.hasText ? "statement-level · QUERY_HISTORY" : "type-level · re-sync for statement text"}>
        <CommandMonitor scan={scan} nowMs={nowMs} />
      </Card>

      {/* Coco */}
      <CocoPanel coco={coco} nowMs={nowMs} />

      {/* Findings */}
      <Card title="Security posture" hint={`${data.findings.length} findings`}>
        {data.findings.length === 0 ? (
          <Empty>No findings — access, MFA and privilege posture look clean.</Empty>
        ) : (
          <ul className="space-y-3">
            {data.findings.map((f) => (
              <li key={f.id} className="rounded-lg border border-slate-200 bg-surface-2 p-4">
                <div className="flex items-start gap-3">
                  <SeverityChip severity={f.severity} />
                  <div className="min-w-0 flex-1">
                    <p className="text-sm font-medium text-fg">{f.title}</p>
                    <p className="mt-1 text-xs leading-relaxed text-slate-500">{f.description}</p>
                    {f.remediation && (
                      <p className="mt-2 text-xs text-slate-500"><span className="font-medium text-fg">Fix: </span>{f.remediation}</p>
                    )}
                  </div>
                  <span className="shrink-0 rounded border border-slate-200 px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-slate-400">{f.domain.replace("_", " ")}</span>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Card>

      {/* Access */}
      <Card title="Access review" hint="from ACCOUNT_USAGE.USERS + GRANTS_TO_USERS">
        <UsersTable ds={data.snapshots.users?.data as Dataset} grants={data.snapshots.grants?.data as Dataset} />
      </Card>

      {/* Activity */}
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-2xl border border-slate-200 bg-surface p-5">
          <SectionHead title="Login activity" hint="last 30 days" />
          <LoginActivity ds={data.snapshots.logins?.data as Dataset} nowMs={nowMs} />
        </div>
        <div className="rounded-2xl border border-slate-200 bg-surface p-5">
          <SectionHead title="Query execution" hint="last 7 days" />
          <QueryActivity ds={data.snapshots.queries?.data as Dataset} summary={summary} />
        </div>
      </div>

      {/* Connection & key */}
      <Card title="Connection & key" hint="Key-pair (JWT) auth · private key sealed in the vault">
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Account identifier" value={settings.account} mono />
          <Field label="Service user" value={settings.username} mono />
          <Field label="Current role" value={session.ROLE ?? "—"} mono />
          <Field label="Warehouse" value={session.WAREHOUSE ?? "—"} mono />
          <div className="sm:col-span-2">
            <Field label="Public-key fingerprint (RSA_PUBLIC_KEY_FP)" value={data.fingerprint ?? "unavailable"} mono />
          </div>
        </div>
      </Card>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Posture ring
// ---------------------------------------------------------------------------

function PostureRing({ posture }: { posture: Posture }) {
  const r = 34;
  const c = 2 * Math.PI * r;
  const pct = posture.score / 100;
  const color = posture.band === "Good" ? "var(--pos)" : posture.band === "Guarded" ? SNOW : posture.band === "Elevated" ? "var(--sev-medium)" : "var(--sev-critical)";
  return (
    <div className="relative grid h-24 w-24 place-items-center">
      <svg viewBox="0 0 80 80" className="h-24 w-24 -rotate-90">
        <circle cx="40" cy="40" r={r} fill="none" stroke="var(--surface-2)" strokeWidth="7" />
        <circle cx="40" cy="40" r={r} fill="none" stroke={color} strokeWidth="7" strokeLinecap="round" strokeDasharray={c} strokeDashoffset={c * (1 - pct)} style={{ transition: "stroke-dashoffset 700ms ease" }} />
      </svg>
      <div className="absolute flex flex-col items-center">
        <span className="text-xl font-bold tabular-nums text-fg">{posture.score}</span>
        <span className="text-[10px] font-semibold uppercase tracking-wide" style={{ color }}>{posture.grade}</span>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Executive analysis
// ---------------------------------------------------------------------------

function ExecutiveAnalysis({ posture }: { posture: Posture }) {
  const priorityTone: Record<string, "critical" | "medium" | "info"> = { now: "critical", soon: "medium", plan: "info" };
  return (
    <div className="grid gap-4 lg:grid-cols-[1.3fr_1fr]">
      <div className="space-y-4">
        <p className="text-sm leading-relaxed text-fg">{posture.narrative}</p>
        <div>
          <p className="mb-2 text-[11px] font-medium uppercase tracking-wide text-slate-400">Prioritised actions</p>
          <ul className="space-y-2">
            {posture.actions.map((a, i) => (
              <li key={i} className="flex items-start gap-2 rounded-lg border border-slate-200 bg-surface-2 p-3">
                <Badge tone={priorityTone[a.priority]}>{a.priority}</Badge>
                <span className="text-sm text-fg">{a.text}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
      <div>
        <p className="mb-2 text-[11px] font-medium uppercase tracking-wide text-slate-400">Top risk drivers</p>
        {posture.drivers.length === 0 ? (
          <Empty>No risk drivers — nothing is pulling the score down.</Empty>
        ) : (
          <ul className="space-y-1.5">
            {posture.drivers.map((d, i) => {
              const max = posture.drivers[0].weight || 1;
              return (
                <li key={i} className="rounded-md border border-slate-200 bg-surface-2 p-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs text-fg" title={d.label}>{d.label}</span>
                    <SeverityChip severity={d.severity} />
                  </div>
                  <div className="mt-1 h-1.5 rounded-full bg-surface">
                    <div className="h-full rounded-full" style={{ width: `${(d.weight / max) * 100}%`, background: sevColor(d.severity) }} />
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Command monitor
// ---------------------------------------------------------------------------

const CATEGORY_META: Record<ThreatCategory, { color: string; glyph: string }> = {
  "Privilege escalation": { color: "#e0567c", glyph: "▲" },
  "Data movement": { color: "#3b9fd6", glyph: "⇅" },
  Destructive: { color: "#e2394f", glyph: "✕" },
  "Security control change": { color: "#d9930a", glyph: "⚙" },
  Reconnaissance: { color: "#8b6fe0", glyph: "◎" },
  "Secret access": { color: "#d64f95", glyph: "🔑" },
  "AI / prompt risk": { color: SNOW, glyph: "✦" },
};

function CommandMonitor({ scan, nowMs }: { scan: CommandScan; nowMs: number }) {
  const [filter, setFilter] = useState<ThreatCategory | "all">("all");
  const [open, setOpen] = useState<Set<string>>(new Set());

  if (scan.cases.length === 0)
    return (
      <Empty>
        No suspicious commands in the scanned window. The monitor watches for privilege changes, data movement,
        destructive DDL, control tampering, recon and secret access across {scan.totalScanned} statements.
      </Empty>
    );

  const cases = filter === "all" ? scan.cases : scan.cases.filter((c) => c.category === filter);

  return (
    <div>
      <div className="mb-4 flex flex-wrap gap-2">
        <FilterChip active={filter === "all"} onClick={() => setFilter("all")} color="var(--fg-muted)">All · {scan.totalFlagged}</FilterChip>
        {scan.byCategory.map((b) => (
          <FilterChip key={b.category} active={filter === b.category} onClick={() => setFilter(filter === b.category ? "all" : b.category)} color={CATEGORY_META[b.category].color}>
            {CATEGORY_META[b.category].glyph} {b.category} · {b.count}
          </FilterChip>
        ))}
      </div>
      <ul className="space-y-2.5">
        {cases.map((c) => (
          <CommandCaseCard key={c.key} c={c} nowMs={nowMs} open={open.has(c.key)} toggle={() => setOpen((prev) => { const next = new Set(prev); next.has(c.key) ? next.delete(c.key) : next.add(c.key); return next; })} />
        ))}
      </ul>
    </div>
  );
}

function CommandCaseCard({ c, nowMs, open, toggle }: { c: CommandCase; nowMs: number; open: boolean; toggle: () => void }) {
  const meta = CATEGORY_META[c.category];
  const hasSnippet = c.hits.some((h) => h.snippet);
  return (
    <li className="overflow-hidden rounded-lg border border-slate-200 bg-surface-2">
      <button onClick={toggle} className="flex w-full items-center gap-3 p-3.5 text-left hover:bg-surface">
        <span className="grid h-8 w-8 shrink-0 place-items-center rounded-md border text-sm" style={{ borderColor: `${meta.color}55`, color: meta.color, background: `${meta.color}14` }}>{meta.glyph}</span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityChip severity={c.severity} />
            <span className="text-sm font-medium text-fg">{c.title}</span>
            <span className="rounded border border-slate-200 px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-slate-400">{c.category}</span>
          </div>
          <p className="mt-1 text-xs text-slate-500">
            <span className="tabular-nums text-fg">{c.count}×</span> · {c.users.length} actor{c.users.length === 1 ? "" : "s"}
            {c.offHours > 0 && <> · <span style={{ color: "var(--sev-medium)" }}>{c.offHours} off-hours</span></>}
            {c.privileged > 0 && <> · <span style={{ color: "var(--sev-medium)" }}>{c.privileged} by admin role</span></>}
            {c.failed > 0 && <> · {c.failed} failed</>}
            {c.lastMs && <> · last {timeAgoMs(c.lastMs, nowMs)}</>}
          </p>
        </div>
        <span className="shrink-0 text-slate-400">{open ? "▾" : "▸"}</span>
      </button>
      {open && (
        <div className="border-t border-slate-200 bg-surface p-4">
          <p className="text-xs leading-relaxed text-slate-500">{c.why}</p>
          <p className="mt-2 text-xs text-slate-500"><span className="font-medium text-fg">Recommended: </span>{c.action}</p>
          <div className="mt-3 overflow-x-auto rounded-md border border-slate-200">
            <table className="w-full min-w-[560px] text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-surface-2 uppercase tracking-wide text-slate-400">
                  <th className="px-3 py-2 font-medium">When</th>
                  <th className="px-3 py-2 font-medium">User · role</th>
                  <th className="px-3 py-2 font-medium">Type</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                  {hasSnippet && <th className="px-3 py-2 font-medium">Statement</th>}
                </tr>
              </thead>
              <tbody>
                {c.hits.map((h, i) => (
                  <tr key={i} className="border-b border-slate-100 text-fg">
                    <td className="whitespace-nowrap px-3 py-1.5 text-slate-500">{h.timeMs ? timeAgoMs(h.timeMs, nowMs) : "—"}{h.offHours && <span className="ml-1" style={{ color: "var(--sev-medium)" }} title="off-hours (UTC)">◐</span>}</td>
                    <td className="px-3 py-1.5 font-mono">{h.user} · <span style={{ color: h.privilegedActor ? "var(--sev-medium)" : "var(--fg-subtle)" }}>{h.role || "—"}</span></td>
                    <td className="px-3 py-1.5 font-mono text-slate-500">{h.type}</td>
                    <td className="px-3 py-1.5"><StatusText status={h.status} /></td>
                    {hasSnippet && <td className="max-w-[320px] truncate px-3 py-1.5 font-mono text-slate-500" title={h.snippet}>{h.snippet ?? "—"}</td>}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </li>
  );
}

// ---------------------------------------------------------------------------
// Coco panel
// ---------------------------------------------------------------------------

function CocoPanel({ coco, nowMs }: { coco: CocoReport; nowMs: number }) {
  return (
    <section className="overflow-hidden rounded-2xl border border-slate-200 bg-surface">
      <div className="relative flex items-center gap-3 border-b border-slate-200 p-5">
        <div className="pointer-events-none absolute -left-16 -top-16 h-40 w-40 rounded-full blur-3xl" style={{ background: `radial-gradient(closest-side, ${SNOW}22, transparent)` }} />
        <div className="relative grid h-11 w-11 place-items-center rounded-full text-lg text-white" style={{ background: `linear-gradient(135deg, ${SNOW}, #6366f1)` }}>✦</div>
        <div className="relative min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-semibold text-fg">Coco — Snowflake AI agent</h3>
            <Badge tone={coco.active ? "medium" : "info"}>{coco.active ? "active" : "idle"}</Badge>
          </div>
          <p className="text-xs text-slate-500">Cortex Agent · Analyst · LLM functions — behaviour &amp; prompt-risk watch (30 days)</p>
        </div>
      </div>
      <div className="p-5">
        <p className="text-sm leading-relaxed text-fg">{coco.narrative}</p>
        <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-5">
          <MiniStat label="Interactions" value={coco.invocations.total} />
          <MiniStat label="Cortex Agents" value={coco.invocations.agent} />
          <MiniStat label="Cortex Analyst" value={coco.invocations.analyst} />
          <MiniStat label="Attributed SQL" value={coco.attributed.length} />
          <MiniStat label="Tokens" value={coco.tokens.toLocaleString()} />
        </div>

        <div className="mt-5">
          <p className="mb-2 text-[11px] font-medium uppercase tracking-wide text-slate-400">Behavioural risk</p>
          {coco.behaviors.length === 0 ? (
            <Empty>No risky prompt behaviour in observed AI calls (injection strings, security-metadata access, or sensitive columns fed to models).</Empty>
          ) : (
            <ul className="space-y-2">
              {coco.behaviors.map((b, i) => (
                <li key={i} className="rounded-lg border border-slate-200 bg-surface-2 p-3">
                  <div className="flex items-center gap-2">
                    <SeverityChip severity={b.severity} />
                    <span className="text-sm font-medium text-fg">{b.title}</span>
                    <span className="ml-auto text-xs tabular-nums text-slate-400">{b.count}×</span>
                  </div>
                  <p className="mt-1 text-xs text-slate-500">{b.why}</p>
                  <p className="mt-1 text-xs text-slate-500"><span className="font-medium text-fg">Fix: </span>{b.action}</p>
                  {b.samples.length > 0 && (
                    <div className="mt-2 space-y-1">
                      {b.samples.map((s, j) => (
                        <code key={j} className="block truncate rounded bg-surface px-2 py-1 font-mono text-[11px] text-slate-500" title={s}>{s}</code>
                      ))}
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="mt-5">
          <p className="mb-2 text-[11px] font-medium uppercase tracking-wide text-slate-400">Governance posture</p>
          <div className="grid gap-2 sm:grid-cols-2">
            {coco.governance.map((g, i) => (
              <div key={i} className="flex items-start gap-2 rounded-lg border border-slate-200 bg-surface-2 p-3">
                <StateDot state={g.state} />
                <div>
                  <p className="text-xs font-medium text-fg">{g.label}</p>
                  <p className="mt-0.5 text-[11px] text-slate-500">{g.detail}</p>
                </div>
              </div>
            ))}
          </div>
        </div>

        {coco.attributed.length > 0 && (
          <div className="mt-5">
            <p className="mb-2 text-[11px] font-medium uppercase tracking-wide text-slate-400">SQL attributed to Coco (by statement shape)</p>
            <div className="overflow-x-auto rounded-lg border border-slate-200">
              <table className="w-full min-w-[600px] text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-surface-2 uppercase tracking-wide text-slate-400">
                    <th className="px-3 py-2 font-medium">When</th>
                    <th className="px-3 py-2 font-medium">Ran as</th>
                    <th className="px-3 py-2 font-medium">Status</th>
                    <th className="px-3 py-2 font-medium">Statement</th>
                  </tr>
                </thead>
                <tbody>
                  {coco.attributed.map((a, i) => (
                    <tr key={i} className="border-b border-slate-100 text-fg">
                      <td className="whitespace-nowrap px-3 py-1.5 text-slate-500">{a.timeMs ? timeAgoMs(a.timeMs, nowMs) : "—"}</td>
                      <td className="px-3 py-1.5 font-mono">{a.user} · {a.role || "—"}</td>
                      <td className="px-3 py-1.5"><StatusText status={a.status} /></td>
                      <td className="max-w-[340px] truncate px-3 py-1.5 font-mono text-slate-500" title={a.snippet}>{a.snippet}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}

// ---------------------------------------------------------------------------
// Access table
// ---------------------------------------------------------------------------

function UsersTable({ ds, grants }: { ds?: Dataset; grants?: Dataset }) {
  if (!ds || ds.error) return <Empty>Users unavailable{ds?.error ? `: ${ds.error}` : ""}.</Empty>;
  const users = toObjects(ds);
  const grantRows = grants ? toObjects(grants) : [];
  const rolesByUser = new Map<string, string[]>();
  for (const g of grantRows) {
    const u = g.GRANTEE_NAME ?? "";
    rolesByUser.set(u, [...(rolesByUser.get(u) ?? []), g.ROLE ?? ""]);
  }
  const PRIV = new Set(["ACCOUNTADMIN", "SECURITYADMIN", "ORGADMIN"]);

  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[640px] text-left text-sm">
        <thead>
          <tr className="border-b border-slate-200 text-xs uppercase tracking-wide text-slate-400">
            <th className="py-2 pr-4 font-medium">User</th>
            <th className="py-2 pr-4 font-medium">MFA</th>
            <th className="py-2 pr-4 font-medium">Password</th>
            <th className="py-2 pr-4 font-medium">Key-pair</th>
            <th className="py-2 pr-4 font-medium">Default role</th>
            <th className="py-2 pr-4 font-medium">Roles</th>
          </tr>
        </thead>
        <tbody>
          {users.map((u) => {
            const mfa = truthy(u.EXT_AUTHN_DUO);
            const pw = truthy(u.HAS_PASSWORD);
            const key = truthy(u.HAS_RSA_PUBLIC_KEY);
            const roles = rolesByUser.get(u.NAME ?? "") ?? [];
            return (
              <tr key={u.NAME} className="border-b border-slate-100 text-fg">
                <td className="py-2 pr-4 font-mono">{u.NAME}{truthy(u.DISABLED) && <span className="ml-2 text-[10px] text-slate-400">disabled</span>}</td>
                <td className="py-2 pr-4"><YesNo yes={mfa} goodWhen="yes" /></td>
                <td className="py-2 pr-4"><YesNo yes={pw} goodWhen="no" /></td>
                <td className="py-2 pr-4"><YesNo yes={key} goodWhen="yes" /></td>
                <td className="py-2 pr-4 font-mono text-xs"><span style={{ color: PRIV.has((u.DEFAULT_ROLE ?? "").toUpperCase()) ? "var(--sev-medium)" : undefined }}>{u.DEFAULT_ROLE ?? "—"}</span></td>
                <td className="py-2 pr-4">
                  <div className="flex flex-wrap gap-1">
                    {roles.length ? roles.map((r) => (
                      <span key={r} className="rounded px-1.5 py-0.5 text-[10px]" style={PRIV.has(r.toUpperCase()) ? { background: "color-mix(in srgb, var(--sev-medium) 16%, transparent)", color: "var(--sev-medium)" } : { background: "var(--surface-2)", color: "var(--fg-muted)" }}>{r}</span>
                    )) : <span className="text-xs text-slate-400">—</span>}
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Activity charts
// ---------------------------------------------------------------------------

function LoginActivity({ ds, nowMs }: { ds?: Dataset; nowMs: number }) {
  if (!ds || ds.error) return <Empty>Login history unavailable{ds?.error ? `: ${ds.error}` : ""}.</Empty>;
  const rows = toObjects(ds);
  if (rows.length === 0) return <Empty>No logins in the last 30 days.</Empty>;

  const days = 14;
  const buckets = new Array(days).fill(0).map((_, i) => ({ day: i, ok: 0, fail: 0 }));
  const dayMs = 86_400_000;
  for (const r of rows) {
    const t = sfTime(r.EVENT_TIMESTAMP);
    if (!t) continue;
    const ago = Math.floor((nowMs - t) / dayMs);
    if (ago < 0 || ago >= days) continue;
    const b = buckets[days - 1 - ago];
    if (truthy(r.IS_SUCCESS)) b.ok++;
    else b.fail++;
  }
  const max = Math.max(1, ...buckets.map((b) => b.ok + b.fail));

  return (
    <div>
      <div className="flex h-32 items-stretch gap-1">
        {buckets.map((b, i) => (
          <div key={i} className="group relative flex h-full flex-1 flex-col justify-end gap-0.5" title={`${b.ok} ok, ${b.fail} failed`}>
            {b.fail > 0 && <div className="rounded-t-sm" style={{ height: `${(b.fail / max) * 100}%`, background: "var(--sev-critical)" }} />}
            <div className="rounded-t-sm" style={{ height: `${(b.ok / max) * 100}%`, background: SNOW }} />
          </div>
        ))}
      </div>
      <div className="mt-2 flex items-center justify-between text-[11px] text-slate-400">
        <span>14 days ago</span>
        <Legend items={[{ c: SNOW, label: "success" }, { c: "var(--sev-critical)", label: "failed" }]} />
        <span>today</span>
      </div>
    </div>
  );
}

function QueryActivity({ ds, summary }: { ds?: Dataset; summary: SnowflakeSummary | null }) {
  if (!ds || ds.error) return <Empty>Query history unavailable{ds?.error ? `: ${ds.error}` : ""}.</Empty>;
  const rows = toObjects(ds);
  if (rows.length === 0) return <Empty>No queries in the last 7 days.</Empty>;

  const total = summary?.queries7d ?? rows.length;
  const fail = summary?.queryFailures7d ?? 0;
  const ok = total - fail;
  const byType = new Map<string, number>();
  for (const r of rows) byType.set(r.QUERY_TYPE ?? "OTHER", (byType.get(r.QUERY_TYPE ?? "OTHER") ?? 0) + 1);
  const top = [...byType.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
  const maxType = Math.max(1, ...top.map((t) => t[1]));

  return (
    <div>
      <div className="mb-1 flex items-center justify-between text-xs text-slate-500">
        <span>{ok.toLocaleString()} succeeded</span>
        <span style={{ color: "var(--sev-critical)" }}>{fail.toLocaleString()} failed</span>
      </div>
      <div className="flex h-2.5 overflow-hidden rounded-full bg-surface-2">
        <div className="h-full" style={{ width: `${(ok / total) * 100}%`, background: SNOW }} />
        <div className="h-full" style={{ width: `${(fail / total) * 100}%`, background: "var(--sev-critical)" }} />
      </div>
      <p className="mt-4 mb-2 text-[11px] uppercase tracking-wide text-slate-400">Top query types (sampled)</p>
      <div className="space-y-1.5">
        {top.map(([type, n]) => (
          <div key={type} className="flex items-center gap-2">
            <span className="w-28 shrink-0 truncate font-mono text-xs text-slate-500" title={type}>{type}</span>
            <div className="h-2 flex-1 rounded-full bg-surface-2">
              <div className="h-full rounded-full" style={{ width: `${(n / maxType) * 100}%`, background: SNOW }} />
            </div>
            <span className="w-10 shrink-0 text-right text-xs tabular-nums text-slate-400">{n}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Primitives (shasta-styled)
// ---------------------------------------------------------------------------

function Card({ title, hint, children }: { title: string; hint?: string; children: React.ReactNode }) {
  return (
    <section className="rounded-2xl border border-slate-200 bg-surface p-5">
      <SectionHead title={title} hint={hint} />
      {children}
    </section>
  );
}

function SectionHead({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="mb-4 flex items-baseline justify-between">
      <h3 className="text-sm font-semibold text-fg">{title}</h3>
      {hint && <span className="text-xs text-slate-400">{hint}</span>}
    </div>
  );
}

function Kpi({ label, value, sub, accent }: { label: string; value: number | string; sub?: string; accent?: string }) {
  return (
    <div className="rounded-2xl border border-slate-200 bg-surface p-4">
      <div className="text-2xl font-semibold tabular-nums" style={{ color: accent ?? "var(--fg)" }}>{value}</div>
      <div className="mt-0.5 text-xs font-medium text-fg">{label}</div>
      {sub && <div className="mt-0.5 truncate text-[11px] text-slate-400" title={sub}>{sub}</div>}
    </div>
  );
}

function MiniStat({ label, value }: { label: string; value: number | string }) {
  return (
    <div className="rounded-lg border border-slate-200 bg-surface-2 p-3">
      <div className="text-lg font-semibold tabular-nums text-fg">{value}</div>
      <div className="text-[11px] text-slate-500">{label}</div>
    </div>
  );
}

function Field({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="rounded-md border border-slate-200 bg-surface-2 p-3">
      <div className="text-[11px] font-medium uppercase tracking-wide text-slate-400">{label}</div>
      <div className={`mt-1 break-all text-sm text-fg ${mono ? "font-mono text-xs" : ""}`}>{value}</div>
    </div>
  );
}

function FilterChip({ children, active, onClick, color }: { children: React.ReactNode; active: boolean; onClick: () => void; color: string }) {
  return (
    <button onClick={onClick} className="rounded-full border px-2.5 py-1 text-xs transition" style={{ borderColor: active ? color : "var(--border)", background: active ? `color-mix(in srgb, ${color} 12%, transparent)` : "transparent", color: active ? "var(--fg)" : "var(--fg-muted)" }}>
      {children}
    </button>
  );
}

function StateDot({ state }: { state: "ok" | "attention" | "unknown" }) {
  const color = state === "ok" ? "var(--pos)" : state === "attention" ? "var(--sev-medium)" : "var(--fg-subtle)";
  return <span className="mt-1 h-2 w-2 shrink-0 rounded-full" style={{ background: color }} />;
}

const SEV_META: Record<Severity, { tone: "critical" | "high" | "medium" | "low" | "info"; label: string }> = {
  critical: { tone: "critical", label: "Critical" },
  high: { tone: "high", label: "High" },
  medium: { tone: "medium", label: "Medium" },
  low: { tone: "low", label: "Low" },
  informational: { tone: "info", label: "Info" },
};

function SeverityChip({ severity }: { severity: Severity }) {
  const s = SEV_META[severity] ?? SEV_META.informational;
  return <Badge tone={s.tone}>{s.label}</Badge>;
}

function sevColor(severity: Severity): string {
  return { critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)", low: "var(--sev-low)", informational: "var(--fg-subtle)" }[severity] ?? "var(--fg-subtle)";
}

function StatusPill({ status }: { status: string }) {
  const ok = status === "connected";
  const color = ok ? "var(--pos)" : "var(--sev-critical)";
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px]" style={{ color, borderColor: `color-mix(in srgb, ${color} 30%, transparent)`, background: `color-mix(in srgb, ${color} 10%, transparent)` }}>
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: color }} />
      {status}
    </span>
  );
}

function StatusText({ status }: { status: string }) {
  const ok = (status ?? "").toUpperCase() === "SUCCESS";
  return <span style={{ color: ok ? "var(--pos)" : "var(--sev-critical)" }}>{status || "—"}</span>;
}

function YesNo({ yes, goodWhen }: { yes: boolean; goodWhen: "yes" | "no" }) {
  const good = goodWhen === "yes" ? yes : !yes;
  const color = good ? "var(--pos)" : "var(--sev-critical)";
  return (
    <span className="inline-flex items-center gap-1 text-xs" style={{ color }}>
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: color }} />
      {yes ? "yes" : "no"}
    </span>
  );
}

function Legend({ items }: { items: { c: string; label: string }[] }) {
  return (
    <span className="flex items-center gap-3">
      {items.map((i) => (
        <span key={i.label} className="flex items-center gap-1">
          <span className="h-2 w-2 rounded-sm" style={{ background: i.c }} />
          {i.label}
        </span>
      ))}
    </span>
  );
}

function Empty({ children }: { children: React.ReactNode }) {
  return <p className="rounded-md border border-slate-200 bg-surface-2 p-4 text-sm text-slate-500">{children}</p>;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const truthy = (v: string | null | undefined) => v != null && /^(true|1|yes)$/i.test(v);

function sfTime(v: string | null | undefined): number | null {
  if (!v) return null;
  const n = Number(v);
  if (!Number.isFinite(n)) {
    const d = Date.parse(v);
    return Number.isNaN(d) ? null : d;
  }
  return Math.round(n * 1000);
}

function timeAgo(iso: string, nowMs: number): string {
  return timeAgoMs(Date.parse(iso), nowMs);
}

function timeAgoMs(ms: number, nowMs: number): string {
  const diff = nowMs - ms;
  if (Number.isNaN(diff)) return "never";
  const m = Math.floor(diff / 60000);
  if (m < 1) return "just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

function severityLine(bySev: Record<string, number>): string {
  const order = ["critical", "high", "medium", "low", "informational"];
  const parts = order.filter((s) => bySev[s]).map((s) => `${bySev[s]} ${s}`);
  return parts.join(" · ") || "none";
}
