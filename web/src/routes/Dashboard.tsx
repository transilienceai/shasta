import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useEffect, useState } from "react";
import {
  PieChart, Pie, Cell, Tooltip as RTooltip, ResponsiveContainer,
  BarChart, Bar, XAxis, YAxis, CartesianGrid,
} from "recharts";
import { api, type Connection, type AlertEvent, type ComplianceSummary, type FindingsSummary, type LatestScan, type TrendsResponse } from "../lib/api";
import { ScanTypeBadge } from "../scan/ScanTypeBadge";
import { ScanPicker } from "../scan/ScanPicker";
import { mostRecentCompletedScan, relativeTime } from "../scan/scanLabels";
import { Trends } from "./Trends";
import { Badge } from "../components/ui/Badge";
import { useChartColors } from "../theme/useChartColors";
import { PostureHero } from "../components/posture/PostureHero";
import { StatDelta } from "../components/posture/StatDelta";
import { deriveCriticalDelta } from "../lib/posture";
import { SnowflakeSection } from "../snowflake/SnowflakeSection";
import { useSnowflake } from "../lib/useSnowflake";

const SEVERITY_COLORS: Record<string, string> = {
  critical: "var(--sev-critical)",
  high:     "var(--sev-high)",
  medium:   "var(--sev-medium)",
  low:      "var(--sev-low)",
  info:     "#94a3b8",
};

const CLOUD_COLORS: Record<string, string> = {
  aws:       "#f97316",
  azure:     "#0078d4",
  gcp:       "#4285f4",
  entra:     "#737e8c",
  snowflake: "#29B5E8",
};

const SNOW = "#29B5E8";

const FRAMEWORK_LABEL: Record<string, string> = {
  soc2:      "SOC 2",
  cis_aws:   "CIS AWS",
  cis_azure: "CIS Azure",
  cis_gcp:   "CIS GCP",
  mcsb:      "MCSB",
  iso27001:  "ISO 27001",
  hipaa:     "HIPAA",
  fedramp:   "FedRAMP",
  pci_dss:   "PCI DSS",
};

export function Dashboard() {
  const nav = useNavigate();
  const [searchParams] = useSearchParams();
  const scanId = searchParams.get("scan") || undefined;
  const chart = useChartColors();
  const [conns,      setConns]      = useState<Connection[] | null>(null);
  const [alerts,     setAlerts]     = useState<AlertEvent[] | null>(null);
  const [critical,   setCritical]   = useState<number | null>(null);
  const [compliance, setCompliance] = useState<ComplianceSummary | null>(null);
  const [summary,    setSummary]    = useState<FindingsSummary | null>(null);
  const [openAlert,  setOpenAlert]  = useState<AlertEvent | null>(null);
  const [latestScan, setLatestScan] = useState<LatestScan | null>(null);
  const [trendsData, setTrendsData] = useState<TrendsResponse | null>(null);
  const sf = useSnowflake();               // Snowflake folded into the same widgets
  const [sfOpen, setSfOpen] = useState(false);

  useEffect(() => {
    api.listConnections().then((r) => {
      setConns(r.connections);
      setLatestScan(mostRecentCompletedScan(r.connections));
    }).catch(() => { setConns([]); setLatestScan(null); });
    api.listEvents({ limit: 5 }).then((r) => setAlerts(r.events)).catch(() => setAlerts([]));
    api.listEvents({ severity: "critical,high", kind: "alert", limit: 1 })
       .then((r) => setCritical(r.total))
       .catch(() => setCritical(null));
    api.complianceSummary({ scanId }).then(setCompliance).catch(() => setCompliance(null));
    api.findingsSummary({ scanId }).then(setSummary).catch(() => setSummary(null));
    // Lift trends fetch here so PostureHero and TrendsView share one response.
    // Fail-soft: on error, set an EMPTY TrendsResponse (not null) so PostureHero
    // shows a flat arrow and the embedded Trends renders its "appears after your
    // second scan" empty-state — rather than a stuck "Loading trends…" spinner
    // (null reads as still-loading). Empty arrays null-guard identically in
    // derivePosture / deriveCriticalDelta.
    api.trends()
      .then(setTrendsData)
      .catch(() => setTrendsData({ scans: [], open_by_severity: [], framework_pass_rate: {}, flow: [], posture: [] }));
  }, [scanId]);

  const sfr = sf.rollup;

  // Connected-cloud count includes a connected Snowflake account.
  const activeConns = conns?.filter((c) => c.status === "active").length;
  const connectedClouds =
    conns === null && !sf.loaded ? null : (activeConns ?? 0) + (sfr.connected ? 1 : 0);

  // Finding status tiles — cloud findings + Snowflake findings.
  const anyData = summary !== null || sfr.connected;
  const failCount    = (summary?.by_status.fail    ?? 0) + sfr.byStatus.fail;
  const partialCount = (summary?.by_status.partial ?? 0) + sfr.byStatus.partial;
  const passCount    = (summary?.by_status.pass    ?? 0) + sfr.byStatus.pass;

  // Risk distribution — merge Snowflake severities into the cloud severities.
  const mergedSeverity: Record<string, number> = { ...(summary?.by_severity ?? {}) };
  for (const [sev, n] of Object.entries(sfr.bySeverity)) mergedSeverity[sev] = (mergedSeverity[sev] ?? 0) + n;
  const severitySlices = Object.entries(mergedSeverity)
    .filter(([, n]) => n > 0)
    .map(([sev, n]) => ({ name: sev, value: n }));

  // By-source bars — Snowflake is one more source alongside the clouds.
  const cloudBars = [
    ...(summary
      ? Object.entries(summary.by_cloud).filter(([, n]) => n > 0).map(([cloud, n]) => ({ name: cloud.toUpperCase(), key: cloud, value: n }))
      : []),
    ...(sfr.findingsTotal > 0 ? [{ name: "SNOWFLAKE", key: "snowflake", value: sfr.findingsTotal }] : []),
  ];

  return (
    <div className="max-w-6xl">
      <div className="flex items-start justify-between">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-3xl font-bold tracking-tight">Security Posture</h1>
            <div className="flex items-center gap-2">
              <ScanTypeBadge tier={latestScan?.tier ?? null} at={latestScan?.started_at ?? null} />
              <ScanPicker />
            </div>
          </div>
          <p className="text-slate-600 mt-1">
            Live posture, real-time signals, and compliance snapshot across your connected clouds.
          </p>
        </div>
      </div>

      {openAlert && <AlertDetailModal event={openAlert} onClose={() => setOpenAlert(null)} />}

      {/* PostureHero — compliance score + band + trend arrow */}
      {compliance && (
        <div className="mt-8">
          <PostureHero compliance={compliance} trends={trendsData} />
        </div>
      )}

      {/* Headline stats — full finding picture: fail / partial / pass */}
      <div className="mt-4 grid grid-cols-2 md:grid-cols-5 gap-4">
        <StatTile label="Connected clouds" value={connectedClouds ?? "—"} onClick={() => nav("/connect")} />
        <StatTile label="Fail"    value={anyData ? failCount    : "—"} tone="red"   onClick={() => nav("/findings?status=fail")} />
        <StatTile label="Partial" value={anyData ? partialCount : "—"} tone="amber" onClick={() => nav("/findings?status=partial")} />
        <StatTile label="Pass"    value={anyData ? passCount    : "—"} tone="green" onClick={() => nav("/findings?status=pass")} />
        <StatTile label="Critical alerts"  value={critical ?? "—"} tone="red" delta={<StatDelta value={deriveCriticalDelta(trendsData)} goodWhen="down" />} />
      </div>

      {/* Posture over time — closure/trend story, above the point-in-time charts */}
      <div className="mt-8">
        <Trends data={trendsData} />
      </div>

      {/* Risk distribution + by source (clouds + Snowflake) */}
      {severitySlices.length > 0 && (
        <div className="mt-6 grid grid-cols-1 md:grid-cols-2 gap-4">
          <ChartCard title="Risk distribution" subtitle={`${(summary?.total ?? 0) + sfr.findingsTotal} open findings`}>
            <ResponsiveContainer width="100%" height={220}>
              <PieChart>
                <Pie
                  data={severitySlices}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={50}
                  outerRadius={85}
                  paddingAngle={2}
                  onClick={(d: unknown) => {
                    const name = (d as { name?: string })?.name;
                    if (name) nav(`/findings?severity=${name}`);
                  }}
                  style={{ cursor: "pointer" }}
                >
                  {severitySlices.map((s) => (
                    <Cell key={s.name} fill={SEVERITY_COLORS[s.name] ?? "#94a3b8"} />
                  ))}
                </Pie>
                <RTooltip contentStyle={{ borderRadius: 8, fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
            <Legend items={severitySlices.map((s) => ({ label: s.name, color: SEVERITY_COLORS[s.name], value: s.value }))} />
          </ChartCard>

          <ChartCard title="By source" subtitle="Open findings per connected source">
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={cloudBars} margin={{ top: 8, right: 8, left: -16, bottom: 8 }}>
                <CartesianGrid strokeDasharray="3 3" stroke={chart.grid} />
                <XAxis dataKey="name" tick={{ fontSize: 12, fill: chart.axis }} />
                <YAxis tick={{ fontSize: 12, fill: chart.axis }} allowDecimals={false} />
                <RTooltip contentStyle={{ borderRadius: 8, fontSize: 12 }} />
                <Bar
                  dataKey="value"
                  radius={[6, 6, 0, 0]}
                  onClick={(d: unknown) => {
                    const key = (d as { key?: string })?.key;
                    if (key) nav(`/findings?cloud=${key}`);
                  }}
                  style={{ cursor: "pointer" }}
                >
                  {cloudBars.map((b) => (
                    <Cell key={b.key} fill={CLOUD_COLORS[b.key] ?? "#94a3b8"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </ChartCard>
        </div>
      )}

      {/* Compliance posture — grouped by family (CME-v2 S4) */}
      {compliance && Object.keys(compliance.summary).length > 0 && (
        <div className="mt-10">
          <h2 className="font-semibold text-lg mb-3">Compliance posture</h2>
          {(["security", "ai", "industry", "privacy"] as const).map((family) => {
            const entries = Object.entries(compliance.summary)
              .filter(([k]) => compliance.frameworks_meta?.[k]?.family === family)
              .sort(([, a], [, b]) => b.total - a.total);
            if (entries.length === 0) return null;
            return (
              <div key={family} className="mb-5">
                <h3 className="text-sm font-medium text-slate-600 mb-2 uppercase tracking-wide">{family} frameworks</h3>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                  {entries.map(([framework, agg]) => (
                    <FrameworkCard
                      key={framework}
                      framework={framework}
                      agg={agg}
                      meta={compliance.frameworks_meta?.[framework]}
                      onClick={() => nav(`/findings?framework=${framework}`)}
                    />
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Recent activity */}
      <div className="mt-10 p-6 rounded-2xl border border-slate-200 bg-surface">
        <h2 className="font-semibold text-lg">Recent activity</h2>
        {alerts === null ? (
          <p className="text-slate-500 mt-3 text-sm">Loading…</p>
        ) : alerts.length === 0 ? (
          <p className="text-slate-500 mt-3 text-sm">No alerts yet. Real-time signals show up here as your connected clouds emit them.</p>
        ) : (
          <ul className="mt-4 divide-y divide-slate-100">
            {alerts.map((e) => (
              <li key={e.event_id}>
                <button
                  type="button"
                  onClick={() => setOpenAlert(e)}
                  className="w-full text-left py-3 px-2 -mx-2 rounded-lg flex items-start gap-3 text-sm hover:bg-slate-50 transition"
                >
                  <SeverityDot severity={e.severity} />
                  <div className="flex-1 min-w-0">
                    <div className="font-medium truncate">{e.title}</div>
                    <div className="text-xs text-slate-500 mt-0.5">
                      {e.kind} · {e.source} · {relativeTime(e.fired_at)}
                    </div>
                  </div>
                  <span className="text-slate-300 text-xs">→</span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>

      {/* Connections — clouds + Snowflake in one combined list. Snowflake
          expands inline to its full posture panels; there is no separate block. */}
      <div className="mt-10 p-6 rounded-2xl border border-slate-200 bg-surface">
        <h2 className="font-semibold text-lg">Your connections</h2>
        {conns === null && !sf.loaded ? (
          <p className="text-slate-500 mt-3 text-sm">Loading…</p>
        ) : (conns?.length ?? 0) === 0 && !sfr.connected ? (
          <div className="mt-4">
            <p className="text-slate-600">Nothing connected yet.</p>
            <div className="mt-3 flex flex-wrap items-center gap-4">
              <Link to="/connect" className="text-blue-600 hover:underline">Connect your first cloud →</Link>
              {sf.loaded && (
                <button type="button" onClick={() => setSfOpen(true)} className="text-blue-600 hover:underline">
                  Connect Snowflake →
                </button>
              )}
            </div>
          </div>
        ) : (
          <ul className="mt-4 divide-y divide-slate-100">
            {(conns ?? []).map((c) => (
              <li key={c.conn_id} className="py-3 flex items-center justify-between text-sm">
                <div>
                  <div className="font-medium">{c.display_name}</div>
                  <div className="text-slate-500 text-xs">
                    {c.cloud_type.toUpperCase()} · {c.account_identifier ?? "—"}
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  <StatusPill status={c.status} />
                  {(c.status === "pending" || c.status === "error") && (
                    <button
                      type="button"
                      onClick={async () => {
                        if (!window.confirm(
                          `Delete this ${c.status} ${c.cloud_type.toUpperCase()} connection? This cannot be undone.`,
                        )) return;
                        try {
                          await api.deleteConnection(c.conn_id);
                          const r = await api.listConnections();
                          setConns(r.connections);
                        } catch (e) {
                          window.alert(`Delete failed: ${(e as Error).message}`);
                        }
                      }}
                      className="text-xs text-red-600 hover:underline"
                    >
                      Delete
                    </button>
                  )}
                </div>
              </li>
            ))}

            {/* Snowflake as a first-class connection, expandable to its detail. */}
            {sfr.connected && (
              <li className="py-3">
                <button
                  type="button"
                  onClick={() => setSfOpen((o) => !o)}
                  className="w-full flex items-center justify-between text-sm text-left group"
                >
                  <div>
                    <div className="font-medium flex items-center gap-2">
                      <span className="grid h-5 w-5 place-items-center rounded text-[9px] font-bold text-white" style={{ background: SNOW }}>sf</span>
                      {sfr.accountLabel}
                    </div>
                    <div className="text-slate-500 text-xs">
                      SNOWFLAKE · {sfr.findingsTotal} findings · read-only SQL API
                    </div>
                  </div>
                  <div className="flex items-center gap-3">
                    <Badge tone="pass">connected</Badge>
                    <span className="text-xs text-slate-400 group-hover:text-slate-600">
                      {sfOpen ? "Hide details ▾" : "Details ▸"}
                    </span>
                  </div>
                </button>
              </li>
            )}
          </ul>
        )}

        {/* Inline drill-down — the full Snowflake posture panels, on demand. */}
        {sfOpen && (
          <div className="mt-6 pt-6 border-t border-slate-100">
            <SnowflakeSection embedded />
          </div>
        )}
      </div>
    </div>
  );
}

function StatTile({ label, value, onClick, tone, delta }: { label: string; value: string | number; onClick?: () => void; tone?: "red" | "amber" | "green"; delta?: React.ReactNode }) {
  const interactive = !!onClick;
  const valueClass = tone === "red"   ? "text-red-600"
                   : tone === "amber" ? "text-amber-600"
                   : tone === "green" ? "text-green-600"
                   : "text-slate-900";
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={!interactive}
      className={`text-left rounded-2xl bg-surface border border-slate-200 p-5 transition w-full
        ${interactive ? "hover:border-blue-400 cursor-pointer" : "cursor-default"}`}
    >
      <div className="text-xs text-slate-500 uppercase tracking-wide">{label}</div>
      <div className={`text-3xl font-bold mt-1 ${valueClass}`}>{value}</div>
      {delta ? <div className="mt-1">{delta}</div> : null}
    </button>
  );
}

function ChartCard({ title, subtitle, children }: { title: string; subtitle?: string; children: React.ReactNode }) {
  return (
    <div className="rounded-2xl bg-surface border border-slate-200 p-5">
      <div className="flex items-baseline justify-between">
        <h3 className="font-semibold">{title}</h3>
        {subtitle && <span className="text-xs text-slate-500">{subtitle}</span>}
      </div>
      <div className="mt-3">{children}</div>
    </div>
  );
}

function Legend({ items }: { items: { label: string; color: string; value: number }[] }) {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 mt-2 text-xs text-slate-600">
      {items.map((i) => (
        <li key={i.label} className="flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: i.color }} />
          <span className="capitalize">{i.label}</span>
          <span className="text-slate-400">{i.value}</span>
        </li>
      ))}
    </ul>
  );
}

function FrameworkCard({ framework, agg, meta, onClick }: {
  framework: string;
  agg:       { total: number; passing: number; failing: number; score_pct: number };
  meta?:     { name: string; family: string; source_url: string; version: string };
  onClick?:  () => void;
}) {
  const barColor = agg.score_pct >= 80 ? "var(--pos)" : agg.score_pct >= 50 ? "var(--sev-medium)" : "var(--sev-low)";
  const label = meta?.name ?? FRAMEWORK_LABEL[framework] ?? framework.toUpperCase();
  return (
    <button
      type="button"
      onClick={onClick}
      title="Mapping only — not a compliance attestation. Verify with your auditor."
      className="text-left rounded-2xl border border-slate-200 bg-surface p-5 w-full hover:border-blue-400 transition cursor-pointer"
    >
      <div className="flex items-start justify-between gap-2">
        <span className="text-xs text-slate-500 uppercase tracking-wide">{label}</span>
        <span className="text-3xl font-bold text-fg leading-none tabular-nums">{agg.score_pct}%</span>
      </div>
      <div className="h-1.5 w-full rounded-full bg-surface-2 overflow-hidden mt-2">
        <div className="h-full rounded-full transition-all" style={{ width: `${agg.score_pct}%`, background: barColor }} />
      </div>
      <div className="text-xs text-slate-500 mt-2">
        {agg.passing} passing · {agg.failing} failing · {agg.total} controls
      </div>
    </button>
  );
}

function AlertDetailModal({ event, onClose }: { event: AlertEvent; onClose: () => void }) {
  return (
    <div className="fixed inset-0 bg-black/40 flex items-center justify-center p-4 z-50">
      <div className="bg-surface rounded-2xl shadow-xl w-full max-w-2xl max-h-[85vh] flex flex-col">
        <div className="flex items-start justify-between gap-4 p-5 border-b border-slate-200">
          <div className="flex items-start gap-3 flex-1 min-w-0">
            <SeverityDot severity={event.severity} />
            <div className="flex-1 min-w-0">
              <h2 className="font-semibold leading-tight">{event.title}</h2>
              <div className="text-xs text-slate-500 mt-1 flex flex-wrap gap-x-3">
                <span className="capitalize">{event.severity}</span>
                <span>·</span>
                <span>{event.kind}</span>
                <span>·</span>
                <span className="font-mono">{event.source}</span>
              </div>
            </div>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-700 text-lg">✕</button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4 text-sm">
          {event.description && (
            <Section title="Description">
              <p className="text-slate-700 whitespace-pre-wrap">{event.description}</p>
            </Section>
          )}

          {event.resource_arn && (
            <Section title="Resource">
              <code className="font-mono text-xs text-slate-700 break-all bg-slate-50 px-2 py-1 rounded">
                {event.resource_arn}
              </code>
            </Section>
          )}

          {event.actor && (
            <Section title="Actor">
              <code className="font-mono text-xs text-slate-700 break-all bg-slate-50 px-2 py-1 rounded">
                {event.actor}
              </code>
            </Section>
          )}

          <Section title="Timeline">
            {/* Intentionally absolute — forensic detail view benefits from exact timestamps */}
            <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-xs">
              <dt className="text-slate-500">Fired at</dt>
              <dd>{new Date(event.fired_at).toLocaleString()}</dd>
              <dt className="text-slate-500">Ingested</dt>
              <dd>{new Date(event.ingested_at).toLocaleString()}</dd>
            </dl>
          </Section>

          <Section title="Identifier">
            <code className="font-mono text-xs text-slate-500">{event.event_id}</code>
          </Section>
        </div>
      </div>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="text-xs font-semibold uppercase tracking-wide text-slate-500">{title}</div>
      <div className="mt-1">{children}</div>
    </div>
  );
}

function SeverityDot({ severity }: { severity: AlertEvent["severity"] }) {
  const color = {
    critical: "bg-red-500",
    high:     "bg-amber-500",
    medium:   "bg-yellow-500",
    low:      "bg-slate-400",
    info:     "bg-slate-300",
  }[severity];
  return <span className={`mt-1.5 w-2 h-2 rounded-full ${color} shrink-0`} />;
}

function StatusPill({ status }: { status: Connection["status"] }) {
  const tone = status === "active"  ? "pass"
             : status === "error"   ? "critical"
             : status === "pending" ? "medium"
             : "info" as const;
  return <Badge tone={tone}>{status}</Badge>;
}
