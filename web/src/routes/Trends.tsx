import { useEffect, useState } from "react";
import {
  ResponsiveContainer, LineChart, Line, BarChart, Bar,
  XAxis, YAxis, CartesianGrid, Tooltip, Legend,
} from "recharts";
import { api, type TrendsResponse } from "../lib/api";
import { useChartColors } from "../theme/useChartColors";

/* Posture-over-time view. Reads GET /v1/trends. TrendsView is presentational
 * (renders from `data`) so it can be previewed with sample data; Trends is the
 * fetching container mounted on the Dashboard. */

// Severity colors use semantic CSS vars so they track theme changes.
const SEV_COLORS = {
  Critical: "var(--sev-critical)",
  High:     "var(--sev-high)",
  Medium:   "var(--sev-medium)",
};

function Card({ title, subtitle, children }: { title: string; subtitle?: string; children: React.ReactNode }) {
  return (
    <div className="bg-surface border border-slate-200 rounded-2xl p-5 shadow-sm">
      <div className="mb-3">
        <div className="text-sm font-semibold text-slate-900">{title}</div>
        {subtitle && <div className="text-xs text-slate-500">{subtitle}</div>}
      </div>
      {children}
    </div>
  );
}

export function TrendsView({ data }: { data: TrendsResponse }) {
  const chart = useChartColors();
  if (data.scans.length < 2) {
    return (
      <section>
        <h2 className="text-lg font-semibold text-slate-900 mb-2">Posture over time</h2>
        <div className="bg-surface border border-slate-200 rounded-2xl p-6 text-sm text-slate-500">
          Trends appear after your second scan — we compare each scan to the one before it.
        </div>
      </section>
    );
  }

  const nameById: Record<string, string> = {};
  data.scans.forEach((s) => {
    nameById[s.scan_id] = new Date(s.started_at).toLocaleDateString(undefined, { month: "short", day: "numeric" });
  });
  const nm = (id: string) => nameById[id] ?? id.slice(0, 6);

  const sevData = data.open_by_severity.map((p) => ({
    name: nm(p.scan_id), Critical: p.critical, High: p.high, Medium: p.medium,
  }));
  const flowData = data.flow.map((p) => ({ name: nm(p.scan_id), Opened: p.opened, Closed: p.closed }));

  const fwNames = Object.keys(data.framework_pass_rate).slice(0, 4);
  const fwData = data.scans.map((s) => {
    const row: Record<string, string | number> = { name: nm(s.scan_id) };
    fwNames.forEach((fw) => {
      const pt = data.framework_pass_rate[fw]?.find((x) => x.scan_id === s.scan_id);
      if (pt) row[fw.toUpperCase()] = pt.pct;
    });
    return row;
  });

  return (
    <section>
      <h2 className="text-lg font-semibold text-slate-900 mb-3">Posture over time</h2>

      {/* HIDDEN: Posture hero tile superseded by PostureHero on Dashboard (Slice 2).
          The embedded tile used risk_index (lower=better) polarity; PostureHero flips
          it (higher score = better posture). Showing both creates a contradiction. */}

      <div className="grid grid-cols-1 gap-4">
        {/* Open findings by severity */}
        <div>
          <Card title="Open findings by severity" subtitle="across recent scans">
            <ResponsiveContainer width="100%" height={180}>
              <LineChart data={sevData} margin={{ top: 4, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke={chart.grid} />
                <XAxis dataKey="name" tick={{ fontSize: 11, fill: chart.axis }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: chart.axis }} />
                <Tooltip />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                {(["Critical", "High", "Medium"] as const).map((k) => (
                  <Line key={k} type="monotone" dataKey={k} stroke={SEV_COLORS[k]} strokeWidth={2} dot={false} />
                ))}
              </LineChart>
            </ResponsiveContainer>
          </Card>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 mt-4">
        {/* Opened vs closed flow */}
        <Card title="Opened vs closed" subtitle="new findings vs auto-closed, per scan">
          <ResponsiveContainer width="100%" height={180}>
            <BarChart data={flowData} margin={{ top: 4, right: 8, left: -16, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke={chart.grid} />
              <XAxis dataKey="name" tick={{ fontSize: 11, fill: chart.axis }} />
              <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: chart.axis }} />
              <Tooltip />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <Bar dataKey="Opened" fill={chart.series[0]} radius={[3, 3, 0, 0]} />
              <Bar dataKey="Closed" fill={chart.series[1]} radius={[3, 3, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </Card>

        {/* Framework pass-rate */}
        <Card title="Compliance pass-rate" subtitle="% passing per framework">
          <ResponsiveContainer width="100%" height={180}>
            <LineChart data={fwData} margin={{ top: 4, right: 8, left: -16, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke={chart.grid} />
              <XAxis dataKey="name" tick={{ fontSize: 11, fill: chart.axis }} />
              <YAxis domain={[0, 100]} tick={{ fontSize: 11, fill: chart.axis }} />
              <Tooltip />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              {fwNames.map((fw, i) => (
                <Line key={fw} type="monotone" dataKey={fw.toUpperCase()}
                      stroke={chart.series[i % chart.series.length]} strokeWidth={2} dot={false} connectNulls />
              ))}
            </LineChart>
          </ResponsiveContainer>
        </Card>
      </div>
    </section>
  );
}

/**
 * Trends fetching container. When `data` is provided (lifted from Dashboard),
 * it is used directly and no self-fetch is issued — prevents double-fetching.
 * When `data` is undefined, falls back to self-fetching from api.trends().
 */
export function Trends({ data: dataProp }: { data?: TrendsResponse | null }) {
  const [fetched, setFetched] = useState<TrendsResponse | null>(null);
  const [failed, setFailed] = useState(false);
  const selfFetch = dataProp === undefined;

  useEffect(() => {
    if (!selfFetch) return;
    api.trends().then(setFetched).catch(() => setFailed(true));
  }, [selfFetch]);

  const data = selfFetch ? fetched : dataProp;

  if (failed) return null;                         // fail quiet — never break the Dashboard
  if (!data) return <div className="text-sm text-slate-500">Loading trends…</div>;
  return <TrendsView data={data} />;
}
