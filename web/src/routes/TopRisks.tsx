import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, type Finding, type LatestScan } from "../lib/api";
import { ScanTypeBadge } from "../scan/ScanTypeBadge";
import { ScanPicker } from "../scan/ScanPicker";
import { mostRecentCompletedScan, relativeTime } from "../scan/scanLabels";
import { Badge } from "../components/ui/Badge";
import { FrameworkTags } from "./FrameworkTags";
import { useSnowflake } from "../lib/useSnowflake";
import type { SnowflakePayload } from "../lib/snowflakeApi";

// Snowflake findings come from the integration service, not shasta's findings
// backend — map them into the shared Finding shape (tagged snowflake: so
// cloudOf classifies them) so they list alongside cloud findings.
function snowflakeAsFindings(p: SnowflakePayload | null): Finding[] {
  if (!p || p.connection.status !== "connected") return [];
  return p.findings.map((f) => ({
    finding_id:    f.id,
    check_id:      f.id,
    title:         f.title,
    check_title:   f.title,
    description:   f.description,
    severity:      (f.severity === "informational" ? "info" : f.severity) as Finding["severity"],
    status:        (f.status === "warning" ? "partial" : f.status) as Finding["status"],
    resource_arn:  `snowflake:${f.resourceId}`,
    resource_type: f.resourceType,
    region:        null,
    domain:        f.domain,
    frameworks:    {},
    remediation:   f.remediation ?? null,
    first_seen:    p.now,
    last_seen:     p.now,
  }));
}

// ---------------------------------------------------------------------------
// Findings page — every finding (fail / partial / pass), rolled up by check
// into cards, with a user-chosen top-level grouping.
// ---------------------------------------------------------------------------

type GroupDim = "status" | "category" | "cloud" | "framework";
type Status   = "fail" | "partial" | "pass" | "closed";

const CLOUD_FILTERS: { key: string | undefined; label: string }[] = [
  { key: undefined,   label: "All sources" },
  { key: "aws",       label: "AWS" },
  { key: "azure",     label: "Azure" },
  { key: "entra",     label: "Entra" },
  { key: "gcp",       label: "GCP" },
  { key: "snowflake", label: "Snowflake" },
];

const GROUP_DIMS: { key: GroupDim; label: string }[] = [
  { key: "status",    label: "Status" },
  { key: "category",  label: "Category" },
  { key: "cloud",     label: "Cloud" },
  { key: "framework", label: "Compliance Framework" },
];

const STATUS_ORDER: Status[] = ["fail", "partial", "pass"];
const STATUS_LABEL: Record<Status, string> = { fail: "Fail", partial: "Partial", pass: "Pass", closed: "Closed" };

const SEV_RANK: Record<string, number> = { critical: 1, high: 2, medium: 3, low: 4, info: 5 };

const DOMAIN_LABEL: Record<string, string> = {
  iam: "Identity & Access", organizations: "Organizations", cloudfront: "CDN / Edge",
  logging: "Logging", compute: "Compute", storage: "Storage", networking: "Networking",
  encryption: "Encryption", database: "Databases", databases: "Databases",
  monitoring: "Monitoring", secrets: "Secrets", governance: "Governance",
  appservice: "App Service", backup: "Backup", diagnostic_settings: "Diagnostic settings",
  private_endpoints: "Private endpoints", cloud_run: "Cloud Run", ai: "AI", other: "Other",
};

export const FRAMEWORK_LABEL: Record<string, string> = {
  soc2: "SOC 2", cis_aws: "CIS AWS", cis_azure: "CIS Azure", cis_gcp: "CIS GCP",
  mcsb: "MCSB", iso27001: "ISO 27001", hipaa: "HIPAA",
  fedramp: "FedRAMP", pci_dss: "PCI DSS",
  nist_ai_rmf: "NIST AI RMF", iso_42001: "ISO 42001", eu_ai_act: "EU AI Act",
  owasp_llm_top10: "OWASP LLM Top 10", owasp_agentic: "OWASP Agentic",
  nist_ai_600_1: "NIST AI 600-1", mitre_atlas: "MITRE ATLAS",
};

interface CheckGroup {
  check_id:   string;
  title:      string;                    // generic — from the check-title catalog
  domain:     string;
  cloud:      string;
  severity:   Finding["severity"];       // worst across findings
  status:     Status;                    // worst across findings
  frameworks: Record<string, string[]>;  // merged
  findings:   Finding[];
}

/** Cloud classifier. ARN-first for cloud findings; falls back to
 *  domain/resource_type for findings that don't carry a resource ARN
 *  (e.g. Entra sign-in events which set resource_arn=''). */
function cloudOf(f: Finding): string {
  const arn = f.resource_arn ?? "";
  if (arn.startsWith("snowflake:")) return "Snowflake";
  if (arn.startsWith("arn:aws:")) return "AWS";
  if (/azure|microsoft\./i.test(arn)) return "Azure";
  if (/googleapis|cloudresourcemanager/i.test(arn)) return "GCP";
  // No ARN — identity-domain findings (Entra sign-ins, MFA checks, etc.)
  if (f.domain === "identity") return "Entra";
  return "AWS";
}

function rollUp(findings: Finding[]): CheckGroup[] {
  const byCheck = new Map<string, Finding[]>();
  for (const f of findings) {
    const arr = byCheck.get(f.check_id);
    if (arr) arr.push(f);
    else byCheck.set(f.check_id, [f]);
  }
  return [...byCheck.values()].map((fs) => {
    const severity = [...fs].sort(
      (a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9),
    )[0].severity;
    const status = STATUS_ORDER.find((s) => fs.some((f) => f.status === s)) ?? "pass";
    const frameworks: Record<string, string[]> = {};
    for (const f of fs) {
      for (const [fw, ctrls] of Object.entries(f.frameworks ?? {})) {
        const set = new Set([...(frameworks[fw] ?? []), ...(Array.isArray(ctrls) ? ctrls : [])]);
        frameworks[fw] = [...set];
      }
    }
    return {
      check_id: fs[0].check_id,
      title:    fs[0].check_title,
      domain:   fs[0].domain || "other",
      cloud:    cloudOf(fs[0]),
      severity, status, frameworks,
      findings: fs,
    };
  });
}

interface Section { key: string; label: string; groups: CheckGroup[] }

function sectionize(groups: CheckGroup[], dim: GroupDim): Section[] {
  const bucket = new Map<string, CheckGroup[]>();
  const push = (k: string, g: CheckGroup) => {
    const arr = bucket.get(k);
    if (arr) arr.push(g);
    else bucket.set(k, [g]);
  };

  for (const g of groups) {
    if (dim === "status")        push(g.status, g);
    else if (dim === "category") push(g.domain, g);
    else if (dim === "cloud")    push(g.cloud, g);
    else {
      const fws = Object.keys(g.frameworks).filter((fw) => g.frameworks[fw]?.length);
      if (fws.length === 0) push("__none__", g);
      else for (const fw of fws) push(fw, g);
    }
  }

  const labelFor = (k: string): string => {
    if (dim === "status")    return STATUS_LABEL[k as Status] ?? k;
    if (dim === "category")  return DOMAIN_LABEL[k] ?? k.replace(/_/g, " ");
    if (dim === "cloud")     return k;
    if (k === "__none__")    return "No framework mapping";
    return FRAMEWORK_LABEL[k] ?? k.toUpperCase();
  };

  const sortGroups = (gs: CheckGroup[]) =>
    [...gs].sort((a, b) =>
      (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9)
      || b.findings.length - a.findings.length);

  const sections: Section[] = [...bucket.entries()].map(([key, gs]) => ({
    key, label: labelFor(key), groups: sortGroups(gs),
  }));

  if (dim === "status") {
    sections.sort((a, b) => STATUS_ORDER.indexOf(a.key as Status) - STATUS_ORDER.indexOf(b.key as Status));
  } else {
    sections.sort((a, b) =>
      b.groups.reduce((s, g) => s + g.findings.length, 0)
      - a.groups.reduce((s, g) => s + g.findings.length, 0));
  }
  return sections;
}

export function TopRisks() {
  const [params, setParams] = useSearchParams();
  const severity  = params.get("severity")  ?? undefined;
  const cloud     = params.get("cloud")     ?? undefined;
  const framework = params.get("framework") ?? undefined;
  const status    = (params.get("status") as Status | null) ?? undefined;
  const scanId    = params.get("scan")      ?? undefined;
  const dim       = (params.get("group") as GroupDim) || "status";
  const initialQ  = params.get("q") ?? "";

  const [search,     setSearch]     = useState(initialQ);
  const [findings,   setFindings]   = useState<Finding[] | null>(null);
  const [latestScan, setLatestScan] = useState<LatestScan | null>(null);
  const sf = useSnowflake();   // fold Snowflake findings into the same list

  // Debounce search → URL.
  useEffect(() => {
    const id = setTimeout(() => {
      const p = new URLSearchParams(params);
      if (search) p.set("q", search); else p.delete("q");
      setParams(p, { replace: true });
    }, 300);
    return () => clearTimeout(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search]);

  // Fetch findings — pass URL filters to the server so the limit applies
  // AFTER filtering (otherwise low-severity findings in narrow filters get
  // truncated out of the response, e.g. a single low-sev Entra finding among
  // hundreds of AWS criticals). Limit 1000 comfortably covers all three
  // statuses for a single-tenant view; passes are otherwise truncated by the
  // severity-desc sort because critical/high fails win the cap.
  useEffect(() => {
    setFindings(null);
    api.listFindings({
      status:   status ?? "fail,partial,pass",
      limit:    1000,
      framework,
      cloud:    cloud    || undefined,
      severity: severity || undefined,
      scanId,
    })
      .then((r) => setFindings(r.findings))
      .catch(() => setFindings([]));
    api.listConnections()
      .then((r) => setLatestScan(mostRecentCompletedScan(r.connections)))
      .catch(() => setLatestScan(null));
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [framework, cloud, severity, status, scanId]);

  const q = params.get("q")?.toLowerCase() ?? "";

  const sections = useMemo(() => {
    if (!findings) return null;
    // Merge Snowflake findings with the cloud findings from the backend. The
    // backend already applied the status filter server-side; Snowflake findings
    // are client-side, so filter them by the same requested statuses here.
    const wanted = new Set((status ?? "fail,partial,pass").split(","));
    let rows = [...findings, ...snowflakeAsFindings(sf.payload).filter((f) => wanted.has(f.status))];
    if (severity)  rows = rows.filter((f) => f.severity === severity);
    if (cloud)     rows = rows.filter((f) => cloudOf(f).toLowerCase() === cloud.toLowerCase());
    if (framework) rows = rows.filter((f) => (f.frameworks?.[framework]?.length ?? 0) > 0);
    if (q) {
      rows = rows.filter((f) =>
        f.title.toLowerCase().includes(q) ||
        f.check_id.toLowerCase().includes(q) ||
        (f.description ?? "").toLowerCase().includes(q));
    }
    return sectionize(rollUp(rows), dim);
  }, [findings, sf.payload, severity, cloud, framework, status, q, dim]);

  function setDim(next: GroupDim) {
    const p = new URLSearchParams(params);
    p.set("group", next);
    setParams(p, { replace: true });
  }
  function clearFilter(key: string) {
    const p = new URLSearchParams(params);
    p.delete(key);
    setParams(p, { replace: true });
  }
  function setCloud(next: string | undefined) {
    const p = new URLSearchParams(params);
    if (next) p.set("cloud", next); else p.delete("cloud");
    setParams(p, { replace: true });
  }
  function setStatus(next: string | undefined) {
    const p = new URLSearchParams(params);
    if (next) p.set("status", next); else p.delete("status");
    setParams(p, { replace: true });
  }

  const filterChips = [
    status    ? { key: "status",    label: `status: ${STATUS_LABEL[status as Status] ?? status}` } : null,
    severity  ? { key: "severity",  label: `severity: ${severity}` }   : null,
    cloud     ? { key: "cloud",     label: `cloud: ${cloud}` }          : null,
    framework ? {
      key:   "framework",
      label: `framework: ${framework}`,
      title: "Mapping only — not a compliance attestation. Verify with your auditor.",
    } : null,
  ].filter(Boolean) as { key: string; label: string; title?: string }[];

  const totalFindings = sections?.reduce(
    (s, sec) => s + sec.groups.reduce((n, g) => n + g.findings.length, 0), 0) ?? 0;
  const totalGroups = sections?.reduce((s, sec) => s + sec.groups.length, 0) ?? 0;

  return (
    <div className="max-w-6xl">
      <div className="flex items-center gap-3">
        <h1 className="text-3xl font-bold tracking-tight">Findings</h1>
        <ScanTypeBadge tier={latestScan?.tier ?? null} at={latestScan?.started_at ?? null} />
      </div>
      <div className="flex items-center gap-2 mt-2">
        <ScanPicker />
      </div>
      <p className="text-slate-600 mt-1">
        Every finding across your connected clouds — grouped by status, category, cloud, or framework.
      </p>

      <div className="mt-4 flex flex-wrap items-center gap-3">
        <input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search title, check, or description…"
          className="flex-1 min-w-[240px] rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-400"
        />
        <div className="flex items-center gap-2">
          <span className="text-xs text-slate-500 uppercase tracking-wide">Group by</span>
          <div className="flex rounded-lg overflow-hidden border border-slate-300 text-sm">
            {GROUP_DIMS.map((d) => (
              <button
                key={d.key}
                onClick={() => setDim(d.key)}
                className={`px-3 py-1.5 ${
                  dim === d.key ? "bg-blue-600 text-white" : "bg-surface text-slate-700 hover:bg-slate-50"
                }`}
              >
                {d.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Cloud selector — discoverable filter for the most common cut */}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <span className="text-xs text-slate-500 uppercase tracking-wide mr-1">Cloud</span>
        {CLOUD_FILTERS.map((c) => {
          const active = (cloud ?? "") === (c.key ?? "");
          return (
            <button
              key={c.key ?? "all"}
              onClick={() => setCloud(c.key)}
              className={`text-xs px-3 py-1 rounded-full transition ${
                active
                  ? "bg-blue-600 text-white"
                  : "bg-slate-100 text-slate-700 hover:bg-slate-200"
              }`}
            >
              {c.label}
            </button>
          );
        })}
      </div>

      {/* Open / Closed toggle — Closed shows auto-resolved findings (resolved_at). */}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <span className="text-xs text-slate-500 uppercase tracking-wide mr-1">Show</span>
        {([{ key: undefined, label: "Open" }, { key: "closed", label: "Closed" }] as const).map((s) => {
          const active = (status === "closed") === (s.key === "closed");
          return (
            <button
              key={s.label}
              onClick={() => setStatus(s.key)}
              className={`text-xs px-3 py-1 rounded-full transition ${
                active ? "bg-blue-600 text-white" : "bg-slate-100 text-slate-700 hover:bg-slate-200"
              }`}
            >
              {s.label}
            </button>
          );
        })}
      </div>

      {filterChips.length > 0 && (
        <div className="mt-3 flex flex-wrap gap-2 items-center">
          {filterChips.map((c) => (
            <button
              key={c.key}
              onClick={() => clearFilter(c.key)}
              className="text-xs px-3 py-1 rounded-full bg-blue-50 text-blue-700 hover:bg-blue-100 transition"
              title={c.title ?? "Click to clear"}
            >
              {c.label} ✕
            </button>
          ))}
        </div>
      )}

      {sections && (
        <div className="mt-3 text-xs text-slate-500">
          {totalGroups} distinct issues · {totalFindings} findings
        </div>
      )}

      <div className="mt-6">
        {sections === null ? (
          <p className="text-slate-500 text-sm">Loading…</p>
        ) : sections.length === 0 ? (
          <div className="rounded-2xl border border-slate-200 bg-surface p-8 text-center">
            <p className="text-slate-600">No findings match this filter.</p>
          </div>
        ) : (
          <div className="space-y-6">
            {sections.map((sec) => (
              <SectionBlock
                key={sec.key}
                section={sec}
                defaultCollapsed={dim === "status" && sec.key === "pass" && !status}
              />
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function SectionBlock({ section, defaultCollapsed }: { section: Section; defaultCollapsed: boolean }) {
  const [collapsed, setCollapsed] = useState(defaultCollapsed);
  const findingCount = section.groups.reduce((s, g) => s + g.findings.length, 0);

  return (
    <section>
      <button
        onClick={() => setCollapsed(!collapsed)}
        className="w-full flex items-center gap-2 py-2 text-left"
      >
        <span className={`text-slate-400 text-sm transition-transform ${collapsed ? "" : "rotate-90"}`}>▶</span>
        <h2 className="font-semibold text-base">{section.label}</h2>
        <span className="text-xs text-slate-500">
          {section.groups.length} issues · {findingCount} findings
        </span>
      </button>
      {!collapsed && (
        <ul className="mt-2 space-y-2">
          {section.groups.map((g) => (
            <GroupRow key={g.check_id} group={g} />
          ))}
        </ul>
      )}
    </section>
  );
}

function GroupRow({ group }: { group: CheckGroup }) {
  const [open, setOpen] = useState(false);
  const count = group.findings.length;
  const frameworks = Object.entries(group.frameworks).filter(([, c]) => c?.length);
  const closedAt = group.findings.reduce<string | null>(
    (acc, f) => (f.resolved_at && (!acc || f.resolved_at > acc) ? f.resolved_at : acc), null);

  return (
    <li className="rounded-2xl border border-slate-200 bg-surface overflow-hidden">
      <button
        onClick={() => setOpen(!open)}
        className="w-full p-4 text-left hover:bg-slate-50 transition"
        aria-expanded={open}
      >
        <div className="flex items-start gap-3">
          <SeverityPill severity={group.severity} />
          {closedAt ? (
            <span className="shrink-0 px-2 py-0.5 rounded-full text-xs font-semibold bg-slate-100 text-slate-600 whitespace-nowrap">
              Closed · {relativeTime(closedAt)}
            </span>
          ) : (
            <StatusBadge status={group.status} />
          )}
          <div className="flex-1 min-w-0">
            <div className="flex items-baseline gap-2 flex-wrap">
              <span className="font-semibold">{group.title}</span>
              <span className="text-xs font-mono text-slate-400">{group.check_id}</span>
            </div>
            <div className="text-xs text-slate-500 mt-1 flex flex-wrap gap-x-3 gap-y-0.5">
              <span><strong className="text-slate-700">{count}</strong> affected resource{count === 1 ? "" : "s"}</span>
              {frameworks.length > 0 && (
                <FrameworkTags entries={frameworks} />
              )}
            </div>
          </div>
          <span className={`text-slate-300 transition-transform ${open ? "rotate-180" : ""}`}>⌄</span>
        </div>
      </button>
      {open && (
        <div className="border-t border-slate-200 bg-slate-50">
          <ul className="divide-y divide-slate-200">
            {group.findings.map((f) => (
              <li key={f.finding_id} className="p-4">
                <ResourceRow f={f} />
              </li>
            ))}
          </ul>
        </div>
      )}
    </li>
  );
}

function ResourceRow({ f }: { f: Finding }) {
  return (
    <div className="text-sm">
      <div className="font-medium text-slate-800">{f.title}</div>
      {f.resource_arn ? (
        <div className="font-mono text-xs text-slate-600 break-all mt-0.5">{f.resource_arn}</div>
      ) : (
        <div className="text-slate-500 italic text-xs mt-0.5">No resource ARN</div>
      )}
      <div className="text-xs text-slate-500 mt-1 flex flex-wrap gap-x-3">
        {f.resolved_at
          ? <span className="text-slate-600 font-medium">Closed · {relativeTime(f.resolved_at)}</span>
          : <span>status: <StatusText status={f.status} /></span>}
        {f.region && <span>region: <span className="font-mono">{f.region}</span></span>}
        {f.resource_type && <span>type: <span className="font-mono">{f.resource_type}</span></span>}
        <span>last seen: {relativeTime(f.last_seen)}</span>
      </div>
      {f.remediation && (
        <details className="mt-2 text-xs">
          <summary className="cursor-pointer text-slate-600 hover:text-slate-900">Remediation</summary>
          <p className="mt-2 text-slate-700 whitespace-pre-wrap pl-3 border-l-2 border-slate-200">{f.remediation}</p>
        </details>
      )}
    </div>
  );
}

function StatusBadge({ status }: { status: string }) {
  const tone = status === "fail"    ? "critical"
             : status === "partial" ? "medium"
             : status === "pass"    ? "pass"
             : "info" as const;
  return (
    <span className="shrink-0">
      <Badge tone={tone}>{status}</Badge>
    </span>
  );
}

function StatusText({ status }: { status: string }) {
  const tone = status === "fail" ? "text-red-600"
             : status === "partial" ? "text-amber-600"
             : status === "pass" ? "text-green-600" : "text-slate-600";
  return <span className={`font-medium ${tone}`}>{status}</span>;
}

function SeverityPill({ severity }: { severity: Finding["severity"] }) {
  return (
    <span className="shrink-0">
      <Badge tone={severity}>{severity}</Badge>
    </span>
  );
}
