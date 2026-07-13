// web/src/chat/artifacts/KpiCard.tsx
import { CitationChip } from "../Artifact";
import type { Source } from "../tools";
import { Badge } from "../../components/ui/Badge";

const SEVERITY_VALUE_COLOR: Record<string, string> = {
  critical: "var(--sev-critical)",
  high:     "var(--sev-high)",
  medium:   "var(--sev-medium)",
  low:      "var(--sev-low)",
  info:     "var(--fg-subtle)",
};

interface KpiCardProps {
  kind:      "kpi_card";
  label:     string;
  value:     string;
  detail?:   string;
  severity?: "critical" | "high" | "medium" | "low" | "info";
  tags?:     string[];
  source?:   Source;
}

export function KpiCard({ label, value, detail, severity, tags, source }: KpiCardProps) {
  const valueColor = severity ? SEVERITY_VALUE_COLOR[severity] : "var(--fg)";

  return (
    <div style={{
      background: "var(--surface)",
      border: "1px solid var(--border)",
      borderRadius: 12,
      padding: 16,
      margin: "8px 0",
      position: "relative",
    }}>
      <div style={{ fontSize: 11, color: "var(--fg-subtle)", textTransform: "uppercase",
                    letterSpacing: "0.06em", marginBottom: 6 }}>
        {label}
      </div>
      <div style={{ fontFamily: "Georgia, serif", fontSize: 28, color: valueColor,
                    lineHeight: 1.2 }}>
        {value}
      </div>
      {detail && (
        <div style={{ fontSize: 12, color: "var(--fg-muted)", marginTop: 4 }}>{detail}</div>
      )}
      {tags && tags.length > 0 && (
        <div style={{ display: "flex", flexWrap: "wrap", gap: 4, marginTop: 8 }}>
          {tags.map(t => (
            <Badge key={t} tone="accent">{t}</Badge>
          ))}
        </div>
      )}
      {source && <CitationChip source={source} />}
    </div>
  );
}
