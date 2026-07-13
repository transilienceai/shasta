// web/src/chat/artifacts/RiskCard.tsx
import { CitationChip } from "../Artifact";
import type { Source } from "../tools";
import { Badge } from "../../components/ui/Badge";
import type { ComponentProps } from "react";

type BadgeTone = ComponentProps<typeof Badge>["tone"];

const STATUS_TONE: Record<string, BadgeTone> = {
  open:        "critical",
  mitigated:   "pass",
  accepted:    "info",
  transferred: "accent",
  closed:      "low",
};

const STATUS_LABEL: Record<string, string> = {
  open:        "Open",
  mitigated:   "Mitigated",
  accepted:    "Accepted",
  transferred: "Transferred",
  closed:      "Closed",
};

interface RiskCardProps {
  kind:      "risk_card";
  risk_id:   string;
  title:     string;
  severity:  "critical" | "high" | "medium" | "low" | "info";
  status:    "open" | "mitigated" | "accepted" | "transferred" | "closed";
  owner?:    string;
  due_date?: string;
  source?:   Source;
}

export function RiskCard({ title, severity, status, owner, due_date, source }: RiskCardProps) {
  const statusTone = STATUS_TONE[status] ?? "low";
  const statusLabel = STATUS_LABEL[status] ?? status;

  return (
    <div style={{
      background: "var(--surface)",
      border: "1px solid var(--border)",
      borderRadius: 12,
      padding: 16,
      margin: "8px 0",
      position: "relative",
    }}>
      <div style={{ fontFamily: "Georgia, serif", fontSize: 15,
                    color: "var(--fg)", lineHeight: 1.4, marginBottom: 10 }}>
        {title}
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 10 }}>
        <Badge tone={severity}>{severity}</Badge>
        <Badge tone={statusTone}>{statusLabel}</Badge>
      </div>

      {(owner || due_date) && (
        <div style={{ display: "flex", gap: 16, fontSize: 12, color: "var(--fg-muted)" }}>
          {owner && (
            <span>Owner: <span style={{ color: "var(--fg)" }}>{owner}</span></span>
          )}
          {due_date && (
            <span>Due: <span style={{ color: "var(--fg)" }}>{due_date}</span></span>
          )}
        </div>
      )}

      {source && <CitationChip source={source} />}
    </div>
  );
}
