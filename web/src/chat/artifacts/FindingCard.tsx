// web/src/chat/artifacts/FindingCard.tsx
import { CitationChip } from "../Artifact";
import type { Source } from "../tools";
import { Badge } from "../../components/ui/Badge";

interface FindingCardProps {
  kind:          "finding_card";
  finding_id:    string;
  check_id:      string;
  title:         string;
  severity:      "critical" | "high" | "medium" | "low" | "info";
  description?:  string;
  resource_arn?: string;
  region?:       string;
  frameworks?:   string[];
  source:        Source;
}

export function FindingCard({
  check_id, title, severity, description, resource_arn, region, frameworks, source,
}: FindingCardProps) {
  return (
    <div style={{
      background: "var(--surface)",
      border: "1px solid var(--border)",
      borderRadius: 12,
      padding: 16,
      margin: "8px 0",
      position: "relative",
    }}>
      <div style={{ display: "flex", alignItems: "flex-start",
                    justifyContent: "space-between", gap: 8, marginBottom: 8 }}>
        <div style={{ fontFamily: "Georgia, serif", fontSize: 15,
                      color: "var(--fg)", lineHeight: 1.4, flex: 1 }}>
          {title}
        </div>
        <Badge tone={severity}>{severity}</Badge>
      </div>

      <div style={{ fontSize: 11, color: "var(--fg-subtle)", marginBottom: description ? 10 : 4 }}>
        {check_id}{region ? ` · ${region}` : ""}
      </div>

      {description && (
        <div style={{ fontSize: 13, color: "var(--fg-muted)", lineHeight: 1.6, marginBottom: 10 }}>
          {description}
        </div>
      )}

      {resource_arn && (
        <div style={{ marginBottom: 8 }}>
          <code style={{
            fontSize: 11, fontFamily: "monospace", color: "var(--fg-muted)",
            background: "var(--surface-2)", borderRadius: 4, padding: "3px 7px",
            wordBreak: "break-all", userSelect: "text",
          }}>
            {resource_arn}
          </code>
        </div>
      )}

      {frameworks && frameworks.length > 0 && (
        <div style={{ display: "flex", flexWrap: "wrap", gap: 4, marginTop: 4 }}>
          {frameworks.map(f => (
            <Badge key={f} tone="accent">{f}</Badge>
          ))}
        </div>
      )}

      <CitationChip source={source} />
    </div>
  );
}
