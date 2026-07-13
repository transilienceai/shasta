import type { ReactNode } from "react";

type Tone = "critical" | "high" | "medium" | "low" | "info" | "pass" | "accent";

const HUE: Record<Tone, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  info: "var(--fg-subtle)",
  pass: "var(--pos)",
  accent: "var(--accent)",
};

export function Badge({ tone, children }: { tone: Tone; children: ReactNode }) {
  const hue = HUE[tone];
  return (
    <span
      className="badge inline-flex items-center rounded px-2 py-0.5 text-xs font-medium"
      style={{
        color: hue,
        background: `color-mix(in srgb, ${hue} 14%, transparent)`,
        border: `1px solid color-mix(in srgb, ${hue} 30%, transparent)`,
      }}
    >
      {children}
    </span>
  );
}
