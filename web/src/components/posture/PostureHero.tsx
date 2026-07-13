import { derivePosture } from "../../lib/posture";
import type { ComplianceSummary, TrendsResponse } from "../../lib/api";

interface Props {
  compliance: ComplianceSummary;
  trends: TrendsResponse | null;
}

const ARROW = { up: "▲", down: "▼", flat: "▬" } as const;
const ARROW_COLOR: Record<"up" | "down" | "flat", string> = {
  up: "var(--pos)",
  down: "var(--neg)",
  flat: "var(--fg-subtle)",
};

export function PostureHero({ compliance, trends }: Props) {
  const { score, band, dir, hasPrior } = derivePosture(compliance, trends);
  const isEmpty = score === null;

  return (
    <div className="w-full rounded-xl border border-border bg-surface px-6 py-5 flex items-center gap-6 mb-4">
      {/* Score — always neutral text-fg, never red */}
      <div className="tabular-nums text-5xl font-bold text-fg leading-none">
        {isEmpty ? "—" : score}
      </div>

      {/* Band label + CTA or subtitle */}
      <div className="flex flex-col gap-0.5">
        {isEmpty ? (
          <p className="text-sm text-fg-muted">
            Connect a cloud and run a scan to see your posture
          </p>
        ) : (
          <>
            <span className="text-lg font-semibold text-fg">{band}</span>
            <span className="text-xs text-fg-muted">compliance pass rate</span>
          </>
        )}
      </div>

      {/* Trend arrow — only when we have a score */}
      {!isEmpty && (
        <div className="ml-auto flex flex-col items-end gap-0.5">
          <span
            className="text-2xl tabular-nums leading-none"
            style={{ color: ARROW_COLOR[dir] }}
          >
            {ARROW[dir]}
          </span>
          <span className="text-xs text-fg-muted">
            {hasPrior ? "vs last scan" : "no prior scan"}
          </span>
        </div>
      )}
    </div>
  );
}
