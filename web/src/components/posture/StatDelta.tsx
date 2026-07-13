interface Props {
  value: number | null | undefined;
  goodWhen: "down" | "up";
}

/**
 * Small delta indicator for stat cards.
 * goodWhen="down" → decrease is good (Critical/Fail count going down is positive).
 * goodWhen="up"   → increase is good (Pass count going up is positive).
 * Returns null when value is null/undefined/NaN — never renders a placeholder.
 */
export function StatDelta({ value, goodWhen }: Props) {
  if (value === null || value === undefined || Number.isNaN(value)) return null;

  if (value === 0) {
    return (
      <span className="text-xs tabular-nums" style={{ color: "var(--fg-subtle)" }}>
        ▬ 0
      </span>
    );
  }

  const isGood = goodWhen === "down" ? value < 0 : value > 0;
  const arrow = value > 0 ? "▲" : "▼";
  const color = isGood ? "var(--pos)" : "var(--neg)";
  const abs = Math.abs(value);

  return (
    <span className="text-xs tabular-nums" style={{ color }}>
      {arrow} {abs}
    </span>
  );
}
