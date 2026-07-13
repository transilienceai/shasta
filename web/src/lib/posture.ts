import type { ComplianceSummary, TrendsResponse } from "./api";

export interface PostureResult {
  score: number | null;
  band: string | null;
  dir: "up" | "down" | "flat";
  hasPrior: boolean;
}

/**
 * Derives a 0–100 posture score from compliance control data.
 * Score = control-weighted pass rate: round(100 * Σpass / Σtotal).
 * Falls back to mean(score_pct) when by_framework_control is empty.
 * Returns null when no data exists (empty tenant).
 *
 * Trend direction: reads posture[].delta as `p.at(-1)?.delta ?? 0`.
 * IMPORTANT — polarity flip: risk_index is "lower is better", so a
 * negative delta (risk falling) maps to dir="up" (posture improving).
 * This flip is intentional; do not remove it.
 */
export function derivePosture(
  compliance: ComplianceSummary,
  trends: TrendsResponse | null
): PostureResult {
  // Score derivation
  let score: number | null = null;
  const controls = compliance.by_framework_control ?? [];
  const totalControls = controls.reduce((s, c) => s + (c.total ?? 0), 0);

  if (totalControls > 0) {
    const totalPassing = controls.reduce((s, c) => s + (c.pass_count ?? 0), 0);
    score = Math.round((100 * totalPassing) / totalControls);
  } else {
    // Fallback: mean of per-framework score_pct
    const pcts = Object.values(compliance.summary ?? {})
      .map((v) => v.score_pct)
      .filter((v) => typeof v === "number");
    if (pcts.length > 0) {
      score = Math.round(pcts.reduce((a, b) => a + b, 0) / pcts.length);
    }
  }

  // Band label (no letter grades)
  let band: string | null = null;
  if (score !== null) {
    if (score >= 90) band = "Strong";
    else if (score >= 75) band = "Established";
    else if (score >= 50) band = "Developing";
    else band = "Baseline";
  }

  // Trend direction from posture[].delta — polarity flipped (see above)
  const p = trends?.posture;
  const hasPrior = !!(p && p.length >= 2);
  let dir: "up" | "down" | "flat" = "flat";
  if (hasPrior) {
    const d = p!.at(-1)?.delta ?? 0;
    if (d < 0) dir = "up";       // risk falling → posture improving
    else if (d > 0) dir = "down"; // risk rising → posture worsening
    else dir = "flat";
  }

  return { score, band, dir, hasPrior };
}

/**
 * Derives the exact Critical finding delta from the last two scans.
 * Returns null when < 2 entries exist in open_by_severity.
 * Fail/Partial/Pass deltas are intentionally NOT derived here — they
 * require per-status history which the API does not expose.
 */
export function deriveCriticalDelta(trends: TrendsResponse | null): number | null {
  const obs = trends?.open_by_severity;
  if (!obs || obs.length < 2) return null;
  const last = obs[obs.length - 1];
  const prev = obs[obs.length - 2];
  return (last.critical ?? 0) - (prev.critical ?? 0);
}
