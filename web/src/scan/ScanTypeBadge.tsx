import type { ScanTier } from "../lib/api";
import { scanTierLabel, relativeTime } from "./scanLabels";
import { Badge } from "../components/ui/Badge";

/** A pill naming the scan behind the current view — "Quick Scan · 2h ago".
 *  Renders nothing when there is no scan to attribute. */
export function ScanTypeBadge({ tier, at }: { tier: ScanTier | null; at: string | null }) {
  if (!tier) return null;
  return (
    <Badge tone="accent">
      {scanTierLabel(tier)}{at ? ` · ${relativeTime(at)}` : ""}
    </Badge>
  );
}
