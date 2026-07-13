import { Link } from "react-router-dom";
import type { ScanTier } from "../lib/api";

/// Scan-tier picker shared by the AWS / Azure / GCP scan cards. Deep is a plan
/// entitlement: entitled tenants get it as an option, everyone else sees the
/// "Contact us" upsell instead. Keeping this in one place stops Deep from
/// leaking onto one cloud's card but not another's.
export function TierSelect({ tier, onChange, deepEntitled }: {
  tier: ScanTier;
  onChange: (t: ScanTier) => void;
  deepEntitled: boolean;
}) {
  return (
    <div className="flex items-center gap-3">
      <label className="text-sm font-medium text-stone-700">Tier</label>
      <select value={tier} onChange={e => onChange(e.target.value as ScanTier)}
              className="px-2 py-1 border border-border rounded bg-surface text-fg">
        <option value="quick">Quick</option>
        <option value="medium">Medium</option>
        {deepEntitled && <option value="deep">Deep</option>}
      </select>
      {!deepEntitled && (
        <Link to="/contact/deep-scan" className="text-xs text-stone-500 underline">
          Deep? Contact us
        </Link>
      )}
    </div>
  );
}
