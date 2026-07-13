import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";

import { api, type ScanRow, type ScanTier } from "../lib/api";
import { scanTierLabel, relativeTime } from "./scanLabels";

export function ScanPicker() {
  const [scans, setScans] = useState<ScanRow[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [searchParams, setSearchParams] = useSearchParams();
  const selectedId = searchParams.get("scan") ?? "";

  useEffect(() => {
    api
      .listScans()
      .then((r) => { setScans(r.scans); setLoaded(true); })
      .catch(() => { setScans([]); setLoaded(true); });
  }, []);

  function onChange(e: React.ChangeEvent<HTMLSelectElement>) {
    const val = e.target.value;
    const next = new URLSearchParams(searchParams);
    if (val) next.set("scan", val);
    else next.delete("scan");
    setSearchParams(next, { replace: true });
  }

  if (loaded && scans.length === 0) {
    return (
      <div className="text-xs text-slate-500">
        Scan history begins from your next scan.
      </div>
    );
  }

  return (
    <select
      value={selectedId}
      onChange={onChange}
      className="inline-flex items-center text-xs rounded-md border border-slate-300 bg-surface px-2 py-1"
      aria-label="Pick a scan"
    >
      <option value="">Latest</option>
      {scans.map((s) => (
        <option key={s.scan_id} value={s.scan_id}>
          {scanTierLabel((s.tier ?? "medium") as ScanTier)} · {s.cloud.toUpperCase()} · {relativeTime(s.started_at)}
        </option>
      ))}
    </select>
  );
}
