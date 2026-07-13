import { useState } from "react";
import { api, type Connection, type ScanTier } from "../lib/api";
import { TierSelect } from "./TierSelect";

interface Props {
  conn: Connection;
  onScanStarted: (scanId: string) => void;
  deepEntitled?: boolean;
}

export function AwsScanCardBody({ conn, onScanStarted, deepEntitled = false }: Props) {
  const [tier, setTier] = useState<ScanTier>("quick");
  const [busy, setBusy] = useState(false);
  const [err, setErr]   = useState<string | null>(null);

  async function startScan() {
    setBusy(true); setErr(null);
    try {
      const { scan_id } = await api.rescanConnection(conn.conn_id, tier);
      onScanStarted(scan_id);
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-3">
      <div className="text-sm text-stone-600">
        Regions are auto-discovered by the scanner — no scope picker for AWS.
      </div>
      <TierSelect tier={tier} onChange={setTier} deepEntitled={deepEntitled} />
      {err && <div className="text-sm text-red-700">{err}</div>}
      <button onClick={startScan} disabled={busy}
        className="px-4 py-1.5 rounded-md bg-accent text-white text-sm font-medium hover:bg-accent-hover disabled:opacity-50">
        {busy ? "Starting…" : "Scan"}
      </button>
    </div>
  );
}
