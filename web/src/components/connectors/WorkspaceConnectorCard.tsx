import { useEffect, useState } from "react";
import { api, type WorkspaceConnector } from "../../lib/api";

/** Google Workspace bot connector card.
 *
 *  Pattern reference for future provider bot cards (Anthropic, OpenAI, etc.).
 *  Backend endpoints land in Slice 3 (handlers_google_workspace.py). Until
 *  then, listing fails gracefully — the card sits in the "Connect" state.
 *
 *  Not mounted in Settings until Slice 3 (Task 21).
 */
export function WorkspaceConnectorCard() {
  const [connector, setConnector] = useState<WorkspaceConnector | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function refresh() {
    try {
      const { connectors } = await api.listGoogleWorkspaceBots();
      setConnector(connectors.find(c => c.status === "active") ?? null);
    } catch (e) {
      // Backend not deployed yet (Slice 3); fall back to disconnected.
      console.warn("Workspace connector list failed (stub state)", e);
      setConnector(null);
    }
  }

  useEffect(() => {
    api.listGoogleWorkspaceBots()
      .then(({ connectors }) => {
        setConnector(connectors.find(c => c.status === "active") ?? null);
      })
      .catch((e) => {
        console.warn("Workspace connector list failed (stub state)", e);
        setConnector(null);
      });
  }, []);

  async function onConnect() {
    setBusy(true); setErr(null);
    try {
      const { authorize_url } = await api.initiateGoogleWorkspaceBot();
      window.location.href = authorize_url;
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
      setBusy(false);
    }
  }

  async function onRevoke() {
    if (!connector) return;
    if (!window.confirm("Revoke this Google Workspace connector?")) return;
    setBusy(true);
    try {
      await api.revokeGoogleWorkspaceBot(connector.conn_id);
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="rounded-2xl border border-slate-200 bg-white p-6">
      <div className="flex items-center justify-between mb-4">
        <div>
          <h3 className="text-lg font-semibold text-slate-900">Google Workspace</h3>
          <p className="text-sm text-slate-600">
            Ingest Gemini admin + user activity from Workspace Admin SDK
            Reports. Maps to NIST AI RMF, EU AI Act, ISO 42001.
          </p>
        </div>
        {connector && (
          <span className="inline-block rounded-full px-3 py-1 text-xs font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
            Active
          </span>
        )}
      </div>

      {connector ? (
        <div className="text-sm text-slate-700 space-y-1">
          <div>Workspace: <code>{connector.vendor_workspace_id ?? "(unknown)"}</code></div>
          <div>Last polled: {connector.last_polled_at ?? "never"}</div>
          <div>Last event:  {connector.last_event_at  ?? "(none)"}</div>
          <button
            type="button"
            disabled={busy}
            onClick={onRevoke}
            className="mt-3 text-sm text-red-600 hover:underline disabled:text-slate-400"
          >
            Revoke
          </button>
        </div>
      ) : (
        <>
          <button
            type="button"
            disabled={busy}
            onClick={onConnect}
            className="bg-blue-600 hover:bg-blue-700 disabled:bg-slate-300 text-white font-semibold rounded-lg px-4 py-2"
          >
            {busy ? "Redirecting…" : "Connect Google Workspace"}
          </button>
          {err && <p className="mt-3 text-sm text-red-600">{err}</p>}
        </>
      )}
    </div>
  );
}
