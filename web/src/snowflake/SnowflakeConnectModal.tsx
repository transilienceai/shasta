/**
 * Snowflake connect wizard.
 *
 * Collects the key-pair (JWT) credentials and posts them to the integration
 * service, which verifies the key against Snowflake's SQL API before storing
 * anything. A key that fails verification is never persisted, so the modal
 * surfaces the vendor's error inline and stays open. Styled to shasta's modal
 * pattern (bg-surface card over a dimmed backdrop).
 */

import { useState } from "react";
import { snowflakeApi, type SnowflakeConnectValues } from "../lib/snowflakeApi";

const SNOW = "#29B5E8";

const FIELDS: Array<{
  name: keyof SnowflakeConnectValues;
  label: string;
  type: "text" | "password" | "textarea";
  placeholder?: string;
  required: boolean;
  help: string;
}> = [
  { name: "account", label: "Account identifier", type: "text", placeholder: "myorg-myaccount", required: true, help: "e.g. orgname-accountname, or a legacy locator like xy12345.us-east-1. Not the full URL." },
  { name: "username", label: "Service user", type: "text", placeholder: "TRANSILIENCE_SVC", required: true, help: "A dedicated user with a least-privilege read role — not a person's login." },
  { name: "private_key", label: "Private key (PEM)", type: "textarea", required: true, help: "The RSA private key whose public half you assigned with ALTER USER … SET RSA_PUBLIC_KEY=…. Paste the full PKCS#8 -----BEGIN PRIVATE KEY----- block." },
  { name: "passphrase", label: "Key passphrase", type: "password", required: false, help: "Only if the private key is encrypted (-----BEGIN ENCRYPTED PRIVATE KEY-----)." },
  { name: "role", label: "Role", type: "text", placeholder: "TRANSILIENCE_READ", required: false, help: "Optional. The least-privilege role to run as." },
  { name: "warehouse", label: "Warehouse", type: "text", placeholder: "TRANSILIENCE_WH", required: false, help: "Optional. Needed only if the verify query must run a warehouse." },
];

export function SnowflakeConnectModal({
  orgId,
  onClose,
  onConnected,
}: {
  orgId?: string;
  onClose: () => void;
  onConnected: () => void;
}) {
  const [values, setValues] = useState<Partial<SnowflakeConnectValues>>({});
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function set(name: keyof SnowflakeConnectValues, v: string) {
    setValues((prev) => ({ ...prev, [name]: v }));
  }

  async function submit() {
    setSubmitting(true);
    setError(null);
    try {
      await snowflakeApi.connect(values as SnowflakeConnectValues, orgId);
      onConnected();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Connection failed.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4">
      <div className="flex max-h-[88vh] w-full max-w-lg flex-col rounded-2xl bg-surface shadow-xl">
        <div className="flex items-center justify-between gap-4 border-b border-slate-200 p-5">
          <div className="flex items-center gap-2.5">
            <span className="grid h-7 w-7 place-items-center rounded-md text-[11px] font-bold text-white" style={{ background: SNOW }}>sf</span>
            <h2 className="font-semibold text-fg">Connect Snowflake</h2>
          </div>
          <button onClick={onClose} className="text-lg text-slate-400 hover:text-fg">✕</button>
        </div>

        <div className="flex-1 overflow-y-auto p-5">
          <p className="mb-4 text-xs text-slate-500">
            Read-only, key-pair (JWT) auth. The key is verified against the SQL API and then sealed — the
            private key never leaves the vault.
          </p>
          <div className="space-y-4">
            {FIELDS.map((f) => (
              <div key={f.name}>
                <label className="block text-xs font-medium text-fg">
                  {f.label}
                  {!f.required && <span className="ml-1 font-normal text-slate-400">(optional)</span>}
                </label>
                {f.type === "textarea" ? (
                  <textarea
                    value={values[f.name] ?? ""}
                    onChange={(e) => set(f.name, e.target.value)}
                    rows={5}
                    placeholder={f.placeholder}
                    className="mt-1 w-full rounded-lg border border-slate-200 bg-surface-2 px-3 py-2 font-mono text-xs text-fg outline-none focus:border-blue-400"
                  />
                ) : (
                  <input
                    type={f.type}
                    value={values[f.name] ?? ""}
                    onChange={(e) => set(f.name, e.target.value)}
                    placeholder={f.placeholder}
                    className="mt-1 w-full rounded-lg border border-slate-200 bg-surface-2 px-3 py-2 text-sm text-fg outline-none focus:border-blue-400"
                  />
                )}
                <p className="mt-1 text-[11px] text-slate-400">{f.help}</p>
              </div>
            ))}
          </div>

          {error && (
            <div className="mt-4 rounded-lg border p-3 text-xs" style={{ borderColor: "color-mix(in srgb, var(--sev-critical) 30%, transparent)", color: "var(--sev-critical)", background: "color-mix(in srgb, var(--sev-critical) 8%, transparent)" }}>
              {error}
            </div>
          )}
        </div>

        <div className="flex items-center justify-end gap-3 border-t border-slate-200 p-5">
          <button onClick={onClose} className="text-sm text-slate-500 hover:text-fg">Cancel</button>
          <button
            onClick={submit}
            disabled={submitting}
            className="rounded-lg px-4 py-2 text-sm font-medium text-white shadow-sm transition disabled:opacity-60"
            style={{ background: SNOW }}
          >
            {submitting ? "Verifying…" : "Verify & connect"}
          </button>
        </div>
      </div>
    </div>
  );
}
