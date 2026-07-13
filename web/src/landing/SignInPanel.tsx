import { useEffect, useRef, useState } from "react";
import { discoverTenantAndSignIn } from "../lib/cognito";

/** Sign-in form card. Used inline in the Landing hero (right column) and
 *  by the legacy /signin route. Owns Cognito tenant-discovery wiring. */
export function SignInPanel() {
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (typeof window !== "undefined" && window.innerWidth > 768) {
      inputRef.current?.focus();
    }
  }, []);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await discoverTenantAndSignIn(email.trim().toLowerCase());
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      setBusy(false);
    }
  }

  return (
    <div
      id="signin"
      className="bg-surface border border-slate-200 rounded-2xl shadow-sm p-8 w-full max-w-md"
    >
      <h2 className="inline-block text-3xl font-bold text-slate-900 pb-1 border-b-4 border-blue-500 mb-6">
        Sign in.
      </h2>
      <form onSubmit={onSubmit} className="space-y-3">
        <input
          ref={inputRef}
          type="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="you@company.com"
          required
          disabled={busy}
          className="w-full bg-surface border border-slate-300 rounded-lg px-4 py-3.5 text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-400"
        />
        <button
          type="submit"
          disabled={busy || !email}
          className="w-full bg-blue-600 hover:bg-blue-700 disabled:bg-slate-300 text-white font-semibold rounded-lg px-6 py-4 transition"
        >
          {busy ? "Continuing…" : "Continue"}
        </button>
      </form>
      {error && (
        <p className="mt-4 text-sm text-red-600">{error}</p>
      )}
      <p className="mt-6 text-xs text-slate-500">
        Microsoft 365 or Google Workspace. Personal accounts not supported.
      </p>
    </div>
  );
}
