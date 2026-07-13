import { useRef, useState } from "react";
import type { CSSProperties, ReactNode } from "react";
import { discoverTenantAndSignIn, startSignInWithProvider } from "../lib/cognito";
import industrialDefender from "../landing/assets/logos/industrial-defender.png";
import networkIntelligence from "../landing/assets/logos/network-intelligence.png";
import aucctus from "../landing/assets/logos/aucctus.png";
import enigmaVault from "../landing/assets/logos/enigma-vault.png";
import jaza from "../landing/assets/logos/jaza.png";
import korr from "../landing/assets/logos/korr.png";
import luminous from "../landing/assets/logos/luminous.png";

/* ──────────────────────────────────────────────────────────────────────────
 * Split-screen sign-in landing for shasta.transilience.cloud (rendered at "/"
 * for unauthenticated visitors by RootRouter).
 * Left: deep-purple hero (brand ink #1F1240) with AI / Cloud / Compliance tabs
 *       + product cards + white client-logo strip.
 * Right: lavender-white auth panel — Google / Microsoft + email login (real
 *       tenant-discovery flow via discoverTenantAndSignIn).
 * ────────────────────────────────────────────────────────────────────────── */

const INK = "#1F1240";
const PURPLE = "#7B5BFF";
const PERSIMMON = "#D85F3B";
const LAV_MUTED = "#C5B9E8";

type TabId = "ai" | "cloud" | "compliance";

const TABS: {
  id: TabId;
  label: string;
  headline: ReactNode;
  sub: string;
  card: ReactNode;
}[] = [
  {
    id: "ai",
    label: "AI",
    headline: (
      <>
        See every model,
        <br /> agent, and prompt<span style={{ color: PERSIMMON }}>.</span>
      </>
    ),
    sub: "AI inventory, posture, and real-time guardrails — mapped to NIST AI RMF, ISO 42001, and the EU AI Act.",
    card: <AICard />,
  },
  {
    id: "cloud",
    label: "Cloud",
    headline: (
      <>
        Cloud posture that
        <br /> never sleeps<span style={{ color: PERSIMMON }}>.</span>
      </>
    ),
    sub: "Continuous scans across AWS, Azure, GCP, and Entra — drift, exposure, and identity risk the moment they appear.",
    card: <CloudCard />,
  },
  {
    id: "compliance",
    label: "Compliance",
    headline: (
      <>
        Audit-ready,
        <br /> continuously<span style={{ color: PERSIMMON }}>.</span>
      </>
    ),
    sub: "Evidence collected and validated automatically, mapped across SOC 2, ISO 27001, and the DPDP Act.",
    card: <ComplianceCard />,
  },
];

export function SignInLanding() {
  const [tab, setTab] = useState<TabId>("ai");
  const active = TABS.find((t) => t.id === tab)!;

  return (
    <div
      style={{
        minHeight: "100vh",
        display: "flex",
        flexDirection: "row",
        fontFamily:
          '"Space Grotesk", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
        color: INK,
      }}
      className="mk-root"
      data-theme="light"
    >
      <style>{CSS}</style>

      {/* ── LEFT: dark hero ─────────────────────────────────────────────── */}
      <section className="mk-left">
        <div className="mk-left-bg" aria-hidden />

        <div className="mk-left-inner">
          {/* wordmark */}
          <a
            href="https://www.transilience.ai"
            target="_blank"
            rel="noopener noreferrer"
            className="mk-fade-up"
            style={{
              color: "#fff",
              textDecoration: "none",
              fontSize: 20,
              fontWeight: 600,
              letterSpacing: "-0.01em",
              animationDelay: "0ms",
            }}
          >
            Transilience <span style={{ color: LAV_MUTED, fontWeight: 500 }}>— the Full Stack Security OS</span>
          </a>

          {/* tabs */}
          <div
            className="mk-fade-up"
            style={{ display: "flex", gap: 12, marginTop: 40, animationDelay: "80ms" }}
          >
            {TABS.map((t) => {
              const on = t.id === tab;
              return (
                <button
                  key={t.id}
                  onClick={() => setTab(t.id)}
                  className="mk-tab"
                  style={{
                    fontFamily: '"JetBrains Mono", ui-monospace, monospace',
                    fontSize: 12,
                    fontWeight: 500,
                    letterSpacing: "0.08em",
                    textTransform: "uppercase",
                    color: on ? "#fff" : LAV_MUTED,
                    background: on ? "rgba(123,91,255,0.16)" : "transparent",
                    border: `1px solid ${on ? PURPLE : "rgba(255,255,255,0.16)"}`,
                    borderRadius: 9999,
                    padding: "10px 20px",
                    cursor: "pointer",
                    boxShadow: on ? `0 0 24px -6px ${PURPLE}` : "none",
                  }}
                >
                  {t.label}
                </button>
              );
            })}
          </div>

          {/* swappable headline + card (re-animates on tab change) */}
          <div key={tab} className="mk-swap" style={{ marginTop: 36 }}>
            <h1
              style={{
                fontSize: "clamp(2.1rem, 3.4vw, 3rem)",
                fontWeight: 700,
                letterSpacing: "-0.03em",
                lineHeight: 1.05,
                color: "#fff",
                margin: 0,
              }}
            >
              {active.headline}
            </h1>
            <p
              style={{
                marginTop: 16,
                maxWidth: 440,
                fontSize: 15.5,
                lineHeight: 1.55,
                color: LAV_MUTED,
              }}
            >
              {active.sub}
            </p>

            <div className="mk-card" style={{ marginTop: 30 }}>
              {active.card}
            </div>
          </div>

          {/* trusted-by strip */}
          <div className="mk-fade-up" style={{ marginTop: "auto", paddingTop: 44, animationDelay: "220ms" }}>
            <div
              style={{
                fontFamily: '"JetBrains Mono", ui-monospace, monospace',
                fontSize: 11,
                letterSpacing: "0.16em",
                textTransform: "uppercase",
                color: "rgba(197,185,232,0.7)",
                textAlign: "center",
                marginBottom: 22,
              }}
            >
              Trusted by teams at
            </div>
            {/* Real client logos from the live landing page, rendered white. */}
            <div className="mk-logos">
              {CLIENT_LOGOS.map((l) => (
                <img
                  key={l.alt}
                  src={l.src}
                  alt={l.alt}
                  style={{ height: 28, width: "auto", filter: "brightness(0) invert(1)", opacity: 0.82 }}
                />
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* ── RIGHT: auth panel ───────────────────────────────────────────── */}
      <section className="mk-right">
        <div className="mk-right-inner">
          <AuthPanel />
        </div>
      </section>
    </div>
  );
}

/* ── Auth panel: provider buttons + email-first sign-in (shared state) ──── */
function AuthPanel() {
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [hint, setHint] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  async function runEmailSignIn() {
    const addr = email.trim().toLowerCase();
    if (!addr.includes("@")) {
      setHint("Enter your work email to continue.");
      inputRef.current?.focus();
      return;
    }
    setError(null);
    setHint(null);
    setBusy(true);
    try {
      await discoverTenantAndSignIn(addr);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  function onProvider(provider: "google" | "microsoft") {
    if (busy) return;
    if (provider === "google") {
      // Shared Google IdP has a constant issuer — go straight to Google.
      void startSignInWithProvider("Google");
      return;
    }
    // Microsoft is per-tenant: we need the email domain to route to the org.
    if (email.trim().includes("@")) {
      void runEmailSignIn();
    } else {
      setHint("Enter your work email and we'll connect you to your Microsoft tenant.");
      inputRef.current?.focus();
    }
  }

  return (
    <>
      <h2
        className="mk-fade-up"
        style={{
          fontSize: "clamp(1.6rem, 2.4vw, 2.1rem)",
          fontWeight: 700,
          letterSpacing: "-0.025em",
          lineHeight: 1.1,
          margin: 0,
          animationDelay: "60ms",
        }}
      >
        You build.
        <br /> We secure<span style={{ color: PERSIMMON }}>.</span>
      </h2>

      <div
        className="mk-fade-up"
        style={{ marginTop: 36, display: "flex", flexDirection: "column", gap: 14, animationDelay: "140ms" }}
      >
        <OAuthButton provider="google" onClick={() => onProvider("google")} disabled={busy} />
        <OAuthButton provider="microsoft" onClick={() => onProvider("microsoft")} disabled={busy} />
      </div>

      <form
        className="mk-fade-up"
        onSubmit={(e) => { e.preventDefault(); void runEmailSignIn(); }}
        style={{ marginTop: 28, paddingTop: 26, borderTop: "1px solid #EBE3F7", animationDelay: "200ms" }}
      >
        <p style={{ fontSize: 14, color: "#6B5B8E", margin: "0 0 12px" }}>
          Already have an account?{" "}
          <span style={{ color: INK, fontWeight: 600 }}>Log in.</span>
        </p>
        <div style={{ display: "flex", gap: 10 }}>
          <input
            ref={inputRef}
            id="mk-email"
            type="email"
            value={email}
            onChange={(e) => { setEmail(e.target.value); if (hint) setHint(null); }}
            placeholder="you@company.com"
            disabled={busy}
            style={{
              flex: 1,
              background: "#fff",
              border: "1px solid #E2D9F3",
              borderRadius: 10,
              padding: "13px 16px",
              fontSize: 15,
              color: INK,
              outline: "none",
            }}
          />
          <button
            type="submit"
            disabled={busy || !email}
            className="mk-login-btn"
            style={{
              padding: "13px 22px",
              borderRadius: 10,
              border: "none",
              background: busy || !email ? "#CDBEF0" : INK,
              color: "#fff",
              fontSize: 15,
              fontWeight: 600,
              cursor: busy || !email ? "default" : "pointer",
              whiteSpace: "nowrap",
            }}
          >
            {busy ? "…" : "Log in"}
          </button>
        </div>
        {hint && <p style={{ marginTop: 10, fontSize: 13, color: "#6C49F5" }}>{hint}</p>}
        {error && <p style={{ marginTop: 10, fontSize: 13, color: "#C0392B" }}>{error}</p>}
      </form>
    </>
  );
}

/* ── OAuth provider button (presentational) ────────────────────────────── */
function OAuthButton({
  provider,
  onClick,
  disabled,
}: {
  provider: "google" | "microsoft";
  onClick: () => void;
  disabled?: boolean;
}) {
  const label = provider === "google" ? "Continue with Google" : "Continue with Microsoft";
  return (
    <button
      type="button"
      className="mk-oauth"
      onClick={onClick}
      disabled={disabled}
      style={{
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        gap: 12,
        width: "100%",
        padding: "15px 20px",
        borderRadius: 9999,
        border: "1px solid #E2D9F3",
        background: "#fff",
        color: INK,
        fontSize: 15,
        fontWeight: 600,
        cursor: disabled ? "default" : "pointer",
        opacity: disabled ? 0.6 : 1,
      }}
    >
      {provider === "google" ? <GoogleIcon /> : <MicrosoftIcon />}
      {label}
    </button>
  );
}

/* ── Faux product cards ────────────────────────────────────────────────── */
function CardShell({ children, title, meta }: { children: ReactNode; title: string; meta?: ReactNode }) {
  const surface: CSSProperties = {
    background: "linear-gradient(180deg,#FBF9FF 0%,#F3EEFF 100%)",
    borderRadius: 18,
    padding: 20,
    width: "100%",
    maxWidth: 460,
    border: "1px solid rgba(123,91,255,0.18)",
  };
  return (
    <div style={surface}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 16 }}>
        <span style={{ fontSize: 14, fontWeight: 700, color: INK }}>{title}</span>
        {meta}
      </div>
      {children}
    </div>
  );
}

function LiveDot() {
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11.5, color: "#6B5B8E", fontWeight: 600 }}>
      <span style={{ width: 7, height: 7, borderRadius: 99, background: "#2BB673", boxShadow: "0 0 0 3px rgba(43,182,115,0.18)" }} />
      live
    </span>
  );
}

function Chip({ children, tone = "purple" }: { children: ReactNode; tone?: "purple" | "persimmon" | "slate" }) {
  const map = {
    purple: { bg: "rgba(123,91,255,0.12)", fg: "#5B3FD6" },
    persimmon: { bg: "rgba(216,95,59,0.12)", fg: PERSIMMON },
    slate: { bg: "rgba(31,18,64,0.06)", fg: "#5A4E78" },
  }[tone];
  return (
    <span
      style={{
        fontSize: 11,
        fontWeight: 600,
        padding: "4px 9px",
        borderRadius: 7,
        background: map.bg,
        color: map.fg,
        whiteSpace: "nowrap",
      }}
    >
      {children}
    </span>
  );
}

function AICard() {
  return (
    <CardShell title="AI Inventory" meta={<LiveDot />}>
      <div style={{ background: "#fff", borderRadius: 12, padding: 14, border: "1px solid #EEE7FA" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <div style={{ fontSize: 13.5, fontWeight: 600, color: INK }}>vertex / gemini-1.5-pro</div>
            <div style={{ fontSize: 12, color: "#8779A6", marginTop: 2 }}>endpoint · ap-south-1</div>
          </div>
          <Chip tone="persimmon">HIGH</Chip>
        </div>
        <div style={{ marginTop: 12, fontSize: 12.5, color: "#5A4E78" }}>
          Public endpoint exposure detected
        </div>
        <div style={{ display: "flex", gap: 7, marginTop: 12, flexWrap: "wrap" }}>
          <Chip>NIST AI RMF</Chip>
          <Chip>ISO 42001</Chip>
          <Chip>EU AI Act</Chip>
        </div>
      </div>
    </CardShell>
  );
}

function CloudCard() {
  const bars = [
    { label: "Critical", n: 3, w: "18%", c: PERSIMMON },
    { label: "High", n: 12, w: "48%", c: "#E0922F" },
    { label: "Medium", n: 28, w: "82%", c: "#7B5BFF" },
  ];
  return (
    <CardShell title="Cloud Posture" meta={<Chip tone="slate">aws · azure · gcp</Chip>}>
      <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        {bars.map((b) => (
          <div key={b.label} style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <span style={{ width: 64, fontSize: 12, color: "#5A4E78" }}>{b.label}</span>
            <span style={{ flex: 1, height: 8, borderRadius: 99, background: "#EAE2F7", overflow: "hidden" }}>
              <span style={{ display: "block", width: b.w, height: "100%", background: b.c, borderRadius: 99 }} />
            </span>
            <span style={{ width: 22, textAlign: "right", fontSize: 13, fontWeight: 700, color: INK }}>{b.n}</span>
          </div>
        ))}
      </div>
      <div style={{ marginTop: 14, background: "#fff", borderRadius: 10, padding: "10px 12px", border: "1px solid #EEE7FA", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <span style={{ fontSize: 12.5, color: INK }}>S3 bucket public — prod-data-exports</span>
        <Chip tone="persimmon">Critical</Chip>
      </div>
    </CardShell>
  );
}

function ComplianceCard() {
  const fw = [
    { label: "SOC 2", pct: 82 },
    { label: "ISO 27001", pct: 76 },
    { label: "DPDP Act", pct: 91 },
  ];
  return (
    <CardShell title="Framework Posture" meta={<LiveDot />}>
      <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        {fw.map((f) => (
          <div key={f.label}>
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12.5, marginBottom: 6 }}>
              <span style={{ color: "#5A4E78", fontWeight: 600 }}>{f.label}</span>
              <span style={{ color: INK, fontWeight: 700 }}>{f.pct}%</span>
            </div>
            <span style={{ display: "block", height: 8, borderRadius: 99, background: "#EAE2F7", overflow: "hidden" }}>
              <span style={{ display: "block", width: `${f.pct}%`, height: "100%", background: "linear-gradient(90deg,#7B5BFF,#5B3FD6)", borderRadius: 99 }} />
            </span>
          </div>
        ))}
      </div>
      <div style={{ marginTop: 16, display: "flex", alignItems: "center", gap: 8, fontSize: 12.5, color: "#2BB673", fontWeight: 600 }}>
        <CheckIcon /> Evidence validated · 2 min ago
      </div>
    </CardShell>
  );
}

/* ── Client logos (same set as the live landing page), rendered white ──── */
const CLIENT_LOGOS = [
  { src: industrialDefender, alt: "Industrial Defender" },
  { src: networkIntelligence, alt: "Network Intelligence" },
  { src: aucctus, alt: "aucctus" },
  { src: enigmaVault, alt: "Enigma Vault" },
  { src: jaza, alt: "Jaza" },
  { src: korr, alt: "korr" },
  { src: luminous, alt: "LUMINOUS" },
];

/* ── Icons ─────────────────────────────────────────────────────────────── */
function GoogleIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 48 48" aria-hidden>
      <path fill="#4285F4" d="M45.12 24.5c0-1.56-.14-3.06-.4-4.5H24v8.51h11.84c-.51 2.75-2.06 5.08-4.39 6.64v5.52h7.11c4.16-3.83 6.56-9.47 6.56-16.17z" />
      <path fill="#34A853" d="M24 46c5.94 0 10.92-1.97 14.56-5.33l-7.11-5.52c-1.97 1.32-4.49 2.1-7.45 2.1-5.73 0-10.58-3.87-12.31-9.07H4.34v5.7C7.96 41.07 15.4 46 24 46z" />
      <path fill="#FBBC05" d="M11.69 28.18c-.44-1.32-.69-2.73-.69-4.18s.25-2.86.69-4.18v-5.7H4.34A21.99 21.99 0 0 0 2 24c0 3.55.85 6.91 2.34 9.88l7.35-5.7z" />
      <path fill="#EA4335" d="M24 10.75c3.23 0 6.13 1.11 8.41 3.29l6.31-6.31C34.91 4.18 29.93 2 24 2 15.4 2 7.96 6.93 4.34 14.12l7.35 5.7c1.73-5.2 6.58-9.07 12.31-9.07z" />
    </svg>
  );
}

function MicrosoftIcon() {
  return (
    <svg width="17" height="17" viewBox="0 0 21 21" aria-hidden>
      <rect x="1" y="1" width="9" height="9" fill="#F25022" />
      <rect x="11" y="1" width="9" height="9" fill="#7FBA00" />
      <rect x="1" y="11" width="9" height="9" fill="#00A4EF" />
      <rect x="11" y="11" width="9" height="9" fill="#FFB900" />
    </svg>
  );
}

function CheckIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" aria-hidden>
      <circle cx="12" cy="12" r="10" fill="rgba(43,182,115,0.15)" />
      <path d="M8 12.5l2.5 2.5L16 9" stroke="#2BB673" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

/* ── Scoped styles ─────────────────────────────────────────────────────── */
const CSS = `
.mk-left {
  position: relative;
  width: 52%;
  overflow: hidden;
  background: ${INK};
}
.mk-left-bg {
  position: absolute; inset: 0;
  background:
    radial-gradient(60% 50% at 18% 12%, rgba(123,91,255,0.34) 0%, transparent 60%),
    radial-gradient(50% 40% at 92% 80%, rgba(216,95,59,0.16) 0%, transparent 60%),
    linear-gradient(160deg, #241556 0%, #1A0E3D 55%, #120825 100%);
}
.mk-left-bg::after {
  content: ""; position: absolute; inset: 0;
  background-image:
    repeating-linear-gradient(115deg, rgba(255,255,255,0.035) 0 1px, transparent 1px 92px);
  mask-image: radial-gradient(80% 80% at 50% 40%, #000 0%, transparent 90%);
}
.mk-left-inner {
  position: relative; z-index: 1;
  display: flex; flex-direction: column;
  min-height: 100vh;
  padding: 56px 60px 48px;
}
.mk-right {
  width: 48%;
  display: flex; align-items: center; justify-content: center;
  background: radial-gradient(ellipse at top, #F3EEFF 0%, #FFFFFF 70%);
  padding: 56px;
}
.mk-right-inner { width: 100%; max-width: 400px; }

.mk-logos {
  display: flex; flex-wrap: wrap; gap: 26px 40px;
  align-items: center; justify-content: center;
}

@keyframes mkFadeUp { from { opacity: 0; transform: translateY(14px); } to { opacity: 1; transform: none; } }
@keyframes mkSwap   { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: none; } }
.mk-fade-up { animation: mkFadeUp .6s cubic-bezier(.22,1,.36,1) both; }
.mk-swap    { animation: mkSwap .45s cubic-bezier(.22,1,.36,1) both; }

.mk-tab:hover { border-color: rgba(255,255,255,0.4) !important; color: #fff !important; }
.mk-oauth { transition: transform .18s ease, box-shadow .18s ease, border-color .18s ease; }
.mk-oauth:hover { transform: translateY(-2px); box-shadow: 0 14px 34px -16px rgba(31,18,64,0.45); border-color: #CDBEF0 !important; }
.mk-login-btn { transition: filter .15s ease; }
.mk-login-btn:hover { filter: brightness(1.12); }
.mk-card > div { animation: mkFadeUp .55s cubic-bezier(.22,1,.36,1) both; animation-delay: 80ms; }

@media (max-width: 940px) {
  .mk-root { flex-direction: column !important; }
  .mk-left, .mk-right { width: 100% !important; }
  .mk-left-inner { min-height: auto; padding: 40px 28px; }
  .mk-right { padding: 44px 28px; }
}
`;

export default SignInLanding;
