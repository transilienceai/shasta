import { useEffect } from "react";
import "../landing/landing.css";
import { MarketingNav } from "../landing/MarketingNav";
import { SignInPanel } from "../landing/SignInPanel";
import { LogoStrip } from "../landing/LogoStrip";
import { Story } from "../landing/Story";
import { CapabilityTiles } from "../landing/CapabilityTiles";
import { MarketingFooter } from "../landing/MarketingFooter";

/** Marketing landing page rendered at `/` for unauthenticated visitors. */
export function Landing() {
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const after = params.get("after");
    if (after) sessionStorage.setItem("postSignInRedirect", after);

    const hash = window.location.hash;
    if (!hash) return;
    const id = hash.slice(1);
    const el = document.getElementById(id);
    if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
  }, []);

  return (
    <div className="landing min-h-screen">
      <MarketingNav />
      <main className="max-w-7xl mx-auto px-6 py-16">
        <section className="grid md:grid-cols-5 gap-12 items-center">
          <div className="md:col-span-3">
            <h1 className="landing-display text-5xl md:text-7xl">
              Cloud and AI Security Platform
            </h1>

            <p className="mt-8 text-2xl flex flex-wrap items-baseline gap-x-3 gap-y-1">
              <s style={{ color: "var(--landing-strike)" }}>
                Scramble to find out.
              </s>
              <em
                className="italic"
                style={{ color: "var(--landing-purple-500)", fontFamily: 'Georgia, serif' }}
              >
                or
              </em>
              <span
                className="px-1"
                style={{
                  background:
                    "linear-gradient(180deg, transparent 60%, color-mix(in srgb, var(--landing-purple-500) 30%, transparent) 60%)",
                  color: "var(--landing-fg)",
                  fontWeight: 600,
                }}
              >
                See it in 5 minutes.
              </span>
            </p>

            <p className="landing-mono mt-12" style={{ color: "var(--landing-muted)" }}>
              The Full Stack Security OS for cloud, AI, and SOC.
            </p>
          </div>
          <div className="md:col-span-2 flex justify-center md:justify-end">
            <SignInPanel />
          </div>
        </section>
      </main>
      <LogoStrip />
      <Story />
      <CapabilityTiles />
      <MarketingFooter />
    </div>
  );
}
