import { useEffect, useState } from "react";
import { Navigate } from "react-router-dom";
import { isSignedIn } from "../lib/cognito";
import { api } from "../lib/api";
import { SignInLanding } from "./SignInLanding";

/**
 * Landing router for `/`.
 *  - Unauthenticated → split sign-in landing.
 *  - Authenticated, no active cloud connection → Connect Clouds (onboarding).
 *  - Authenticated, returning user → Dashboard.
 * The chat surface now lives at its own `/chat` route.
 */
export function RootRouter() {
  return isSignedIn() ? <AuthedLanding /> : <SignInLanding />;
}

function AuthedLanding() {
  const [target, setTarget] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    api
      .listConnections()
      .then((r) => {
        // "Returning" = has ever reached an active cloud connection (i.e. can
        // have scan results). Pending/error-only tenants are still onboarding.
        const hasActive = r.connections.some((c) => c.status === "active");
        if (!cancelled) setTarget(hasActive ? "/dashboard" : "/connect");
      })
      // On failure, prefer the Dashboard — Shell re-checks auth/tenant status
      // and will bounce to /signin or /pending as needed.
      .catch(() => { if (!cancelled) setTarget("/dashboard"); });
    return () => { cancelled = true; };
  }, []);

  if (!target) return <LandingSpinner />;
  return <Navigate to={target} replace />;
}

function LandingSpinner() {
  return (
    <div style={{ minHeight: "100vh", display: "flex",
                  alignItems: "center", justifyContent: "center",
                  color: "var(--fg-muted)" }}>
      Loading…
    </div>
  );
}
