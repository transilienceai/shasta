import { useEffect, useState } from "react";
import { Outlet, useNavigate } from "react-router-dom";
import { api, type MeResponse } from "../lib/api";
import { isSignedIn, signOut } from "../lib/cognito";
import { ModuleRail } from "../chat/ModuleRail";
import { AppFrame } from "../frame/AppFrame";

/// Auth gate + nav chrome for the post-signin views. Redirects to /signin if
/// not signed in, /pending if tenant status != approved.
export function Shell() {
  const nav = useNavigate();
  const [me, setMe]   = useState<MeResponse | null>(null);
  const [loading, set] = useState(true);

  useEffect(() => {
    if (!isSignedIn()) { nav("/signin", { replace: true }); return; }
    api.me().then((r) => {
      setMe(r); set(false);
      if (r.tenant?.status === "pending")  nav("/pending", { replace: true });
      if (r.tenant?.status === "rejected") signOut();
    }).catch(() => signOut());
  }, [nav]);

  if (loading) return <FullPageSpinner />;

  return (
    <AppFrame email={me?.user?.email ?? ""}>
      <ModuleRail
        isAdmin={me?.user?.is_admin === true}
      />
      <main style={{ flex: 1, overflowY: "auto", padding: "32px 40px" }}>
        <Outlet />
      </main>
    </AppFrame>
  );
}

function FullPageSpinner() {
  return (
    <div style={{ minHeight: "100vh", display: "flex",
                  alignItems: "center", justifyContent: "center",
                  color: "var(--fg-muted)" }}>
      Loading…
    </div>
  );
}
