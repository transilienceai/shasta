import type { ReactNode } from "react";
import { TopBar } from "./TopBar";

export function AppFrame({ email, children }: { email: string; children: ReactNode }) {
  return (
    <div className="app-bg" style={{ display: "flex", flexDirection: "column", height: "100vh" }}>
      <TopBar email={email} />
      <div style={{ flex: 1, minHeight: 0, display: "flex" }}>{children}</div>
    </div>
  );
}
