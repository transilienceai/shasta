// web/src/chat/ModuleRail.tsx
import { NavLink } from "react-router-dom";

interface NavItem { to: string; label: string; adminOnly?: boolean }
interface NavGroup { heading?: string; divider?: boolean; items: NavItem[] }

/** Grouped, enterprise-SaaS ordering. Dashboard leads; Chat sits below a
 *  divider as the assistant surface. Admin only renders for admins. */
const NAV_GROUPS: NavGroup[] = [
  { items: [{ to: "/dashboard", label: "Dashboard" }] },
  { heading: "Monitor", items: [
    { to: "/findings", label: "Findings" },
    { to: "/risks",    label: "Risk register" },
    { to: "/soc",      label: "SOC" },
  ] },
  { heading: "AI Security", items: [
    { to: "/ai",           label: "AI overview" },
    { to: "/ai/inventory", label: "AI inventory" },
  ] },
  { heading: "Compliance", items: [
    { to: "/policies",       label: "Policies" },
    { to: "/questionnaires", label: "Questionnaires" },
    { to: "/trust",          label: "Trust center" },
  ] },
  { heading: "Setup", items: [
    { to: "/connect", label: "Connect clouds" },
    { to: "/scan",    label: "Scan" },
    { to: "/admin",   label: "Admin", adminOnly: true },
  ] },
  { divider: true, items: [
    { to: "/chat", label: "Chat" },
  ] },
];

interface ModuleRailProps {
  isAdmin?: boolean;
}

export function ModuleRail({ isAdmin }: ModuleRailProps) {
  return (
    <nav style={{ width: 200, background: "var(--nav-bg)", color: "var(--nav-fg)",
                  display: "flex", flexDirection: "column", padding: 0,
                  flexShrink: 0 }}>

      <div style={{ padding: "8px 0", flex: 1 }}>
        {NAV_GROUPS.map((group, gi) => {
          const items = group.items.filter((it) => !it.adminOnly || isAdmin);
          if (items.length === 0) return null;
          return (
            <div key={group.heading ?? `group-${gi}`}
                 style={group.divider
                   ? { marginTop: 8, paddingTop: 8, borderTop: `1px solid var(--nav-border)` }
                   : { marginTop: gi === 0 ? 0 : 10 }}>
              {group.heading && (
                <div style={{ padding: "4px 18px 4px", fontSize: 10,
                              textTransform: "uppercase", letterSpacing: "0.12em",
                              color: "var(--nav-fg-muted)", fontWeight: 600 }}>
                  {group.heading}
                </div>
              )}
              {items.map((it) => (
                <NavLink key={it.to} to={it.to} end={it.to === "/ai"}
                  style={({ isActive }) => ({
                    display: "block",
                    padding: "9px 18px", color: isActive ? "var(--nav-fg)" : "var(--nav-fg-muted)",
                    textDecoration: "none", fontSize: 14,
                    borderLeft: isActive ? `3px solid var(--accent)` : "3px solid transparent",
                  })}>
                  {it.label}
                </NavLink>
              ))}
            </div>
          );
        })}
      </div>
    </nav>
  );
}
