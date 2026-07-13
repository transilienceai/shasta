import { Link } from "react-router-dom";
import { ThemeToggle } from "./ThemeToggle";
import { HelpMenu } from "./HelpMenu";
import { AvatarMenu } from "./AvatarMenu";

export function TopBar({ email }: { email: string }) {
  return (
    <header
      className="flex items-center gap-4 h-[52px] px-4 border-b border-nav-border shrink-0"
      style={{ background: "var(--topbar-bg)" }}
    >
      <Link to="/" className="text-fg font-bold tracking-tight no-underline">Transilience</Link>

      <button
        aria-label="Search (coming soon)"
        disabled
        className="flex-1 max-w-[280px] flex items-center justify-between text-left rounded-md border border-border px-3 py-1.5 text-sm text-fg-subtle opacity-70 cursor-not-allowed"
        style={{ background: "color-mix(in srgb, var(--fg) 4%, transparent)" }}
      >
        <span>Search findings, assets, frameworks…</span>
        <span>⌘K</span>
      </button>

      <div className="ml-auto flex items-center gap-3">
        <button aria-label="Notifications (coming soon)" disabled className="text-fg-muted opacity-70 cursor-not-allowed">🔔</button>
        <ThemeToggle />
        <HelpMenu />
        <AvatarMenu email={email} />
      </div>
    </header>
  );
}
