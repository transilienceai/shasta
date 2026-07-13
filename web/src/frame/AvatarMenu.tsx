import { useRef, useState } from "react";
import { signOut } from "../lib/cognito";
import { useClickOutside } from "./useClickOutside";

export function AvatarMenu({ email }: { email: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useClickOutside(ref, () => setOpen(false), open);
  const initials = (email || "").slice(0, 2).toUpperCase();
  return (
    <div className="relative" ref={ref}>
      <button aria-label="Account menu" onClick={() => setOpen((o) => !o)}
        className="w-7 h-7 rounded-full grid place-items-center text-xs font-bold"
        style={{ background: "var(--accent)", color: "var(--on-accent)" }}>
        {initials}
      </button>
      {open && (
        <div className="absolute right-0 mt-2 w-56 rounded-md border border-border bg-surface shadow-lg z-50 py-1">
          <div className="px-3 py-2 text-xs text-fg-muted break-all border-b border-border">{email}</div>
          <button onClick={signOut} className="block w-full text-left px-3 py-2 text-sm text-fg hover:bg-surface-2">Sign out</button>
        </div>
      )}
    </div>
  );
}
