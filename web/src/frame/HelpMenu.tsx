import { useRef, useState } from "react";
import { useClickOutside } from "./useClickOutside";

function buildBugHref(): string {
  const body =
    `What happened:\n\n\n` +
    `What you expected:\n\n\n` +
    `URL when it happened: ${window.location.href}\n` +
    `Browser: ${navigator.userAgent}\n`;
  return `mailto:hello@transilience.ai?subject=${encodeURIComponent("Bug report — Transilience")}` +
         `&body=${encodeURIComponent(body)}`;
}

export function HelpMenu() {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useClickOutside(ref, () => setOpen(false), open);
  return (
    <div className="relative" ref={ref}>
      <button aria-label="Help" className="text-fg-muted hover:text-fg" onClick={() => setOpen((o) => !o)}>⍰</button>
      {open && (
        <div className="absolute right-0 mt-2 w-48 rounded-md border border-border bg-surface shadow-lg z-50 py-1">
          <a href={buildBugHref()} className="block px-3 py-2 text-sm text-fg hover:bg-surface-2 no-underline">Report a bug</a>
          <span className="block px-3 py-2 text-sm text-fg-subtle">Keyboard shortcuts</span>
        </div>
      )}
    </div>
  );
}
