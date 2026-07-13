const TRANSILIENCE = "https://www.transilience.ai";

const SOCIALS = [
  { label: "GitHub",   href: "https://github.com/transilienceai/shasta",
    path: "M12 0a12 12 0 0 0-3.79 23.39c.6.11.82-.26.82-.58v-2.16c-3.34.72-4.04-1.42-4.04-1.42-.55-1.39-1.34-1.76-1.34-1.76-1.09-.74.08-.73.08-.73 1.21.09 1.85 1.24 1.85 1.24 1.07 1.84 2.81 1.31 3.5 1 .11-.78.42-1.31.76-1.61-2.66-.31-5.46-1.33-5.46-5.93 0-1.31.47-2.38 1.24-3.22-.13-.31-.54-1.53.11-3.19 0 0 1.01-.32 3.3 1.23a11.4 11.4 0 0 1 6 0c2.29-1.55 3.3-1.23 3.3-1.23.65 1.66.24 2.88.12 3.19.77.84 1.24 1.91 1.24 3.22 0 4.61-2.8 5.62-5.47 5.92.43.37.81 1.1.81 2.22v3.29c0 .32.21.7.83.58A12 12 0 0 0 12 0z" },
  { label: "LinkedIn", href: "https://linkedin.com/company/transilienceai",
    path: "M20.45 20.45h-3.55v-5.57c0-1.33-.03-3.04-1.85-3.04-1.85 0-2.13 1.45-2.13 2.94v5.67H9.36V9h3.41v1.56h.05c.48-.9 1.64-1.85 3.37-1.85 3.6 0 4.27 2.37 4.27 5.46v6.28zM5.34 7.43a2.06 2.06 0 1 1 0-4.13 2.06 2.06 0 0 1 0 4.13zm1.78 13.02H3.56V9h3.55v11.45zM22.22 0H1.77C.79 0 0 .77 0 1.72v20.56C0 23.23.79 24 1.77 24h20.45c.98 0 1.78-.77 1.78-1.72V1.72C24 .77 23.2 0 22.22 0z" },
  { label: "X",        href: "https://x.com/transilienceai",
    path: "M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z" },
];

export function MarketingFooter() {
  return (
    <footer className="w-full border-t border-slate-200 mt-24 py-10 px-6">
      <div className="max-w-7xl mx-auto flex flex-col md:flex-row items-center justify-between gap-6 text-sm text-slate-600">
        <span className="font-semibold text-slate-900">Transilience</span>
        <nav className="flex items-center gap-6">
          <a href={`${TRANSILIENCE}/privacy`} target="_blank" rel="noopener noreferrer" className="hover:text-slate-900">Privacy</a>
          <a href={`${TRANSILIENCE}/terms`}   target="_blank" rel="noopener noreferrer" className="hover:text-slate-900">Terms</a>
          <a href={`${TRANSILIENCE}/careers`} target="_blank" rel="noopener noreferrer" className="hover:text-slate-900">Careers</a>
        </nav>
        <nav className="flex items-center gap-4">
          {SOCIALS.map((s) => (
            <a key={s.label} href={s.href} target="_blank" rel="noopener noreferrer" aria-label={s.label} className="hover:text-slate-900">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                <path d={s.path} />
              </svg>
            </a>
          ))}
        </nav>
        <span className="text-slate-500">© 2026 Transilience</span>
      </div>
    </footer>
  );
}
