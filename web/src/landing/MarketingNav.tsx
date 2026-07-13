const TRANSILIENCE = "https://www.transilience.ai";

const NAV_ITEMS = [
  { label: "Platform", href: `${TRANSILIENCE}/platform` },
  { label: "Solutions", href: `${TRANSILIENCE}/solutions` },
  { label: "Resources", href: `${TRANSILIENCE}/resources` },
  { label: "Company", href: `${TRANSILIENCE}/company` },
];

export function MarketingNav() {
  return (
    <header className="w-full px-6 py-5 flex items-center justify-between max-w-7xl mx-auto">
      <a
        href="/"
        className="text-xl font-bold tracking-tight"
        style={{ color: "var(--landing-fg, #1F1240)" }}
      >
        Transilience
      </a>
      <nav
        className="hidden md:flex items-center gap-8 text-sm font-medium"
        style={{ color: "var(--landing-fg, #1F1240)" }}
      >
        {NAV_ITEMS.map((item) => (
          <a
            key={item.label}
            href={item.href}
            target="_blank"
            rel="noopener noreferrer"
            className="hover:opacity-70 transition"
          >
            {item.label}
          </a>
        ))}
      </nav>
      <a
        href="#signin"
        className="md:hidden text-sm font-semibold"
        style={{ color: "var(--landing-fg, #1F1240)" }}
      >
        Sign in ↓
      </a>
    </header>
  );
}
