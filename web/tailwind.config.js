/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{ts,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        // Severity tokens — intentional attention colors, do NOT change
        actNow:     "#ef4444",
        checkToday: "#f59e0b",
        watch:      "#eab308",
        fyi:        "#6b7280",

        // white/black — keep literal (text-white/fill-white must stay white)
        white: '#FFFFFF',
        black: '#000000',

        // slate → full neutral ramp (light = exact original hex; dark = luminance-inverted)
        slate: {
          50:'var(--n-50)',100:'var(--n-100)',200:'var(--n-200)',300:'var(--n-300)',
          400:'var(--n-400)',500:'var(--n-500)',600:'var(--n-600)',700:'var(--n-700)',
          800:'var(--n-800)',900:'var(--n-900)',950:'var(--n-950)',
        },

        // stone → full warm-grey ramp (light = today's Tailwind-default warm grey)
        stone: {
          50:'var(--s-50)',100:'var(--s-100)',200:'var(--s-200)',300:'var(--s-300)',
          400:'var(--s-400)',500:'var(--s-500)',600:'var(--s-600)',700:'var(--s-700)',
          800:'var(--s-800)',900:'var(--s-900)',950:'var(--s-950)',
        },

        // blue → full accent ramp (light = exact original hex; dark = luminance-inverted)
        blue: {
          50:'var(--b-50)',100:'var(--b-100)',200:'var(--b-200)',300:'var(--b-300)',
          400:'var(--b-400)',500:'var(--b-500)',600:'var(--b-600)',700:'var(--b-700)',
          800:'var(--b-800)',900:'var(--b-900)',950:'var(--b-950)',
        },

        // Semantic color ramps (dark-correct; light = exact Tailwind defaults)
        red:     { 50:'var(--red-50)',100:'var(--red-100)',200:'var(--red-200)',300:'var(--red-300)',400:'var(--red-400)',500:'var(--red-500)',600:'var(--red-600)',700:'var(--red-700)',800:'var(--red-800)',900:'var(--red-900)' },
        green:   { 50:'var(--green-50)',100:'var(--green-100)',200:'var(--green-200)',300:'var(--green-300)',400:'var(--green-400)',500:'var(--green-500)',600:'var(--green-600)',700:'var(--green-700)',800:'var(--green-800)',900:'var(--green-900)' },
        amber:   { 50:'var(--amber-50)',100:'var(--amber-100)',200:'var(--amber-200)',300:'var(--amber-300)',400:'var(--amber-400)',500:'var(--amber-500)',600:'var(--amber-600)',700:'var(--amber-700)',800:'var(--amber-800)',900:'var(--amber-900)' },
        yellow:  { 50:'var(--yellow-50)',100:'var(--yellow-100)',200:'var(--yellow-200)',300:'var(--yellow-300)',400:'var(--yellow-400)',500:'var(--yellow-500)',600:'var(--yellow-600)',700:'var(--yellow-700)',800:'var(--yellow-800)',900:'var(--yellow-900)' },
        orange:  { 50:'var(--orange-50)',100:'var(--orange-100)',200:'var(--orange-200)',300:'var(--orange-300)',400:'var(--orange-400)',500:'var(--orange-500)',600:'var(--orange-600)',700:'var(--orange-700)',800:'var(--orange-800)',900:'var(--orange-900)' },
        emerald: { 50:'var(--emerald-50)',100:'var(--emerald-100)',200:'var(--emerald-200)',300:'var(--emerald-300)',400:'var(--emerald-400)',500:'var(--emerald-500)',600:'var(--emerald-600)',700:'var(--emerald-700)',800:'var(--emerald-800)',900:'var(--emerald-900)' },
        lime:    { 50:'var(--lime-50)',100:'var(--lime-100)',200:'var(--lime-200)',300:'var(--lime-300)',400:'var(--lime-400)',500:'var(--lime-500)',600:'var(--lime-600)',700:'var(--lime-700)',800:'var(--lime-800)',900:'var(--lime-900)' },

        // Default neutral families → the lavender neutral ramp (unifies stray greys, dark-correct)
        neutral: { 50:'var(--n-50)',100:'var(--n-100)',200:'var(--n-200)',300:'var(--n-300)',400:'var(--n-400)',500:'var(--n-500)',600:'var(--n-600)',700:'var(--n-700)',800:'var(--n-800)',900:'var(--n-900)',950:'var(--n-950)' },
        gray:    { 50:'var(--n-50)',100:'var(--n-100)',200:'var(--n-200)',300:'var(--n-300)',400:'var(--n-400)',500:'var(--n-500)',600:'var(--n-600)',700:'var(--n-700)',800:'var(--n-800)',900:'var(--n-900)',950:'var(--n-950)' },
        zinc:    { 50:'var(--n-50)',100:'var(--n-100)',200:'var(--n-200)',300:'var(--n-300)',400:'var(--n-400)',500:'var(--n-500)',600:'var(--n-600)',700:'var(--n-700)',800:'var(--n-800)',900:'var(--n-900)',950:'var(--n-950)' },

        // Semantic CSS-var tokens (theme-aware; light/dark via data-theme)
        surface: { DEFAULT: 'var(--surface)', 2: 'var(--surface-2)' },
        fg: { DEFAULT: 'var(--fg)', muted: 'var(--fg-muted)', subtle: 'var(--fg-subtle)' },
        border: 'var(--border)',
        accent: { DEFAULT: 'var(--accent)', hover: 'var(--accent-hover)' },
        nav: { bg: 'var(--nav-bg)', fg: 'var(--nav-fg)', muted: 'var(--nav-fg-muted)', border: 'var(--nav-border)' },
        sev: { critical: 'var(--sev-critical)', high: 'var(--sev-high)', medium: 'var(--sev-medium)', low: 'var(--sev-low)' },
        chart: { 1: 'var(--chart-1)', 2: 'var(--chart-2)', 3: 'var(--chart-3)', 4: 'var(--chart-4)', grid: 'var(--chart-grid)' },
      },
    },
  },
  plugins: [],
};
