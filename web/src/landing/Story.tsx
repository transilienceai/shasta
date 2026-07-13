/** Annotated narrative section, modeled on transilience.ai's
 *  "The Same Story, at Every Stage" block. Highlights use CSS
 *  gradients and decoration only — no SVG illustration assets. */
export function Story() {
  return (
    <section className="max-w-3xl mx-auto px-6 py-24">
      <div className="mb-8 flex items-center gap-3 text-sm" style={{ color: "var(--landing-muted)" }}>
        <span>Make your Security Journey</span>
        <span
          className="inline-block px-3 py-1 rounded-full border"
          style={{
            borderColor: "var(--landing-purple-500)",
            color: "var(--landing-purple-500)",
          }}
        >
          Real and Visible
        </span>
        <span>↓</span>
      </div>

      <h2 className="landing-display text-4xl md:text-5xl mb-12" style={{ color: "var(--landing-fg)" }}>
        The same story, at every console.
      </h2>

      <p className="text-xl leading-relaxed mb-10" style={{ color: "var(--landing-fg)" }}>
        You're drowning in{" "}
        <Highlight color="purple">CVEs</Highlight>{" "}
        and chasing{" "}
        <Highlight color="mustard">alerts</Highlight>.{" "}
        Is this finding actually exploitable, or just loud? Does engineering
        even know what an{" "}
        <Highlight color="green" squiggle>AI supply chain attack</Highlight>{" "}
        is? Do they care?
      </p>

      <p className="text-xl leading-relaxed mb-10" style={{ color: "var(--landing-fg)" }}>
        Meanwhile the work{" "}
        <span
          className="inline-block px-2 rounded-full border-2"
          style={{ borderColor: "var(--landing-blue-ink)", color: "var(--landing-fg)" }}
        >
          you
        </span>
        {" "}actually want to do sits waiting: threat modeling, secure
        architecture, building a defense that holds. That's the{" "}
        <Highlight color="orange" brackets>real work</Highlight>.{" "}
        The problems only you can solve. And it keeps losing to whatever the{" "}
        <Highlight color="red" squiggle>Jira queue</Highlight>{" "}
        throws at you next.
      </p>

      <p className="text-xl leading-relaxed" style={{ color: "var(--landing-fg)" }}>
        <Highlight color="persimmon" underline>Transilience</Highlight>{" "}
        connects to AWS, Azure, GCP, and Entra in one click, correlates
        findings across cloud, AI, and SOC, and gives you{" "}
        <Highlight color="purple">one inbox</Highlight>{" "}
        with one answer.
      </p>
    </section>
  );
}

type HighlightProps = {
  color: "purple" | "mustard" | "green" | "orange" | "red" | "persimmon";
  squiggle?: boolean;
  underline?: boolean;
  brackets?: boolean;
  children: React.ReactNode;
};

const COLORS: Record<HighlightProps["color"], string> = {
  purple:    "#7B5BFF",
  mustard:   "#D4A02C",
  green:     "#10B981",
  orange:    "#F97316",
  red:       "#DC2626",
  persimmon: "#D85F3B",
};

function Highlight({ color, squiggle, underline, brackets, children }: HighlightProps) {
  const hex = COLORS[color];

  if (squiggle) {
    return (
      <span
        style={{
          color: hex,
          textDecoration: `underline wavy ${hex}`,
          textUnderlineOffset: "0.35em",
          textDecorationThickness: "2px",
        }}
      >
        {children}
      </span>
    );
  }

  if (underline) {
    return (
      <span
        style={{
          color: hex,
          textDecoration: `underline ${hex}`,
          textDecorationThickness: "3px",
          textUnderlineOffset: "0.2em",
          fontWeight: 600,
        }}
      >
        {children}
      </span>
    );
  }

  if (brackets) {
    return (
      <span style={{ color: hex, fontWeight: 600 }}>
        [{children}]
      </span>
    );
  }

  // default: solid colored bold inline
  return (
    <span style={{ color: hex, fontWeight: 600 }}>
      {children}
    </span>
  );
}
