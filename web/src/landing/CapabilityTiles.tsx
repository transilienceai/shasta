const TILES = [
  {
    title: "Cloud Security Posture",
    body: "AWS, Azure, GCP, Entra. Connect in 5 minutes. CSPM + real-time drift.",
  },
  {
    title: "AI Security Posture",
    body: "Bedrock, Azure OpenAI, Vertex, Anthropic. Visibility, controls, AI-BOM.",
  },
  {
    title: "SOC Triage",
    body: "Real-time alerts from cloud and AI, AI-enriched investigation, one inbox.",
  },
  {
    title: "Compliance",
    body: "NIST, ISO, SOC 2, HIPAA mappings. Evidence in one click.",
  },
];

export function CapabilityTiles() {
  return (
    <section id="product" className="max-w-7xl mx-auto px-6 py-20">
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6">
        {TILES.map((tile) => (
          <div
            key={tile.title}
            className="bg-surface rounded-2xl p-6 border border-slate-200"
          >
            <h3
              className="landing-display text-xl mb-3"
              style={{ color: "var(--landing-fg)" }}
            >
              {tile.title}
            </h3>
            <p className="text-sm" style={{ color: "var(--landing-muted)" }}>
              {tile.body}
            </p>
          </div>
        ))}
      </div>
    </section>
  );
}
