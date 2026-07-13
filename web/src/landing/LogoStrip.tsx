import industrialDefender from "./assets/logos/industrial-defender.png";
import networkIntelligence from "./assets/logos/network-intelligence.png";
import aucctus from "./assets/logos/aucctus.png";
import enigmaVault from "./assets/logos/enigma-vault.png";
import jaza from "./assets/logos/jaza.png";
import korr from "./assets/logos/korr.png";
import luminous from "./assets/logos/luminous.png";

const LOGOS = [
  { src: industrialDefender, alt: "Industrial Defender" },
  { src: networkIntelligence, alt: "Network Intelligence" },
  { src: aucctus, alt: "aucctus" },
  { src: enigmaVault, alt: "Enigma Vault" },
  { src: jaza, alt: "Jaza" },
  { src: korr, alt: "korr" },
  { src: luminous, alt: "LUMINOUS" },
];

export function LogoStrip() {
  return (
    <section className="max-w-7xl mx-auto px-6 pt-12 pb-20">
      <p
        className="landing-mono text-center mb-8"
        style={{ color: "var(--landing-muted)" }}
      >
        The Full Stack Security OS Loved By Teams Who Ship Faster.
      </p>
      <div className="flex flex-wrap items-center justify-center gap-x-12 gap-y-6 opacity-80">
        {LOGOS.map((logo) => (
          <img
            key={logo.alt}
            src={logo.src}
            alt={logo.alt}
            className="h-8 md:h-10 w-auto grayscale-[20%]"
          />
        ))}
      </div>
    </section>
  );
}
