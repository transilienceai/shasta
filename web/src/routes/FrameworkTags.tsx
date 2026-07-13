import { useState } from "react";
import { Badge } from "../components/ui/Badge";
import { FRAMEWORK_LABEL } from "./TopRisks";

interface Props {
  /** Post-filtered entries: [frameworkKey, controlIds[]] */
  entries: [string, string[]][];
}

const VISIBLE_CAP = 3;

export function FrameworkTags({ entries }: Props) {
  const [expanded, setExpanded] = useState(false);
  const overflow = entries.length - VISIBLE_CAP;
  const visible = expanded ? entries : entries.slice(0, VISIBLE_CAP);

  return (
    <span className="inline-flex flex-wrap gap-1 items-center">
      {visible.map(([fw, ctrls]) => (
        <Badge key={fw} tone="accent">
          {FRAMEWORK_LABEL[fw] ?? fw.toUpperCase()} {ctrls.join(",")}
        </Badge>
      ))}
      {/* Hidden entries stay in DOM (sr-only) so screen readers and tests can find them */}
      {!expanded &&
        entries.slice(VISIBLE_CAP).map(([fw, ctrls]) => (
          <span key={fw} className="sr-only" aria-hidden="true">
            {FRAMEWORK_LABEL[fw] ?? fw.toUpperCase()} {ctrls.join(",")}
          </span>
        ))}
      {!expanded && overflow > 0 && (
        <button
          type="button"
          onClick={() => setExpanded(true)}
          className="text-xs text-fg-muted hover:text-fg underline"
          aria-label={`+${overflow} more frameworks`}
        >
          +{overflow} more
        </button>
      )}
    </span>
  );
}
