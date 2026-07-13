// web/src/chat/ChatCenter.tsx
import { MessageStream } from "./MessageStream";
import { Composer } from "./Composer";
import type { ChatState } from "./state";
import type { VoiceState } from "./voiceClient";

/** Persimmon breathing-dot keyframes injected once into the document. */
const BREATHING_STYLE = `
@keyframes ciso-breath {
  0%, 100% { box-shadow: 0 0 0 0px rgba(216,95,59,0.18); }
  50%       { box-shadow: 0 0 0 6px rgba(216,95,59,0.18); }
}
`;

let styleInjected = false;
function ensureBreathStyle() {
  if (styleInjected) return;
  const el = document.createElement("style");
  el.textContent = BREATHING_STYLE;
  document.head.appendChild(el);
  styleInjected = true;
}

export function ChatCenter({
  state,
  onSend,
  voiceState,
  onToggleVoice,
  syncWarning,
}: {
  state: ChatState;
  onSend: (t: string) => void;
  voiceState: VoiceState;
  onToggleVoice: () => void;
  syncWarning: boolean;
}) {
  if (voiceState === "on") ensureBreathStyle();

  return (
    <div style={{ flex: 1, display: "flex", flexDirection: "column",
                  background: "transparent" }}>
      {/* Header */}
      <div style={{ padding: "14px 32px", borderBottom: "1px solid var(--border)",
                    fontFamily: "Georgia, serif", fontSize: 18,
                    color: "var(--fg)", display: "flex", alignItems: "center",
                    gap: 10 }}>
        {state.title}
        {voiceState === "on" && (
          <span
            aria-label="Voice active"
            style={{
              display:        "inline-block",
              width:          10,
              height:         10,
              borderRadius:   "50%",
              background:     "var(--accent)",
              animation:      "ciso-breath 1.6s ease-in-out infinite",
              flexShrink:     0,
            }}
          />
        )}
      </div>

      {/* Sync-warning banner */}
      {syncWarning && (
        <div style={{
          background:   "var(--surface-2)",
          borderBottom: "1px solid var(--border)",
          padding:      "8px 32px",
          fontSize:     13,
          color:        "var(--warning-fg)",
        }}>
          Transcript out of sync — refresh to recover.
        </div>
      )}

      <MessageStream messages={state.messages} conversationId={state.conversationId} />
      <Composer
        onSend={onSend}
        disabled={state.streaming}
        voiceState={voiceState}
        onToggleVoice={onToggleVoice}
      />
    </div>
  );
}
