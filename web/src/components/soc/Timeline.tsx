import type { AlertEvent } from '../../lib/api';
import { Badge } from '../ui/Badge';
import { relativeTime } from '../../scan/scanLabels';

type Tone = "critical" | "high" | "medium" | "low" | "info";

export function Timeline({ events, onSelect }: { events: AlertEvent[]; onSelect: (id: string) => void }) {
  if (events.length === 0) {
    return <div className="text-stone-500 p-8 text-center">No drift events yet. They land here within 60 seconds of occurring in connected clouds.</div>;
  }
  return (
    <ul className="divide-y divide-stone-200">
      {events.map(e => (
        <li key={e.event_id}
            onClick={() => onSelect(e.event_id)}
            className="p-4 hover:bg-stone-50 cursor-pointer">
          <div className="flex items-start gap-3">
            <Badge tone={e.severity as Tone}>{e.severity}</Badge>
            <div className="flex-1 min-w-0">
              <div className="font-medium text-stone-900 truncate">{e.title}</div>
              <div className="text-sm text-stone-600 truncate">
                {e.resource_arn?.split('/').pop()} {e.actor && <>· by <span className="font-mono">{e.actor.split('/').pop()}</span></>}
              </div>
              {e.ai_narrative && (
                <div className="text-sm text-stone-700 mt-1 line-clamp-2">{e.ai_narrative}</div>
              )}
              {!e.ai_narrative && (
                <div className="text-xs text-stone-400 mt-1 italic">AI analysis pending…</div>
              )}
            </div>
            <div className="text-xs text-stone-500 whitespace-nowrap">{relativeTime(e.fired_at)}</div>
            {e.ai_anomaly_class === 'suspicious' && (
              <Badge tone="critical">suspicious</Badge>
            )}
            {e.ai_anomaly_class === 'unusual' && (
              <Badge tone="high">unusual</Badge>
            )}
          </div>
        </li>
      ))}
    </ul>
  );
}
