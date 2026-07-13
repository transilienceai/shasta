import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api } from '../lib/api';
import type { AlertEvent } from '../lib/api';
import { Timeline } from '../components/soc/Timeline';
import { FilterChips } from '../components/soc/FilterChips';
import type { Filters } from '../components/soc/FilterChips';
import { DetailPane } from '../components/soc/DetailPane';

export default function Soc() {
  const [searchParams] = useSearchParams();
  const initialSource = searchParams.get('source');
  // When arriving via a source deep-link (e.g. /soc?source=workspace-gemini-audit
  // from the /ai tile), don't pre-filter severity — the whole point of the
  // drill-through is to see everything for that source. Otherwise fall back
  // to the analyst default of only critical + high.
  const [filters,  setFilters]  = useState<Filters>({
    severity: initialSource ? [] : ['critical', 'high'],
    source:   initialSource ? [initialSource] : [],
  });
  const [events,   setEvents]   = useState<AlertEvent[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [loading,  setLoading]  = useState(true);

  useEffect(() => {
    setLoading(true);
    // No hardcoded `kind` — the backend defaults to the full allowed set
    // (alert / drift / vertex_audit / workspace_gemini_audit), which is
    // what we want when a source or severity is the actual filter.
    api.listEvents({
      severity: filters.severity.length ? filters.severity.join(',') : undefined,
      source:   filters.source.length   ? filters.source.join(',')   : undefined,
      limit:    50,
    })
      .then(r => setEvents(r.events))
      .finally(() => setLoading(false));
  }, [filters]);

  return (
    <div className="flex h-full">
      <div className="flex-1 flex flex-col">
        <header className="p-4 border-b border-stone-200">
          <h1 className="text-xl font-medium text-stone-900">SOC</h1>
          <p className="text-sm text-stone-500">Live drift + alert feed from your connected clouds. AI-enriched.</p>
        </header>
        <FilterChips value={filters} onChange={setFilters} />
        <div className="flex-1 overflow-y-auto">
          {loading
            ? <div className="p-8 text-stone-500 text-center">Loading…</div>
            : <Timeline events={events} onSelect={setSelected} />}
        </div>
      </div>
      {selected && <DetailPane eventId={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}
