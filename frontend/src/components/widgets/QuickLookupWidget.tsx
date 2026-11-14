'use client';

import React, { useRef, useState } from 'react';
import { ArrowRight, Loader2, Search, Sparkles } from 'lucide-react';
import type { TriageVerdict } from '@/types/contracts';
import { lookupIoc } from '@/lib/api';
import { WidgetStatus } from '@/components/common/WidgetStatus';
import { TriageDossierCard } from './TriageDossierCard';

const EXAMPLES = ['192.0.2.15', 'CVE-2021-44228', 'hxxps://cdn30[.]malware-delivery[.]example/bins/mozi.m'];

/** Embedded triage search bar with an inline compact dossier. */
export function QuickLookupWidget() {
  const [query, setQuery] = useState('');
  const [result, setResult] = useState<{ verdict: TriageVerdict; isLive: boolean } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const ctrl = useRef<AbortController | null>(null);

  const run = async (ioc: string) => {
    const target = ioc.trim();
    if (!target) return;
    ctrl.current?.abort();
    ctrl.current = new AbortController();
    setLoading(true);
    setError(null);
    try {
      const r = await lookupIoc(target, ctrl.current.signal);
      setResult({ verdict: r.data, isLive: r.isLive });
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      setResult(null);
      setError(err instanceof Error ? err.message : 'Lookup failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex flex-col gap-3 h-full">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          run(query);
        }}
        className="flex gap-2"
      >
        <div className="relative flex-1">
          <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-telemetry" />
          <input
            data-search
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="IP, domain, URL, hash or CVE  [/]"
            aria-label="Indicator to triage"
            className="w-full h-8 pl-9 pr-3 bg-void border border-violet-dim focus:border-violet-neon outline-none font-mono text-xs text-zinc-100 placeholder-zinc-600"
          />
        </div>
        <button
          type="submit"
          disabled={loading}
          aria-label="Triage"
          title="Triage [Enter]"
          className="h-8 w-9 inline-flex items-center justify-center bg-violet-neon hover:bg-violet-deep text-white disabled:opacity-50"
        >
          {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <ArrowRight className="w-4 h-4" />}
        </button>
      </form>

      <div className="flex-1 overflow-auto pr-1">
        {error ? (
          <WidgetStatus kind="error">{error}</WidgetStatus>
        ) : result ? (
          <TriageDossierCard verdict={result.verdict} isLive={result.isLive} compact />
        ) : (
          <div className="py-3 font-mono text-[11px] text-zinc-500">
            <div className="flex flex-wrap items-center gap-1.5">
              <Sparkles className="w-3.5 h-3.5 text-violet-neon/70" aria-label="Examples" />
              {EXAMPLES.map((ex) => (
                <button
                  key={ex}
                  onClick={() => {
                    setQuery(ex);
                    run(ex);
                  }}
                  className="px-2 py-1 border border-violet-dim hover:border-violet-neon text-telemetry"
                >
                  {ex}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
