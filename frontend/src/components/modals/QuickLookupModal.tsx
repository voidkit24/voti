'use client';

import React, { useEffect, useRef, useState } from 'react';
import { Search } from 'lucide-react';
import type { TriageVerdict } from '@/types/contracts';
import { ApiError, lookupIoc } from '@/lib/api';
import { TriageDossierCard } from '@/components/widgets/TriageDossierCard';
import { WidgetStatus } from '@/components/common/WidgetStatus';
import { Modal } from './Modal';

interface QuickLookupModalProps {
  isOpen: boolean;
  onClose: () => void;
  /** IOC to triage immediately on open (from a "Pivot" button). */
  initialQuery?: string;
}

/** Cmd+K SOC triage dossier backed by GET /api/v1/lookup. */
export function QuickLookupModal({ isOpen, onClose, initialQuery = '' }: QuickLookupModalProps) {
  const [query, setQuery] = useState('');
  const [result, setResult] = useState<{ verdict: TriageVerdict; isLive: boolean; ms: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const ctrl = useRef<AbortController | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const run = async (ioc: string) => {
    const target = ioc.trim();
    if (!target) return;
    ctrl.current?.abort();
    ctrl.current = new AbortController();
    setLoading(true);
    setError(null);
    const start = performance.now();
    try {
      const r = await lookupIoc(target, ctrl.current.signal);
      setResult({ verdict: r.data, isLive: r.isLive, ms: Math.round(performance.now() - start) });
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      setResult(null);
      setError(err instanceof ApiError ? err.message : 'Lookup failed. Is the engine reachable?');
    } finally {
      setLoading(false);
    }
  };

  // Reset on open; auto-run when opened from a pivot.
  useEffect(() => {
    if (!isOpen) {
      ctrl.current?.abort();
      return;
    }
    setQuery(initialQuery);
    setResult(null);
    setError(null);
    if (initialQuery) run(initialQuery);
    requestAnimationFrame(() => inputRef.current?.focus());
  }, [isOpen, initialQuery]);

  return (
    <Modal isOpen={isOpen} onClose={onClose} title="SOC IOC Triage Dossier">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          run(query);
        }}
        className="flex items-center gap-2 mb-4"
      >
        <div className="relative flex-1">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-telemetry" />
          <input
            ref={inputRef}
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Enter IP, Domain, Hash, URL, or CVE to triage..."
            aria-label="Indicator to triage"
            className="w-full pl-9 pr-3 py-2.5 bg-void border border-violet-dim focus:border-violet-neon outline-none font-mono text-sm text-zinc-100 placeholder-zinc-600"
          />
        </div>
        <button
          type="submit"
          disabled={loading}
          className="px-4 py-2.5 bg-violet-neon hover:bg-violet-deep text-white font-mono text-xs font-bold uppercase tracking-wider disabled:opacity-50"
        >
          {loading ? 'Querying...' : 'Triage'}
        </button>
      </form>

      {error ? (
        <WidgetStatus kind="error">{error}</WidgetStatus>
      ) : result ? (
        <>
          <TriageDossierCard verdict={result.verdict} isLive={result.isLive} />
          <p className="mt-2 text-right font-mono text-[10px] text-zinc-600">
            {result.isLive ? 'Live engine' : 'Demo dataset'} · round trip {result.ms} ms
          </p>
        </>
      ) : (
        <div className="py-10 text-center font-mono text-xs text-zinc-500">
          {loading ? 'Correlating across feeds...' : 'Defanged input is accepted, e.g. hxxps://evil[.]com or 192[.]0[.]2[.]15'}
        </div>
      )}
    </Modal>
  );
}
