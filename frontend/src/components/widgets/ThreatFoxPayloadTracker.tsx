'use client';

import React, { useState } from 'react';
import { Hash, Link2 } from 'lucide-react';
import { fetchIndicators } from '@/lib/api';
import { usePolledQuery } from '@/lib/hooks';
import { cn, defangIndicator, formatTimeAgo, typeLabel, fmtNum } from '@/lib/utils';
import { CopyButton } from '@/components/common/CopyButton';
import { SeverityTag } from '@/components/common/SeverityTag';
import { DemoBadge, WidgetStatus } from '@/components/common/WidgetStatus';
import type { WidgetProps } from './types';

const VIEWS = [
  { id: 'payload_delivery', label: 'Delivery', title: 'Payload delivery domains and URLs', icon: Link2 },
  { id: 'malware_payload', label: 'Hashes', title: 'Malware sample hashes', icon: Hash },
] as const;

/** ThreatFox payload tracker: delivery domains/URLs and malware sample hashes. */
export function ThreatFoxPayloadTracker({ refreshToken, onInvestigate }: WidgetProps) {
  const [view, setView] = useState<(typeof VIEWS)[number]['id']>('payload_delivery');
  const { data, isLive, error, loading } = usePolledQuery(
    (signal) => fetchIndicators({ source: 'threatfox', threat_type: view, limit: 100 }, signal),
    view,
    60_000,
    refreshToken,
  );
  const rows = data?.indicators ?? [];

  return (
    <div className="flex flex-col gap-2 h-full min-h-0">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex" role="tablist">
          {VIEWS.map((v) => (
            <button
              key={v.id}
              role="tab"
              aria-selected={view === v.id}
              onClick={() => setView(v.id)}
              title={v.title}
              className={cn(
                'inline-flex items-center gap-1.5 px-2.5 py-1 font-mono text-[10px] uppercase tracking-wider border-b-2',
                view === v.id ? 'border-violet-neon text-violet-100 font-bold' : 'border-transparent text-zinc-500 hover:text-zinc-300',
              )}
            >
              <v.icon className="w-3.5 h-3.5" /> {v.label}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-2 font-mono text-[11px] text-zinc-500">
          <span>{fmtNum(data?.total ?? 0)} total</span>
          <DemoBadge show={!!data && !isLive} />
        </div>
      </div>

      <div className="flex-1 min-h-0 overflow-auto border border-violet-dim/60 bg-void-deep">
        {error ? (
          <WidgetStatus kind="error">{error}</WidgetStatus>
        ) : !data && loading ? (
          <WidgetStatus kind="loading">Loading ThreatFox payloads...</WidgetStatus>
        ) : rows.length === 0 ? (
          <WidgetStatus kind="empty">No ThreatFox {view.replace('_', ' ')} indicators indexed.</WidgetStatus>
        ) : (
          <table className="w-full text-left font-mono text-xs">
            <thead className="sticky top-0 bg-[#0b0916] text-[10px] uppercase tracking-wider text-zinc-400">
              <tr className="border-b border-violet-dim">
                <th className="py-2 px-3">Indicator</th>
                <th className="py-2 px-3">Malware</th>
                <th className="py-2 px-3">Conf.</th>
                <th className="py-2 px-3">Severity</th>
                <th className="py-2 px-3">Seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-violet-neon/10">
              {rows.map((r) => {
                const shown = defangIndicator(r.value, r.type);
                return (
                  <tr key={r.id} className="hover:bg-void-hover cursor-pointer" onClick={() => onInvestigate(r.value)} title="Open triage dossier">
                    <td className="py-1.5 px-3 max-w-[300px]">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="px-1 border border-zinc-800 text-[9px] text-zinc-500 shrink-0">{typeLabel(r.type)}</span>
                        <span className="truncate text-zinc-200">{shown}</span>
                        <CopyButton text={shown} className="px-1 py-0.5 border-transparent bg-transparent" />
                      </div>
                    </td>
                    <td className="py-1.5 px-3 text-zinc-100 font-semibold whitespace-nowrap">{r.malware_family || '—'}</td>
                    <td className="py-1.5 px-3 text-violet-neon">{r.confidence}%</td>
                    <td className="py-1.5 px-3">
                      <SeverityTag severity={r.severity} showDot={false} />
                    </td>
                    <td className="py-1.5 px-3 text-[11px] text-zinc-500 whitespace-nowrap">{formatTimeAgo(r.last_seen)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
