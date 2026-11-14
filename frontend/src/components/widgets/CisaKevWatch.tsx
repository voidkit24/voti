'use client';

import React, { useMemo, useState } from 'react';
import { Calendar, ExternalLink, Flame, Search } from 'lucide-react';
import { useDashboardData } from '@/lib/dashboardData';
import { useDebounced } from '@/lib/hooks';
import { cn } from '@/lib/utils';
import { daysUntil, fmtNum } from '@/lib/utils';
import { DemoBadge, WidgetStatus } from '@/components/common/WidgetStatus';
import type { WidgetProps } from './types';

const RENDER_CAP = 150;

/** CISA KEV exploitation watch: newest additions first, ransomware flagged. */
export function CisaKevWatch({ onInvestigate }: WidgetProps) {
  const { cves, cvesLoading, isLive } = useDashboardData();
  const [search, setSearch] = useState('');
  const [ransomwareOnly, setRansomwareOnly] = useState(false);
  const q = useDebounced(search.trim().toLowerCase(), 150);

  const filtered = useMemo(
    () =>
      cves.filter(
        (c) =>
          (!ransomwareOnly || c.known_ransomware_campaign_use.toLowerCase() === 'known') &&
          (!q || [c.cve_id, c.vendor, c.product, c.vulnerability_name].some((v) => v.toLowerCase().includes(q))),
      ),
    [cves, q, ransomwareOnly],
  );

  return (
    <div className="flex flex-col gap-2 h-full min-h-0">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[160px]">
          <Search className="w-3 h-3 absolute left-2.5 top-1/2 -translate-y-1/2 text-zinc-500" />
          <input
            data-search
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search  [/]"
            aria-label="Search KEV"
            className="w-full h-7 pl-7 pr-2 bg-void-deep border border-violet-dim focus:border-violet-neon outline-none text-[11px] font-mono text-zinc-200"
          />
        </div>
        <button
          type="button"
          onClick={() => setRansomwareOnly((r) => !r)}
          aria-pressed={ransomwareOnly}
          title={ransomwareOnly ? 'Showing ransomware-linked only' : 'Show ransomware-linked only'}
          className={cn(
            'h-7 w-7 inline-flex items-center justify-center border',
            ransomwareOnly ? 'border-red-500/70 bg-red-950/40 text-red-400' : 'border-violet-dim/70 text-zinc-500 hover:text-red-400',
          )}
        >
          <Flame className="w-3.5 h-3.5" />
        </button>
        <span className="font-mono text-[11px] text-zinc-500" title="Matching CVEs">{fmtNum(filtered.length)}</span>
        <DemoBadge show={!isLive} />
      </div>

      <div className="flex-1 min-h-0 overflow-auto space-y-2 pr-1">
        {cvesLoading ? (
          <WidgetStatus kind="loading">Syncing CISA KEV catalog...</WidgetStatus>
        ) : filtered.length === 0 ? (
          <WidgetStatus kind="empty">No matching exploited vulnerabilities.</WidgetStatus>
        ) : (
          filtered.slice(0, RENDER_CAP).map((item) => {
            const ransomware = item.known_ransomware_campaign_use.toLowerCase() === 'known';
            const days = daysUntil(item.due_date);
            return (
              <article key={item.cve_id} className="p-3 bg-void-deep border border-violet-dim/70 hover:border-violet-neon/50 transition-colors flex flex-col gap-1.5">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2 flex-wrap min-w-0">
                    <button onClick={() => onInvestigate(item.cve_id)} className="font-mono text-xs font-bold text-telemetry hover:text-zinc-100" title="Triage this CVE">
                      {item.cve_id}
                    </button>
                    <span className="px-1.5 bg-zinc-900 border border-zinc-800 text-[10px] font-mono text-zinc-400 truncate">
                      {item.vendor} {'//'} {item.product}
                    </span>
                  </div>
                  {ransomware && (
                    <span className="shrink-0 inline-flex items-center gap-1 px-2 py-0.5 bg-red-950/80 border border-red-500/60 text-red-400 font-mono text-[9px] font-bold uppercase tracking-wider shadow-[0_0_8px_rgba(239,68,68,0.3)]">
                      <Flame className="w-2.5 h-2.5" /> Ransomware
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-zinc-300 font-semibold">{item.vulnerability_name}</p>
                <p className="text-[11px] text-zinc-400 line-clamp-2 leading-relaxed">{item.short_description}</p>
                <div className="flex items-center justify-between text-[10px] font-mono text-zinc-500 border-t border-violet-neon/10 pt-1.5">
                  <span className="flex items-center gap-1.5">
                    <Calendar className="w-3 h-3 text-violet-neon" />
                    Added {item.date_added} · Due <span className="text-zinc-300">{item.due_date}</span>
                    {days >= 0 ? <span className="text-amber-300">({days}d left)</span> : <span className="text-zinc-600">(past due)</span>}
                  </span>
                  <a
                    href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(item.cve_id)}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-zinc-400 hover:text-telemetry"
                  >
                    NVD <ExternalLink className="w-2.5 h-2.5" />
                  </a>
                </div>
              </article>
            );
          })
        )}
        {filtered.length > RENDER_CAP && (
          <p className="text-center font-mono text-[10px] text-zinc-600 py-2">
            Showing newest {RENDER_CAP} of {fmtNum(filtered.length)}; refine the search to narrow down.
          </p>
        )}
      </div>
    </div>
  );
}
