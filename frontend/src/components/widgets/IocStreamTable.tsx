'use client';

import React, { useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight, Search, ShieldCheck, ShieldOff } from 'lucide-react';
import type { IndicatorType } from '@/types/contracts';
import { fetchIndicators } from '@/lib/api';
import { useDebounced, usePolledQuery } from '@/lib/hooks';
import { dialogOpen, isTyping } from '@/lib/shortcuts';
import { cn, defangIndicator, feedName, fmtNum, formatTimeAgo, threatLabel, typeLabel } from '@/lib/utils';
import { CopyButton } from '@/components/common/CopyButton';
import { SeverityTag } from '@/components/common/SeverityTag';
import { TypeIcon } from '@/components/common/TypeIcon';
import { DemoBadge, WidgetStatus } from '@/components/common/WidgetStatus';
import { useLayoutStore } from '@/store/useLayoutStore';
import type { WidgetProps } from './types';

const TYPES: ('all' | IndicatorType)[] = ['all', 'ipv4', 'domain', 'url', 'sha256', 'md5', 'cve'];
const PAGE_SIZES = [25, 50, 100, 200];

/** Server-paginated, filterable live indicator table. */
export function IocStreamTable({ refreshToken, onInvestigate }: WidgetProps) {
  const [search, setSearch] = useState('');
  const [type, setType] = useState<'all' | IndicatorType>('all');
  const [page, setPage] = useState(1);
  const [limit, setLimit] = useState(25);
  const [defang, setDefang] = useState(true);
  const q = useDebounced(search.trim(), 300);
  const focused = useLayoutStore((s) => s.focusedWidget === 'ioc_stream');

  // Other widgets (e.g. the malware breakdown) can push a search here.
  const pushed = useLayoutStore((s) => s.firehoseQuery);
  useEffect(() => {
    if (!pushed) return;
    setSearch(pushed.q);
    setType('all');
    setPage(1);
  }, [pushed]);

  const key = JSON.stringify({ q, type, page, limit });
  const { data, isLive, error, loading } = usePolledQuery(
    (signal) => fetchIndicators({ page, limit, type, search: q }, signal),
    key,
    30_000,
    refreshToken,
  );
  const total = data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / limit));
  const rows = data?.indicators ?? [];

  // ←/→ page through results while this tile has keyboard focus.
  useEffect(() => {
    if (!focused) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.shiftKey || e.altKey || e.metaKey || e.ctrlKey || isTyping(e) || dialogOpen()) return;
      if (e.key === 'ArrowRight') setPage((p) => Math.min(pages, p + 1));
      else if (e.key === 'ArrowLeft') setPage((p) => Math.max(1, p - 1));
      else return;
      e.preventDefault();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [focused, pages]);

  const setFilter = (fn: () => void) => {
    fn();
    setPage(1);
  };
  const iconBtn = 'h-7 w-7 inline-flex items-center justify-center border border-violet-dim/70 text-zinc-400 hover:text-telemetry hover:border-violet-neon disabled:opacity-30';

  return (
    <div className="flex flex-col gap-2 h-full min-h-0">
      <div className="flex items-center gap-1.5">
        <div className="relative flex-1 min-w-[140px]">
          <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-zinc-500" />
          <input
            data-search
            value={search}
            onChange={(e) => setFilter(() => setSearch(e.target.value))}
            placeholder="Search  [/]"
            aria-label="Search indicators by value, malware family or tag"
            className="w-full h-7 pl-8 pr-2 bg-void-deep border border-violet-dim/70 focus:border-violet-neon outline-none text-xs font-mono text-zinc-200 placeholder-zinc-600"
          />
        </div>
        <div className="flex" role="radiogroup" aria-label="Indicator type">
          {TYPES.map((t) => (
            <button
              key={t}
              type="button"
              role="radio"
              aria-checked={type === t}
              title={t === 'all' ? 'All types' : typeLabel(t)}
              onClick={() => setFilter(() => setType(t))}
              className={cn(
                'h-7 min-w-7 px-1.5 inline-flex items-center justify-center border -ml-px first:ml-0 font-mono text-[10px]',
                type === t ? 'border-violet-neon bg-violet-neon/15 text-violet-100 z-10' : 'border-violet-dim/70 text-zinc-500 hover:text-zinc-200',
              )}
            >
              {t === 'all' ? 'ALL' : <TypeIcon type={t} className="w-3.5 h-3.5" />}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={() => setDefang((d) => !d)}
          aria-pressed={defang}
          title={defang ? 'Defanged (click to show raw)' : 'Raw values (click to defang)'}
          className={cn(iconBtn, defang && 'text-emerald-400 border-emerald-500/40')}
        >
          {defang ? <ShieldCheck className="w-3.5 h-3.5" /> : <ShieldOff className="w-3.5 h-3.5" />}
        </button>
        <DemoBadge show={!!data && !isLive} />
      </div>

      <div className="flex-1 min-h-0 overflow-auto border border-violet-dim/50 bg-void-deep">
        {error ? (
          <WidgetStatus kind="error">{error}</WidgetStatus>
        ) : !data && loading ? (
          <WidgetStatus kind="loading">Loading indicators…</WidgetStatus>
        ) : rows.length === 0 ? (
          <WidgetStatus kind="empty">Nothing matches these filters.</WidgetStatus>
        ) : (
          <table className="w-full text-left border-collapse">
            <thead className="sticky top-0 z-10 bg-[#0b0916]">
              <tr className="border-b border-violet-dim text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                <th className="py-1.5 px-2 font-medium">Indicator</th>
                <th className="py-1.5 px-2 font-medium">Malware</th>
                <th className="py-1.5 px-2 font-medium">Sev</th>
                <th className="py-1.5 px-2 font-medium hidden md:table-cell">Feed</th>
                <th className="py-1.5 px-2 font-medium text-right">Seen</th>
                <th className="w-14" aria-label="Actions" />
              </tr>
            </thead>
            <tbody className="divide-y divide-violet-neon/10 font-mono text-xs">
              {rows.map((ioc) => {
                const shown = defang ? defangIndicator(ioc.value, ioc.type) : ioc.value;
                return (
                  <tr key={ioc.id} className="group/row hover:bg-void-hover focus-within:bg-void-hover">
                    <td className="py-1.5 px-2 max-w-[360px]">
                      <div className="flex items-center gap-2 min-w-0">
                        <TypeIcon type={ioc.type} />
                        <span className="truncate text-zinc-200" title={shown}>
                          {shown}
                        </span>
                      </div>
                    </td>
                    <td className="py-1.5 px-2 whitespace-nowrap" title={threatLabel(ioc.threat_type)}>
                      <span className="text-zinc-100">{ioc.malware_family || <span className="text-zinc-600">—</span>}</span>
                    </td>
                    <td className="py-1.5 px-2">
                      <SeverityTag severity={ioc.severity} compact />
                    </td>
                    <td className="py-1.5 px-2 text-[11px] text-zinc-500 whitespace-nowrap hidden md:table-cell">{feedName(ioc.source)}</td>
                    <td className="py-1.5 px-2 text-[11px] text-zinc-500 whitespace-nowrap text-right" title={ioc.last_seen}>
                      {formatTimeAgo(ioc.last_seen).replace(' ago', '')}
                    </td>
                    <td className="py-1 px-1 text-right whitespace-nowrap">
                      <span className="inline-flex opacity-0 group-hover/row:opacity-100 group-focus-within/row:opacity-100 transition-opacity">
                        <CopyButton text={shown} title="Copy" className="px-1.5 py-1 border-transparent bg-transparent" />
                        <button
                          type="button"
                          onClick={() => onInvestigate(ioc.value)}
                          title="Triage"
                          aria-label={`Triage ${ioc.value}`}
                          className="px-1.5 py-1 text-telemetry hover:text-zinc-100"
                        >
                          <Search className="w-3.5 h-3.5" />
                        </button>
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      <div className="flex items-center justify-between gap-2 font-mono text-[11px] text-zinc-500">
        <span title={`${fmtNum(total)} indicators match`}>{fmtNum(total)}</span>
        <div className="flex items-center gap-1">
          <select
            value={limit}
            onChange={(e) => setFilter(() => setLimit(Number(e.target.value)))}
            aria-label="Rows per page"
            title="Rows per page"
            className="h-7 bg-void-deep border border-violet-dim/70 px-1 text-zinc-300 outline-none"
          >
            {PAGE_SIZES.map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
          <button type="button" onClick={() => setPage((p) => Math.max(1, p - 1))} disabled={page <= 1} className={iconBtn} title="Previous page [←]" aria-label="Previous page">
            <ChevronLeft className="w-3.5 h-3.5" />
          </button>
          <span className="px-1 tabular-nums">
            {Math.min(page, pages)}/{fmtNum(pages)}
          </span>
          <button type="button" onClick={() => setPage((p) => Math.min(pages, p + 1))} disabled={page >= pages} className={iconBtn} title="Next page [→]" aria-label="Next page">
            <ChevronRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </div>
  );
}
