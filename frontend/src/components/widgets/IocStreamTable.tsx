'use client';

import React, { useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight, ExternalLink, Search } from 'lucide-react';
import { fetchIndicators } from '@/lib/api';
import { useDebounced, usePolledQuery } from '@/lib/hooks';
import { defangIndicator, feedName, formatTimeAgo, threatLabel, typeLabel, fmtNum } from '@/lib/utils';
import { CopyButton } from '@/components/common/CopyButton';
import { SeverityTag } from '@/components/common/SeverityTag';
import { DemoBadge, WidgetStatus } from '@/components/common/WidgetStatus';
import { useLayoutStore } from '@/store/useLayoutStore';
import type { WidgetProps } from './types';

const TYPES = [
  { label: 'All', value: 'all' },
  { label: 'IPv4', value: 'ipv4' },
  { label: 'SHA256', value: 'sha256' },
  { label: 'URL', value: 'url' },
  { label: 'Domain', value: 'domain' },
  { label: 'MD5', value: 'md5' },
  { label: 'CVE', value: 'cve' },
];
const PAGE_SIZES = [25, 50, 100, 200];

/** Server-paginated, filterable live indicator table. */
export function IocStreamTable({ refreshToken, onInvestigate }: WidgetProps) {
  const [search, setSearch] = useState('');
  const [type, setType] = useState('all');
  const [page, setPage] = useState(1);
  const [limit, setLimit] = useState(25);
  const [defang, setDefang] = useState(true);
  const q = useDebounced(search.trim(), 300);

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

  const setFilter = (fn: () => void) => {
    fn();
    setPage(1);
  };

  return (
    <div className="flex flex-col gap-2 h-full min-h-0">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[180px]">
          <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-zinc-500" />
          <input
            value={search}
            onChange={(e) => setFilter(() => setSearch(e.target.value))}
            placeholder="Search value, malware family or tag..."
            aria-label="Search indicators"
            className="w-full pl-9 pr-3 py-1.5 bg-void-deep border border-violet-dim focus:border-violet-neon outline-none text-xs font-mono text-zinc-200 placeholder-zinc-600"
          />
        </div>
        <select
          value={type}
          onChange={(e) => setFilter(() => setType(e.target.value))}
          aria-label="Indicator type"
          className="py-1.5 px-2 bg-void-deep border border-violet-dim text-xs font-mono text-zinc-200 outline-none focus:border-violet-neon"
        >
          {TYPES.map((t) => (
            <option key={t.value} value={t.value}>
              {t.label}
            </option>
          ))}
        </select>
        <label className="flex items-center gap-1.5 text-[11px] font-mono text-zinc-400 select-none cursor-pointer">
          <input type="checkbox" checked={defang} onChange={(e) => setDefang(e.target.checked)} className="accent-violet-neon" />
          Defang
        </label>
        <DemoBadge show={!!data && !isLive} />
      </div>

      <div className="flex-1 min-h-0 overflow-auto border border-violet-dim/60 bg-void-deep">
        {error ? (
          <WidgetStatus kind="error">{error}</WidgetStatus>
        ) : !data && loading ? (
          <WidgetStatus kind="loading">Syncing feed stream...</WidgetStatus>
        ) : rows.length === 0 ? (
          <WidgetStatus kind="empty">No indicators match the current filters.</WidgetStatus>
        ) : (
          <table className="w-full text-left border-collapse">
            <thead className="sticky top-0 z-10 bg-[#0b0916]">
              <tr className="border-b border-violet-dim text-[10px] font-mono uppercase tracking-wider text-zinc-400">
                <th className="py-2 px-3">Indicator</th>
                <th className="py-2 px-3">Type</th>
                <th className="py-2 px-3">Threat / Malware</th>
                <th className="py-2 px-3">Severity</th>
                <th className="py-2 px-3">Source</th>
                <th className="py-2 px-3">Last Seen</th>
                <th className="py-2 px-3 text-right">Triage</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-violet-neon/10 font-mono text-xs">
              {rows.map((ioc) => {
                const shown = defang ? defangIndicator(ioc.value, ioc.type) : ioc.value;
                return (
                  <tr key={ioc.id} className="hover:bg-void-hover transition-colors">
                    <td className="py-1.5 px-3 max-w-[340px]">
                      <div className="flex items-center gap-2 min-w-0">
                        <CopyButton text={shown} title="Copy indicator" className="px-1.5 py-0.5 border-transparent bg-transparent" />
                        <span className="truncate text-zinc-200" title={shown}>
                          {shown}
                        </span>
                      </div>
                    </td>
                    <td className="py-1.5 px-3">
                      <span className="px-1.5 py-0.5 bg-zinc-900 border border-zinc-800 text-[10px] text-zinc-400">{typeLabel(ioc.type)}</span>
                    </td>
                    <td className="py-1.5 px-3">
                      <div className="flex flex-col">
                        <span className="font-semibold text-zinc-100">{ioc.malware_family || '—'}</span>
                        <span className="text-[10px] text-zinc-500">{threatLabel(ioc.threat_type)}</span>
                      </div>
                    </td>
                    <td className="py-1.5 px-3">
                      <SeverityTag severity={ioc.severity} />
                    </td>
                    <td className="py-1.5 px-3 text-[11px] text-zinc-400 whitespace-nowrap">{feedName(ioc.source)}</td>
                    <td className="py-1.5 px-3 text-[11px] text-zinc-500 whitespace-nowrap" title={ioc.last_seen}>
                      {formatTimeAgo(ioc.last_seen)}
                    </td>
                    <td className="py-1.5 px-3 text-right">
                      <button
                        onClick={() => onInvestigate(ioc.value)}
                        className="inline-flex items-center gap-1 px-2 py-1 border border-violet-dim hover:border-violet-neon hover:bg-violet-neon/20 text-telemetry text-[10px] uppercase tracking-wider"
                      >
                        Pivot <ExternalLink className="w-2.5 h-2.5" />
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-zinc-400">
        <span>
          {fmtNum(total)} indicators · page {Math.min(page, pages)} / {fmtNum(pages)}
        </span>
        <div className="flex items-center gap-2">
          <label className="flex items-center gap-1">
            Rows
            <select
              value={limit}
              onChange={(e) => setFilter(() => setLimit(Number(e.target.value)))}
              aria-label="Rows per page"
              className="bg-void-deep border border-violet-dim px-1 py-0.5 text-zinc-200 outline-none"
            >
              {PAGE_SIZES.map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
          </label>
          <button
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            disabled={page <= 1}
            className="inline-flex items-center gap-1 px-2 py-1 border border-violet-dim hover:border-violet-neon disabled:opacity-30"
          >
            <ChevronLeft className="w-3 h-3" /> Previous
          </button>
          <button
            onClick={() => setPage((p) => Math.min(pages, p + 1))}
            disabled={page >= pages}
            className="inline-flex items-center gap-1 px-2 py-1 border border-violet-dim hover:border-violet-neon disabled:opacity-30"
          >
            Next <ChevronRight className="w-3 h-3" />
          </button>
        </div>
      </div>
    </div>
  );
}
