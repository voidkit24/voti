'use client';

import React, { useMemo, useState } from 'react';
import { Flame, Timer } from 'lucide-react';
import { useDashboardData } from '@/lib/dashboardData';
import { cn, daysUntil } from '@/lib/utils';
import { DemoBadge, WidgetStatus } from '@/components/common/WidgetStatus';
import type { WidgetProps } from './types';

/** How far back "recently overdue" reaches. */
const OVERDUE_WINDOW_DAYS = 30;

/** Federal remediation deadlines: upcoming first, then recently missed. */
export function KevDueDateCountdown({ onInvestigate }: WidgetProps) {
  const { cves, cvesLoading, isLive } = useDashboardData();
  const [view, setView] = useState<'upcoming' | 'overdue'>('upcoming');

  const { upcoming, overdue } = useMemo(() => {
    const withDays = cves.map((c) => ({ c, days: daysUntil(c.due_date) })).filter((x) => Number.isFinite(x.days));
    return {
      upcoming: withDays.filter((x) => x.days >= 0).sort((a, b) => a.days - b.days),
      overdue: withDays.filter((x) => x.days < 0 && x.days >= -OVERDUE_WINDOW_DAYS).sort((a, b) => b.days - a.days),
    };
  }, [cves]);
  const rows = view === 'upcoming' ? upcoming : overdue;

  return (
    <div className="flex flex-col gap-2 h-full min-h-0">
      <div className="flex items-center justify-between gap-2">
        <div className="flex font-mono text-[10px] uppercase tracking-wider">
          {(['upcoming', 'overdue'] as const).map((v) => (
            <button
              key={v}
              onClick={() => setView(v)}
              className={cn(
                'px-2.5 py-1.5 border-b-2',
                view === v ? 'border-violet-neon text-violet-100 font-bold' : 'border-transparent text-zinc-500 hover:text-zinc-300',
              )}
            >
              {v === 'upcoming' ? `Due soon (${upcoming.length})` : `Overdue ≤${OVERDUE_WINDOW_DAYS}d (${overdue.length})`}
            </button>
          ))}
        </div>
        <DemoBadge show={!isLive} />
      </div>
      <div className="flex-1 min-h-0 overflow-auto space-y-1 pr-1">
        {cvesLoading ? (
          <WidgetStatus kind="loading">Loading deadlines...</WidgetStatus>
        ) : rows.length === 0 ? (
          <WidgetStatus kind="empty">
            {view === 'upcoming' ? 'No open KEV remediation deadlines.' : `Nothing went overdue in the last ${OVERDUE_WINDOW_DAYS} days.`}
          </WidgetStatus>
        ) : (
          rows.map(({ c, days }) => {
            const urgent = days >= 0 && days <= 7;
            return (
              <button
                key={c.cve_id}
                onClick={() => onInvestigate(c.cve_id)}
                className="w-full flex items-center gap-3 p-2 bg-void-deep border border-violet-dim/60 hover:border-violet-neon/60 text-left font-mono"
              >
                <div
                  className={cn(
                    'w-14 shrink-0 text-center py-1 border',
                    days < 0 ? 'border-zinc-700 text-zinc-500' : urgent ? 'border-red-500/70 text-red-400 bg-red-950/30' : 'border-amber-500/50 text-amber-300',
                  )}
                >
                  <div className="text-base font-black leading-none">{Math.abs(days)}</div>
                  <div className="text-[8px] uppercase tracking-wider">{days < 0 ? 'days ago' : 'days left'}</div>
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 text-xs">
                    <span className="font-bold text-telemetry">{c.cve_id}</span>
                    {c.known_ransomware_campaign_use.toLowerCase() === 'known' && <Flame className="w-3 h-3 text-red-400" aria-label="Ransomware" />}
                  </div>
                  <div className="text-[10px] text-zinc-400 truncate">
                    {c.vendor} {c.product}
                  </div>
                </div>
                <div className="shrink-0 text-[10px] text-zinc-500 flex items-center gap-1">
                  <Timer className="w-3 h-3" />
                  {c.due_date}
                </div>
              </button>
            );
          })
        )}
      </div>
    </div>
  );
}
