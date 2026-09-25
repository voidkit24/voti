'use client';

import React from 'react';
import { Clock, Zap } from 'lucide-react';
import type { FeedHealth } from '@/types/contracts';
import { useDashboardData } from '@/lib/dashboardData';
import { cn, feedName, formatTimeAgo, fmtNum } from '@/lib/utils';
import { DemoBadge } from '@/components/common/WidgetStatus';

const DOT: Record<FeedHealth, string> = {
  healthy: 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.6)] animate-pulse',
  degraded: 'bg-amber-400 shadow-[0_0_8px_rgba(251,191,36,0.6)]',
  pending: 'bg-violet-neon animate-ping',
  offline: 'bg-zinc-500',
};

/** Per-feed sync status, indexed counts and ingestion latency. */
export function FeedHealthGrid() {
  const { stats, isLive } = useDashboardData();

  return (
    <div className="flex flex-col gap-2 h-full min-h-0">
      <div className="flex items-center justify-between font-mono text-[11px] text-zinc-500">
        <span>Engine status: <span className="text-zinc-300 uppercase">{stats.status}</span></span>
        <DemoBadge show={!isLive} />
      </div>
      <div className="flex-1 min-h-0 overflow-auto grid grid-cols-[repeat(auto-fill,minmax(170px,1fr))] gap-2 content-start">
        {stats.feeds.map((feed) => (
          <div key={feed.name} className="p-2.5 bg-void-deep border border-violet-dim/70 flex flex-col gap-2 font-mono">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-2">
                <span className={cn('w-2 h-2 rounded-full', DOT[feed.status] ?? DOT.offline)} />
                <span className="text-xs font-bold text-zinc-200">{feedName(feed.name)}</span>
              </span>
              <span
                className={cn(
                  'text-[9px] uppercase tracking-wider',
                  feed.status === 'healthy' ? 'text-emerald-400' : feed.status === 'degraded' ? 'text-amber-400' : 'text-zinc-500',
                )}
              >
                {feed.status}
              </span>
            </div>
            <div className="flex items-end justify-between border-t border-violet-neon/10 pt-1.5">
              <div>
                <span className="block text-[9px] uppercase text-zinc-500">Indexed</span>
                <span className="text-sm font-bold text-zinc-100">{fmtNum(feed.count)}</span>
              </div>
              <div className="text-right">
                <span className="block text-[9px] uppercase text-zinc-500">Sync</span>
                <span className="flex items-center gap-1 text-xs text-telemetry">
                  <Zap className="w-3 h-3 text-violet-neon" />
                  {feed.sync_duration_ms}ms
                </span>
              </div>
            </div>
            <div className="flex items-center gap-1.5 text-[10px] text-zinc-500">
              <Clock className="w-3 h-3" />
              {feed.last_sync ? `Synced ${formatTimeAgo(feed.last_sync)}` : 'Awaiting first sync'}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
