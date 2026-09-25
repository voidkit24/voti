'use client';

import React from 'react';
import { RefreshCw, ShieldAlert } from 'lucide-react';
import { useDashboardData } from '@/lib/dashboardData';
import { useMounted } from '@/lib/hooks';
import { formatTimeAgo, formatUptime, fmtNum } from '@/lib/utils';
import { TelemetryBadge } from '@/components/common/TelemetryBadge';

/** Top telemetry bar: brand, engine status and live engine metrics. */
export function Header() {
  const { stats, isLive, statsLoading, refreshStats, refreshCves } = useDashboardData();
  // Relative times depend on the clock; render them only after hydration.
  const mounted = useMounted();
  const healthy = stats.feeds.filter((f) => f.status === 'healthy').length;
  const lastSync = stats.feeds
    .map((f) => f.last_sync)
    .filter((s): s is string => !!s)
    .sort()
    .at(-1);
  const engineLabel = !isLive ? 'DEMO MODE (OFFLINE)' : stats.status === 'operational' ? 'ENGINE ONLINE' : `ENGINE ${stats.status.toUpperCase()}`;

  return (
    <header className="border-b border-violet-dim bg-void-deep/95 backdrop-blur-md">
      <div className="max-w-[1920px] mx-auto px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 bg-violet-neon/15 border border-violet-neon flex items-center justify-center text-telemetry shadow-[0_0_15px_rgba(168,85,247,0.35)]">
            <ShieldAlert className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="font-mono text-sm sm:text-base font-black tracking-widest text-zinc-100 uppercase">
                VOTI <span className="text-violet-neon">{'//'}</span> VOID THREAT INTELLIGENCE
              </h1>
              <span className="font-mono text-[10px] text-violet-neon px-1.5 border border-violet-neon/40 tracking-widest">v0.1.0-alpha</span>
            </div>
            <p className="font-mono text-[10px] text-zinc-500 tracking-wider uppercase">SOC operations & rapid IOC triage</p>
          </div>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <TelemetryBadge
            label="Engine Status"
            value={engineLabel}
            statusDot={!isLive ? 'warning' : stats.status === 'operational' ? 'healthy' : 'warning'}
          />
          <TelemetryBadge label="Memory Footprint" value={stats.memory_allocated_mb.toFixed(1)} unit="MB" />
          <TelemetryBadge label="Indexed" value={fmtNum(stats.total_indicators_indexed)} unit="IOCs" />
          <TelemetryBadge label="KEV" value={fmtNum(stats.total_cves_indexed)} unit="CVEs" />
          <TelemetryBadge label="Feeds / Goroutines" value={`${healthy}/${stats.feeds.length} ACTIVE`} unit={`· ${stats.goroutines_active} gr`} />
          <TelemetryBadge label="Last Synchronized" value={mounted ? formatTimeAgo(lastSync, 'pending') : '—'} unit={mounted && isLive ? `· up ${formatUptime(stats.uptime_seconds)}` : undefined} />
          <button
            onClick={() => {
              refreshStats();
              refreshCves();
            }}
            disabled={statsLoading}
            className="p-2 bg-void-surface border border-violet-dim hover:border-violet-neon/60 disabled:opacity-50"
            title="Refresh telemetry"
            aria-label="Refresh telemetry"
          >
            <RefreshCw className={`w-4 h-4 text-telemetry ${statsLoading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>
    </header>
  );
}
