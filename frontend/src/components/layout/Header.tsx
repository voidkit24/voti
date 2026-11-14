'use client';

import React from 'react';
import { Clock, Database, MemoryStick, Rss, ShieldAlert } from 'lucide-react';
import { useDashboardData } from '@/lib/dashboardData';
import { useMounted } from '@/lib/hooks';
import { fmtCompact, fmtNum, formatTimeAgo, formatUptime } from '@/lib/utils';
import { TelemetryBadge } from '@/components/common/TelemetryBadge';
import { Navigation, PresetSwitcher } from './Navigation';

interface HeaderProps {
  onOpenLookup: () => void;
  onOpenConfig: () => void;
  onOpenCatalog: () => void;
  onOpenShortcuts: () => void;
}

/** Single slim top bar: brand, presets, engine telemetry and actions. */
export function Header(props: HeaderProps) {
  const { stats, isLive, statsLoading, refreshStats, refreshCves } = useDashboardData();
  // Relative times depend on the clock; render them only after hydration.
  const mounted = useMounted();
  const healthy = stats.feeds.filter((f) => f.status === 'healthy').length;
  const lastSync = stats.feeds
    .map((f) => f.last_sync)
    .filter((s): s is string => !!s)
    .sort()
    .at(-1);
  const online = isLive && stats.status === 'operational';
  const statusText = !isLive ? 'Demo mode: engine offline' : `Engine ${stats.status}`;

  return (
    <header className="sticky top-0 z-40 border-b border-violet-dim bg-void-deep/95 backdrop-blur-md">
      <div className="max-w-[1920px] mx-auto px-3 h-12 flex items-center gap-3">
        <div className="flex items-center gap-2 shrink-0" title="VOTI // Void Threat Intelligence · v0.1.0-alpha">
          <span className="relative w-7 h-7 border border-violet-neon bg-void flex items-center justify-center font-mono font-black text-telemetry shadow-[0_0_12px_rgba(168,85,247,0.35)]">
            V
          </span>
          <span className="hidden sm:inline font-mono text-sm font-black tracking-[0.25em] text-zinc-100">VOTI</span>
          <span
            data-tip={statusText}
            tabIndex={0}
            aria-label={statusText}
            className={`ml-1 w-2 h-2 rounded-full outline-none ${online ? 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.8)]' : 'bg-amber-400 shadow-[0_0_8px_rgba(251,191,36,0.8)] animate-pulse'}`}
          />
        </div>

        <span className="w-px h-6 bg-violet-dim" />
        <PresetSwitcher />

        <div className="flex-1 flex items-center justify-end gap-0.5 min-w-0">
          <TelemetryBadge icon={Database} value={fmtCompact(stats.total_indicators_indexed)} label={`${fmtNum(stats.total_indicators_indexed)} indicators indexed`} className="hidden md:inline-flex" />
          <TelemetryBadge icon={ShieldAlert} value={fmtCompact(stats.total_cves_indexed)} label={`${fmtNum(stats.total_cves_indexed)} actively exploited CVEs (KEV)`} className="hidden md:inline-flex" />
          <TelemetryBadge
            icon={Rss}
            value={`${healthy}/${stats.feeds.length}`}
            label={`${healthy} of ${stats.feeds.length} feeds healthy`}
            tone={healthy === stats.feeds.length && isLive ? 'good' : 'warn'}
            className="hidden lg:inline-flex"
          />
          <TelemetryBadge icon={MemoryStick} value={`${stats.memory_allocated_mb.toFixed(1)}M`} label={`Engine memory ${stats.memory_allocated_mb.toFixed(1)} MB · ${stats.goroutines_active} goroutines`} className="hidden lg:inline-flex" />
          <TelemetryBadge
            icon={Clock}
            value={mounted ? formatTimeAgo(lastSync, '—').replace(' ago', '') : '—'}
            label={mounted && isLive ? `Last feed sync · engine up ${formatUptime(stats.uptime_seconds)}` : 'Last feed sync'}
            className="hidden xl:inline-flex"
          />
        </div>

        <span className="w-px h-6 bg-violet-dim" />
        <Navigation
          {...props}
          refreshing={statsLoading}
          onRefresh={() => {
            refreshStats();
            refreshCves();
          }}
        />
      </div>
    </header>
  );
}
