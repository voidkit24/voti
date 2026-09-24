import React from 'react';
import { EngineStats } from '@/types/contracts';
import { TelemetryBadge } from '@/components/common/TelemetryBadge';
import { ShieldAlert, Search, RefreshCw, SlidersHorizontal } from 'lucide-react';

interface HeaderProps {
  stats: EngineStats;
  isLive: boolean;
  onRefresh: () => void;
  onOpenLookup: () => void;
  onOpenConfig: () => void;
  presetName?: string;
  isRefreshing?: boolean;
}

export function Header({
  stats,
  isLive,
  onRefresh,
  onOpenLookup,
  onOpenConfig,
  presetName = 'soc_triage',
  isRefreshing = false,
}: HeaderProps) {
  return (
    <header className="border-b border-[rgba(168,85,247,0.25)] bg-[#07050d]/95 sticky top-0 z-40 backdrop-blur-md">
      <div className="max-w-[1920px] mx-auto px-4 py-3 flex flex-wrap items-center justify-between gap-4">
        {/* Brand identity */}
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 bg-[#a855f7]/15 border border-[#a855f7] flex items-center justify-center text-[#c084fc] shadow-[0_0_15px_rgba(168,85,247,0.35)]">
            <ShieldAlert className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="font-mono text-base font-black tracking-widest text-zinc-100 uppercase">
                VOTI
              </h1>
              <span className="font-mono text-[10px] text-[#a855f7] px-1.5 py-0.2 border border-[#a855f7]/40 uppercase tracking-widest">
                OPS TERMINAL v0.1
              </span>
            </div>
            <p className="font-mono text-[10px] text-zinc-500 tracking-wider uppercase">
              VOID THREAT INTELLIGENCE // SOC INCIDENT TRIAGE
            </p>
          </div>
        </div>

        {/* Real-time Telemetry strip */}
        <div className="flex items-center gap-2 flex-wrap">
          <TelemetryBadge
            label="Backend Engine"
            value={isLive ? 'GO ONLINE' : 'DEMO MODE'}
            statusDot={isLive ? 'healthy' : 'warning'}
          />
          <TelemetryBadge
            label="Indexed IOCs"
            value={stats.total_indicators_indexed.toLocaleString()}
            unit="items"
          />
          <TelemetryBadge
            label="Exploited CVEs"
            value={stats.total_cves_indexed.toLocaleString()}
            unit="KEV"
          />
          <TelemetryBadge
            label="Memory Alloc"
            value={stats.memory_allocated_mb.toFixed(1)}
            unit="MB"
          />
          <TelemetryBadge
            label="Active Feeds"
            value={`${stats.feeds.filter((f) => f.status === 'healthy').length}/${stats.feeds.length}`}
            statusDot="healthy"
          />
        </div>

        {/* Actions & Hotkey */}
        <div className="flex items-center gap-2.5">
          <button
            onClick={onOpenConfig}
            className="flex items-center gap-1.5 px-3 py-2 bg-[#0c0a14] hover:bg-[#151124] border border-[rgba(168,85,247,0.3)] hover:border-[#a855f7] text-zinc-300 font-mono text-xs transition-colors"
            title="Configure Workspace Grid & Presets"
          >
            <SlidersHorizontal className="w-3.5 h-3.5 text-[#c084fc]" />
            <span className="hidden sm:inline">CUSTOMIZE</span>
            <span className="text-[10px] text-zinc-500 font-mono uppercase">
              ({presetName.replace('_', ' ')})
            </span>
          </button>

          <button
            onClick={onOpenLookup}
            className="flex items-center gap-2 px-3.5 py-2 bg-[#120f24] hover:bg-[#1a1533] border border-[#a855f7]/40 hover:border-[#a855f7] text-zinc-200 transition-all font-mono text-xs shadow-[0_0_10px_rgba(168,85,247,0.15)] group"
          >
            <Search className="w-3.5 h-3.5 text-[#c084fc] group-hover:scale-110 transition-transform" />
            <span className="hidden sm:inline">QUICK TRIAGE</span>
            <kbd className="px-1.5 py-0.5 bg-[#08060f] border border-zinc-700 text-[10px] text-zinc-400">
              ⌘K
            </kbd>
          </button>

          <button
            onClick={onRefresh}
            disabled={isRefreshing}
            className="p-2 bg-[#0c0a14] hover:bg-[#141024] border border-[rgba(168,85,247,0.25)] hover:border-[#a855f7]/60 text-zinc-300 transition-colors disabled:opacity-50"
            title="Refresh Feed Telemetry"
          >
            <RefreshCw
              className={`w-4 h-4 text-[#c084fc] ${isRefreshing ? 'animate-spin' : ''}`}
            />
          </button>
        </div>
      </div>
    </header>
  );
}
