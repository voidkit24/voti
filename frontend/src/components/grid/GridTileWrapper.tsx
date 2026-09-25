'use client';

import React from 'react';
import { GripVertical, Maximize2, Minimize2, RotateCw, X } from 'lucide-react';
import { useDashboardData } from '@/lib/dashboardData';
import { cn } from '@/lib/utils';
import { WIDGET_BY_ID } from '@/lib/widgets';
import { useLayoutStore } from '@/store/useLayoutStore';
import { WIDGET_COMPONENTS } from './widgetComponents';

/** Widgets whose data comes from the shared KEV / telemetry polls. */
const USES_KEV = new Set(['cisa_kev', 'kev_countdown', 'cve_vendors']);
const USES_STATS = new Set(['feed_health']);

interface GridTileWrapperProps {
  id: string;
  onInvestigate: (ioc: string) => void;
  /** Rendered inside the full-screen overlay. */
  maximized?: boolean;
}

/** Rough-edged widget tile: drag handle + title on the left, refresh / maximize / hide on the right. */
export function GridTileWrapper({ id, onInvestigate, maximized = false }: GridTileWrapperProps) {
  const cfg = WIDGET_BY_ID[id];
  const locked = useLayoutStore((s) => s.locked);
  const refreshToken = useLayoutStore((s) => s.refreshTokens[id] ?? 0);
  const { refreshWidget, setMaximized, toggleWidget } = useLayoutStore.getState();
  const { refreshCves, refreshStats } = useDashboardData();
  if (!cfg) return null;
  const Widget = WIDGET_COMPONENTS[cfg.component];

  const onRefresh = () => {
    refreshWidget(id);
    if (USES_KEV.has(id)) refreshCves();
    if (USES_STATS.has(id)) refreshStats();
  };

  const btn = 'p-1 text-zinc-500 hover:text-telemetry hover:bg-void-hover transition-colors';

  return (
    <section
      aria-label={cfg.title}
      className={cn(
        'h-full flex flex-col bg-void-surface border border-violet-dim hover:border-violet-bright transition-colors',
        'border-t-2 border-t-violet-neon/60',
        maximized && 'border-violet-neon shadow-[0_0_50px_rgba(168,85,247,0.35)]',
      )}
    >
      <header className="flex items-center justify-between gap-2 pl-1 pr-1.5 py-1 bg-void-deep border-b border-violet-dim select-none">
        <div
          className={cn(
            'tile-drag-handle flex items-center gap-1.5 min-w-0 flex-1 py-0.5',
            !locked && !maximized ? 'cursor-grab active:cursor-grabbing' : 'cursor-default',
          )}
          title={locked ? cfg.title : 'Drag to move'}
        >
          <GripVertical className={cn('w-4 h-4 shrink-0', locked || maximized ? 'text-zinc-700' : 'text-violet-neon')} />
          <h2 className="font-mono text-[11px] font-bold uppercase tracking-wider text-zinc-200 truncate">{cfg.title}</h2>
        </div>
        <div className="flex items-center gap-0.5 shrink-0">
          <button type="button" onClick={onRefresh} className={btn} title="Refresh widget" aria-label={`Refresh ${cfg.title}`}>
            <RotateCw className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={() => setMaximized(maximized ? null : id)}
            className={btn}
            title={maximized ? 'Restore' : 'Maximize'}
            aria-label={maximized ? `Restore ${cfg.title}` : `Maximize ${cfg.title}`}
          >
            {maximized ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
          </button>
          <button
            type="button"
            onClick={() => toggleWidget(id, false)}
            className="p-1 text-zinc-500 hover:text-red-400 hover:bg-red-950/40 transition-colors"
            title="Hide widget"
            aria-label={`Hide ${cfg.title}`}
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      </header>
      <div className="flex-1 min-h-0 p-3 overflow-hidden flex flex-col">
        {Widget ? <Widget refreshToken={refreshToken} onInvestigate={onInvestigate} /> : null}
      </div>
    </section>
  );
}
