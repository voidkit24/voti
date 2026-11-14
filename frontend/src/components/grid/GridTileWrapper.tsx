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

/** Refreshes one widget, including the shared polls it depends on. */
export function useRefreshWidget() {
  const { refreshCves, refreshStats } = useDashboardData();
  const refreshWidget = useLayoutStore((s) => s.refreshWidget);
  return (id: string) => {
    refreshWidget(id);
    if (USES_KEV.has(id)) refreshCves();
    if (USES_STATS.has(id)) refreshStats();
  };
}

interface GridTileWrapperProps {
  id: string;
  onInvestigate: (ioc: string) => void;
  /** Rendered inside the full-screen overlay. */
  maximized?: boolean;
}

/**
 * Widget tile: drag handle, icon and title on the left; refresh / maximize /
 * hide appear on hover or keyboard focus. The tile itself is focusable so
 * tile shortcuts (M, X, R, arrows) know their target.
 */
export function GridTileWrapper({ id, onInvestigate, maximized = false }: GridTileWrapperProps) {
  const cfg = WIDGET_BY_ID[id];
  const locked = useLayoutStore((s) => s.locked);
  const focused = useLayoutStore((s) => s.focusedWidget === id);
  const refreshToken = useLayoutStore((s) => s.refreshTokens[id] ?? 0);
  const { setMaximized, toggleWidget, setFocused } = useLayoutStore.getState();
  const refresh = useRefreshWidget();
  if (!cfg) return null;
  const Widget = WIDGET_COMPONENTS[cfg.component];
  const Icon = cfg.icon;
  const btn = 'p-1 text-zinc-500 hover:text-telemetry hover:bg-void-hover transition-colors';

  return (
    <section
      tabIndex={0}
      data-widget-id={id}
      aria-label={`${cfg.title} widget`}
      onFocus={() => setFocused(id)}
      onMouseDown={() => setFocused(id)}
      className={cn(
        'group h-full flex flex-col bg-void-surface border border-violet-dim transition-[border-color,box-shadow] outline-none',
        'hover:border-violet-bright',
        focused && 'border-violet-neon shadow-[0_0_0_1px_rgba(168,85,247,0.6),0_0_24px_rgba(168,85,247,0.2)]',
        maximized && 'border-violet-neon shadow-[0_0_50px_rgba(168,85,247,0.35)]',
      )}
    >
      <header className="flex items-center justify-between gap-2 h-8 pl-1 pr-1 border-b border-violet-dim/70 select-none">
        <div
          className={cn(
            'tile-drag-handle flex items-center gap-1.5 min-w-0 flex-1 h-full',
            !locked && !maximized ? 'cursor-grab active:cursor-grabbing' : 'cursor-default',
          )}
        >
          <GripVertical
            className={cn('w-3.5 h-3.5 shrink-0 transition-opacity', locked || maximized ? 'opacity-0' : 'text-violet-neon/60 opacity-40 group-hover:opacity-100')}
            aria-hidden
          />
          <Icon className="w-3.5 h-3.5 shrink-0 text-violet-neon" aria-hidden />
          <h2 className="font-mono text-[11px] font-semibold tracking-wide text-zinc-200 truncate">{cfg.title}</h2>
        </div>
        <div className={cn('flex items-center shrink-0 transition-opacity', focused || maximized ? 'opacity-100' : 'opacity-0 group-hover:opacity-100 focus-within:opacity-100')}>
          <button type="button" onClick={() => refresh(id)} className={btn} title="Refresh [R]" aria-label={`Refresh ${cfg.title}`}>
            <RotateCw className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={() => setMaximized(maximized ? null : id)}
            className={btn}
            title={maximized ? 'Restore [M]' : 'Maximize [M]'}
            aria-label={maximized ? `Restore ${cfg.title}` : `Maximize ${cfg.title}`}
          >
            {maximized ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
          </button>
          <button
            type="button"
            onClick={() => toggleWidget(id, false)}
            className="p-1 text-zinc-500 hover:text-red-400 hover:bg-red-950/40 transition-colors"
            title="Hide [X]"
            aria-label={`Hide ${cfg.title}`}
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      </header>
      <div className="flex-1 min-h-0 p-2.5 overflow-hidden flex flex-col">
        {Widget ? <Widget refreshToken={refreshToken} onInvestigate={onInvestigate} /> : null}
      </div>
    </section>
  );
}
