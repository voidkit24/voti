'use client';

import React, { useEffect, useMemo } from 'react';
import { ResponsiveGridLayout, useContainerWidth, type Layout, type LayoutItem as RGLItem } from 'react-grid-layout';
import { LayoutGrid } from 'lucide-react';
import { cn } from '@/lib/utils';
import { LayoutItem, WIDGET_BY_ID } from '@/lib/widgets';
import { useLayoutStore } from '@/store/useLayoutStore';
import { GridTileWrapper } from './GridTileWrapper';

const BREAKPOINTS = { lg: 1200, md: 996, sm: 768, xs: 480, xxs: 0 };
const COLS = { lg: 12, md: 12, sm: 6, xs: 1, xxs: 1 };
/** Below this width the grid is a single stacked column and is not persisted. */
const EDITABLE_MIN_WIDTH = BREAKPOINTS.md;

/** Stacks widgets full-width in reading order for narrow screens. */
function stacked(layout: LayoutItem[], cols: number): RGLItem[] {
  let y = 0;
  return [...layout]
    .sort((a, b) => a.y - b.y || a.x - b.x)
    .map((l) => {
      const item = { i: l.i, x: 0, y, w: cols, h: l.h };
      y += l.h;
      return item;
    });
}

interface DashboardGridProps {
  onInvestigate: (ioc: string) => void;
  onOpenCatalog: () => void;
}

/** Drag-and-drop, resizable widget canvas persisted to the layout store. */
export function DashboardGrid({ onInvestigate, onOpenCatalog }: DashboardGridProps) {
  const lg = useLayoutStore((s) => s.layouts.lg);
  const locked = useLayoutStore((s) => s.locked);
  const maximized = useLayoutStore((s) => s.maximizedWidget);
  const updateLayout = useLayoutStore((s) => s.updateLayout);
  const setMaximized = useLayoutStore((s) => s.setMaximized);
  const { width, containerRef, mounted } = useContainerWidth({ measureBeforeMount: true });
  const editable = !locked && width >= EDITABLE_MIN_WIDTH;

  const layouts = useMemo(() => {
    const wide: RGLItem[] = lg.map((l) => ({
      ...l,
      minW: WIDGET_BY_ID[l.i]?.minW,
      minH: WIDGET_BY_ID[l.i]?.minH,
    }));
    return { lg: wide, md: wide, sm: stacked(lg, COLS.sm), xs: stacked(lg, 1), xxs: stacked(lg, 1) };
  }, [lg]);

  // Esc closes the maximized overlay.
  useEffect(() => {
    if (!maximized) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setMaximized(null);
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [maximized, setMaximized]);

  const onLayoutChange = (layout: Layout) => {
    if (width >= EDITABLE_MIN_WIDTH) updateLayout(layout);
  };

  return (
    <div ref={containerRef} className={cn('relative min-h-[60vh] transition-colors', editable && 'bg-edit-dots outline outline-1 outline-dashed outline-violet-dim/40')}>
      {lg.length === 0 && (
        <div className="absolute inset-0 flex flex-col items-center justify-center gap-3 font-mono text-xs text-zinc-500">
          <LayoutGrid className="w-8 h-8 text-violet-neon/60" />
          <p>All widgets are hidden.</p>
          <button onClick={onOpenCatalog} className="px-3 py-1.5 border border-violet-dim hover:border-violet-neon text-telemetry uppercase tracking-wider">
            Add widgets
          </button>
        </div>
      )}
      {mounted && (
        <ResponsiveGridLayout
          width={width}
          layouts={layouts}
          breakpoints={BREAKPOINTS}
          cols={COLS}
          rowHeight={30}
          margin={[12, 12]}
          containerPadding={[0, 0]}
          dragConfig={{ enabled: editable, handle: '.tile-drag-handle', threshold: 3 }}
          resizeConfig={{ enabled: editable, handles: ['se', 'e', 's'] }}
          onLayoutChange={onLayoutChange}
        >
          {lg.map((l) => (
            <div key={l.i}>
              {maximized === l.i ? (
                <div className="h-full flex items-center justify-center border border-dashed border-violet-dim font-mono text-[11px] text-zinc-600">
                  {WIDGET_BY_ID[l.i]?.title} is maximized
                </div>
              ) : (
                <GridTileWrapper id={l.i} onInvestigate={onInvestigate} />
              )}
            </div>
          ))}
        </ResponsiveGridLayout>
      )}

      {maximized && WIDGET_BY_ID[maximized] && (
        <div className="fixed inset-0 z-40 bg-black/70 backdrop-blur-sm p-4" onClick={() => setMaximized(null)}>
          <div className="h-full" onClick={(e) => e.stopPropagation()}>
            <GridTileWrapper id={maximized} onInvestigate={onInvestigate} maximized />
          </div>
        </div>
      )}
    </div>
  );
}
