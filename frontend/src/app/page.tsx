'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { WifiOff } from 'lucide-react';
import { DashboardDataProvider, useDashboardData } from '@/lib/dashboardData';
import { API_BASE } from '@/lib/api';
import { dialogOpen, isTyping } from '@/lib/shortcuts';
import { PRESETS, PresetName } from '@/lib/widgets';
import { useLayoutStore } from '@/store/useLayoutStore';
import { Header } from '@/components/layout/Header';
import { DashboardGrid } from '@/components/grid/DashboardGrid';
import { useRefreshWidget } from '@/components/grid/GridTileWrapper';
import { WidgetCatalogModal } from '@/components/grid/WidgetCatalogModal';
import { QuickLookupModal } from '@/components/modals/QuickLookupModal';
import { LayoutConfigModal } from '@/components/modals/LayoutConfigModal';
import { ShortcutsModal } from '@/components/modals/ShortcutsModal';

const PRESET_KEYS = Object.keys(PRESETS) as PresetName[];
const RESIZE: Record<string, [number, number]> = {
  ArrowRight: [1, 0],
  ArrowLeft: [-1, 0],
  ArrowDown: [0, 1],
  ArrowUp: [0, -1],
};

export default function DashboardPage() {
  return (
    <DashboardDataProvider>
      <Dashboard />
    </DashboardDataProvider>
  );
}

/** Runs after React commits the current update (rAF is paused in background tabs). */
function afterRender(fn: () => void) {
  setTimeout(fn, 30);
}

function tileElement(id: string): HTMLElement | null {
  return document.querySelector<HTMLElement>(`[data-widget-id="${id}"]`);
}

/** Moves keyboard focus to a tile. The store is updated directly because
 * focus events do not fire while the window itself is unfocused. */
function focusTile(id: string) {
  useLayoutStore.getState().setFocused(id);
  afterRender(() => tileElement(id)?.focus());
}

/** Visible widgets in reading order (row, then column). */
function tileOrder(): string[] {
  return [...useLayoutStore.getState().layouts.lg].sort((a, b) => a.y - b.y || a.x - b.x).map((l) => l.i);
}

function Dashboard() {
  const { isLive, statsLoading, refreshStats, refreshCves } = useDashboardData();
  const refreshTile = useRefreshWidget();
  const [hydrated, setHydrated] = useState(false);
  const [lookup, setLookup] = useState<{ open: boolean; ioc: string }>({ open: false, ioc: '' });
  const [configOpen, setConfigOpen] = useState(false);
  const [catalogOpen, setCatalogOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);

  // Restore the persisted layout after mount so server and client markup match.
  useEffect(() => {
    Promise.resolve(useLayoutStore.persist.rehydrate()).finally(() => setHydrated(true));
  }, []);

  const openLookup = useCallback((ioc = '') => setLookup({ open: true, ioc }), []);

  // Global keyboard control. See lib/shortcuts.ts for the full map.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const st = useLayoutStore.getState();

      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setLookup((l) => ({ open: !l.open, ioc: '' }));
        return;
      }
      if (e.metaKey || e.ctrlKey || dialogOpen()) return; // browser shortcuts / modal keys
      if (isTyping(e)) {
        if (e.key === 'Escape') (e.target as HTMLElement).blur();
        return;
      }

      const focused = st.focusedWidget && st.visibleWidgets.includes(st.focusedWidget) ? st.focusedWidget : null;
      const handled = () => e.preventDefault();

      if (focused && e.key in RESIZE && (e.shiftKey || e.altKey)) {
        handled();
        if (e.shiftKey) st.moveWidget(focused, e.key.slice(5).toLowerCase() as 'left' | 'right' | 'up' | 'down');
        else st.resizeWidget(focused, ...RESIZE[e.key]);
        focusTile(focused);
        return;
      }

      switch (e.key) {
        case 't':
        case 'T':
          handled();
          openLookup();
          break;
        case '?':
          handled();
          setHelpOpen(true);
          break;
        case '1':
        case '2':
        case '3':
          handled();
          st.setPreset(PRESET_KEYS[Number(e.key) - 1]);
          break;
        case 'a':
        case 'A':
          handled();
          setCatalogOpen(true);
          break;
        case 'p':
        case 'P':
          handled();
          setConfigOpen(true);
          break;
        case 'l':
        case 'L':
          handled();
          st.setLocked(!st.locked);
          break;
        case 'r':
        case 'R':
          handled();
          if (focused) {
            refreshTile(focused);
          } else {
            refreshStats();
            refreshCves();
            st.visibleWidgets.forEach((id) => st.refreshWidget(id));
          }
          break;
        case '[':
        case ']': {
          handled();
          const order = tileOrder();
          if (order.length === 0) break;
          if (st.maximizedWidget) st.setMaximized(null);
          const idx = focused ? order.indexOf(focused) : -1;
          const next = e.key === ']' ? (idx + 1) % order.length : (idx - 1 + order.length) % order.length;
          focusTile(order[next]);
          break;
        }
        case '/': {
          handled();
          const scope = focused ? tileElement(focused) : document;
          const box = scope?.querySelector<HTMLInputElement>('[data-search]') ?? document.querySelector<HTMLInputElement>('[data-search]');
          box?.focus();
          box?.select();
          break;
        }
        case 'm':
        case 'M':
          if (!focused) break;
          handled();
          st.setMaximized(st.maximizedWidget === focused ? null : focused);
          focusTile(focused);
          break;
        case 'x':
        case 'X': {
          if (!focused) break;
          handled();
          const order = tileOrder();
          const after = order[(order.indexOf(focused) + 1) % order.length];
          st.toggleWidget(focused, false);
          st.setFocused(null);
          if (after && after !== focused) focusTile(after);
          break;
        }
        case 'Escape':
          if (st.maximizedWidget) {
            st.setMaximized(null);
          } else if (focused) {
            (document.activeElement as HTMLElement | null)?.blur();
            st.setFocused(null);
          }
          break;
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [openLookup, refreshTile, refreshStats, refreshCves]);

  return (
    <div className="min-h-screen bg-void bg-cyber-grid text-zinc-200 flex flex-col">
      <Header
        onOpenLookup={() => openLookup()}
        onOpenConfig={() => setConfigOpen(true)}
        onOpenCatalog={() => setCatalogOpen(true)}
        onOpenShortcuts={() => setHelpOpen(true)}
      />

      <main className="flex-1 max-w-[1920px] w-full mx-auto p-3 space-y-3">
        {!isLive && !statsLoading && (
          <div className="flex items-center gap-2 px-3 py-1.5 border border-amber-500/30 bg-amber-950/10 font-mono text-[11px] text-amber-200/90">
            <WifiOff className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            <span>
              Demo data. Engine at <code className="text-zinc-200">{API_BASE}</code> is unreachable. Run <code className="text-zinc-200">go run ./cmd/server</code> in <code className="text-zinc-200">backend/</code>.
            </span>
          </div>
        )}
        {hydrated ? <DashboardGrid onInvestigate={openLookup} onOpenCatalog={() => setCatalogOpen(true)} /> : <div className="min-h-[60vh]" />}
      </main>

      <QuickLookupModal isOpen={lookup.open} initialQuery={lookup.ioc} onClose={() => setLookup({ open: false, ioc: '' })} />
      <LayoutConfigModal isOpen={configOpen} onClose={() => setConfigOpen(false)} />
      <WidgetCatalogModal isOpen={catalogOpen} onClose={() => setCatalogOpen(false)} />
      <ShortcutsModal isOpen={helpOpen} onClose={() => setHelpOpen(false)} />
    </div>
  );
}
