'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { DashboardDataProvider, useDashboardData } from '@/lib/dashboardData';
import { API_BASE } from '@/lib/api';
import { useLayoutStore } from '@/store/useLayoutStore';
import { Header } from '@/components/layout/Header';
import { Navigation } from '@/components/layout/Navigation';
import { DashboardGrid } from '@/components/grid/DashboardGrid';
import { WidgetCatalogModal } from '@/components/grid/WidgetCatalogModal';
import { QuickLookupModal } from '@/components/modals/QuickLookupModal';
import { LayoutConfigModal } from '@/components/modals/LayoutConfigModal';

export default function DashboardPage() {
  return (
    <DashboardDataProvider>
      <Dashboard />
    </DashboardDataProvider>
  );
}

function Dashboard() {
  const { isLive, statsLoading } = useDashboardData();
  const [hydrated, setHydrated] = useState(false);
  const [lookup, setLookup] = useState<{ open: boolean; ioc: string }>({ open: false, ioc: '' });
  const [configOpen, setConfigOpen] = useState(false);
  const [catalogOpen, setCatalogOpen] = useState(false);

  // Restore the persisted layout after mount so server and client markup match.
  useEffect(() => {
    Promise.resolve(useLayoutStore.persist.rehydrate()).finally(() => setHydrated(true));
  }, []);

  // Global Cmd+K / Ctrl+K toggles the triage dossier.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setLookup((l) => ({ open: !l.open, ioc: '' }));
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const investigate = useCallback((ioc: string) => setLookup({ open: true, ioc }), []);

  return (
    <div className="min-h-screen bg-void bg-cyber-grid text-zinc-200 flex flex-col">
      <Header />
      <Navigation
        onOpenLookup={() => setLookup({ open: true, ioc: '' })}
        onOpenConfig={() => setConfigOpen(true)}
        onOpenCatalog={() => setCatalogOpen(true)}
      />

      <main className="flex-1 max-w-[1920px] w-full mx-auto p-4 space-y-3">
        {!isLive && !statsLoading && (
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2 bg-[#120b22] border border-violet-neon/30 font-mono text-xs text-violet-200">
            <span className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />
              <strong>DEMO MODE (OFFLINE):</strong> the Go engine at <code className="text-zinc-200">{API_BASE}</code> is unreachable. Showing the embedded sample dataset.
            </span>
            <span className="text-[11px] text-zinc-500">
              Start it with <code>cd backend && go run ./cmd/server</code>
            </span>
          </div>
        )}
        {hydrated ? (
          <DashboardGrid onInvestigate={investigate} onOpenCatalog={() => setCatalogOpen(true)} />
        ) : (
          <div className="min-h-[60vh]" />
        )}
      </main>

      <footer className="border-t border-violet-dim/60 bg-void-deep py-3 px-4 font-mono text-[10px] text-zinc-500 flex flex-wrap items-center justify-between gap-2">
        <span>
          <span className="text-violet-neon">VOTI</span> {'//'} VOID THREAT INTELLIGENCE PLATFORM
        </span>
        <span>FEEDS: CISA KEV • ABUSE.CH THREATFOX • URLHAUS • FEODO TRACKER</span>
      </footer>

      <QuickLookupModal isOpen={lookup.open} initialQuery={lookup.ioc} onClose={() => setLookup({ open: false, ioc: '' })} />
      <LayoutConfigModal isOpen={configOpen} onClose={() => setConfigOpen(false)} />
      <WidgetCatalogModal isOpen={catalogOpen} onClose={() => setCatalogOpen(false)} />
    </div>
  );
}
