'use client';

import React, { useEffect, useState, useCallback } from 'react';
import { EngineStats, Indicator, CVEItem } from '@/types/contracts';
import { fetchEngineStats, fetchIndicators, fetchCves } from '@/lib/api';
import { Header } from '@/components/layout/Header';
import { FeedHealthGrid } from '@/components/widgets/FeedHealthGrid';
import { IocStreamTable } from '@/components/widgets/IocStreamTable';
import { CisaKevWatch } from '@/components/widgets/CisaKevWatch';
import { C2TrackerWidget } from '@/components/widgets/C2TrackerWidget';
import { MalwareBreakdownWidget } from '@/components/widgets/MalwareBreakdownWidget';
import { WidgetWrapper } from '@/components/widgets/WidgetWrapper';
import { QuickLookupModal } from '@/components/modals/QuickLookupModal';
import { LayoutConfigModal } from '@/components/modals/LayoutConfigModal';
import { useDashboardStore } from '@/store/useDashboardStore';
import { MOCK_STATS, MOCK_INDICATORS, MOCK_CVES } from '@/lib/mockData';

export default function DashboardPage() {
  const [stats, setStats] = useState<EngineStats>(MOCK_STATS);
  const [indicators, setIndicators] = useState<Indicator[]>(MOCK_INDICATORS);
  const [cves, setCves] = useState<CVEItem[]>(MOCK_CVES);
  const [isLive, setIsLive] = useState<boolean>(false);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);

  // Modals state
  const [isLookupOpen, setIsLookupOpen] = useState<boolean>(false);
  const [lookupTarget, setLookupTarget] = useState<string>('');
  const [isConfigOpen, setIsConfigOpen] = useState<boolean>(false);

  // Layout customization store
  const { currentPreset, visibleWidgets, widgetOrder, widgetSizes } = useDashboardStore();

  const loadData = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const [statsRes, iocRes, cveRes] = await Promise.all([
        fetchEngineStats(),
        fetchIndicators(1, 50),
        fetchCves(),
      ]);

      setStats(statsRes.data);
      setIndicators(iocRes.data.indicators);
      setCves(cveRes.data.cves);
      setIsLive(statsRes.isLive);
    } catch (err) {
      console.error('Failed to load dashboard telemetry:', err);
    } finally {
      setIsRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadData();
    const timer = setInterval(loadData, 30000);
    return () => clearInterval(timer);
  }, [loadData]);

  // Global hotkey for Cmd+K / Ctrl+K
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setLookupTarget('');
        setIsLookupOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const handlePivot = (ioc: string) => {
    setLookupTarget(ioc);
    setIsLookupOpen(true);
  };

  const renderWidgetContent = (widgetId: string) => {
    switch (widgetId) {
      case 'feed_health':
        return <FeedHealthGrid feeds={stats.feeds} />;
      case 'ioc_stream':
        return (
          <IocStreamTable
            indicators={indicators}
            onInvestigate={handlePivot}
            isLoading={isRefreshing}
          />
        );
      case 'c2_tracker':
        return (
          <C2TrackerWidget
            indicators={indicators}
            onInvestigate={handlePivot}
          />
        );
      case 'cisa_kev':
        return <CisaKevWatch cves={cves} isLoading={isRefreshing} />;
      case 'malware_breakdown':
        return (
          <MalwareBreakdownWidget
            indicators={indicators}
            onSelectFamily={(family) => handlePivot(family)}
          />
        );
      default:
        return null;
    }
  };

  const getWidgetTitle = (id: string) => {
    switch (id) {
      case 'feed_health':
        return 'Multi-Feed Health Matrix';
      case 'ioc_stream':
        return 'Live IOC Firehose';
      case 'c2_tracker':
        return 'Active Botnet C2 Controllers';
      case 'cisa_kev':
        return 'CISA KEV Exploit Radar';
      case 'malware_breakdown':
        return 'Malware Family Dominance';
      default:
        return id;
    }
  };

  return (
    <div className="min-h-screen bg-[#050508] bg-cyber-grid text-zinc-200 flex flex-col">
      {/* Top Telemetry Header */}
      <Header
        stats={stats}
        isLive={isLive}
        onRefresh={loadData}
        onOpenLookup={() => {
          setLookupTarget('');
          setIsLookupOpen(true);
        }}
        onOpenConfig={() => setIsConfigOpen(true)}
        presetName={currentPreset}
        isRefreshing={isRefreshing}
      />

      {/* Main Workspace */}
      <main className="flex-1 max-w-[1920px] w-full mx-auto p-4 space-y-4">
        {/* Banner if in offline demo mode */}
        {!isLive && (
          <div className="flex items-center justify-between px-4 py-2 bg-[#120b22] border border-[#a855f7]/30 text-xs font-mono text-[#d8b4fe]">
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />
              <span>
                <strong>DEMO MODE ACTIVE:</strong> Go Engine on <code className="text-zinc-200">:8080</code> is not detected. Displaying embedded real-world threat feeds.
              </span>
            </div>
            <span className="text-[11px] text-zinc-500 hidden sm:inline">
              Launch Go engine via <code>cd backend && go run cmd/server/main.go</code>
            </span>
          </div>
        )}

        {/* Dynamic Customizable Widget Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4 auto-rows-min">
          {widgetOrder.map((widgetId) => {
            if (!visibleWidgets[widgetId]) return null;
            const size = widgetSizes[widgetId] || 'normal';

            return (
              <WidgetWrapper
                key={widgetId}
                id={widgetId}
                title={getWidgetTitle(widgetId)}
                size={size}
              >
                {renderWidgetContent(widgetId)}
              </WidgetWrapper>
            );
          })}
        </div>
      </main>

      {/* Footer bar */}
      <footer className="border-t border-[rgba(168,85,247,0.15)] bg-[#07050d] py-3 px-4 font-mono text-[10px] text-zinc-500 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="text-[#a855f7]">VOTI</span>
          <span>{'//'}</span>
          <span>VOID THREAT INTELLIGENCE PLATFORM</span>
        </div>
        <div>
          <span>FEEDS: CISA KEV • ABUSE.CH THREATFOX • URLHAUS • FEODO TRACKER</span>
        </div>
      </footer>

      {/* Modals */}
      <QuickLookupModal
        isOpen={isLookupOpen}
        onClose={() => setIsLookupOpen(false)}
        initialQuery={lookupTarget}
      />

      <LayoutConfigModal
        isOpen={isConfigOpen}
        onClose={() => setIsConfigOpen(false)}
      />
    </div>
  );
}
