'use client';

import React, { createContext, useContext } from 'react';
import type { CVEItem, EngineStats } from '@/types/contracts';
import { fetchCves, fetchEngineStats } from './api';
import { usePolledQuery } from './hooks';
import { MOCK_CVES, MOCK_STATS } from './mockData';

/** Engine telemetry poll interval. */
const STATS_INTERVAL_MS = 15_000;
/** KEV changes at most daily; the full catalog is ~1.3 MB, so poll sparingly. */
const KEV_INTERVAL_MS = 10 * 60_000;

interface DashboardData {
  stats: EngineStats;
  cves: CVEItem[];
  /** True when the Go engine answered the last telemetry poll. */
  isLive: boolean;
  statsLoading: boolean;
  cvesLoading: boolean;
  refreshStats: () => void;
  refreshCves: () => void;
}

const Ctx = createContext<DashboardData | null>(null);

/** Shares engine telemetry and the KEV catalog between header and widgets. */
export function DashboardDataProvider({ children }: { children: React.ReactNode }) {
  const stats = usePolledQuery((signal) => fetchEngineStats(signal), 'stats', STATS_INTERVAL_MS);
  const cves = usePolledQuery((signal) => fetchCves(undefined, signal), 'kev', KEV_INTERVAL_MS);

  const value: DashboardData = {
    stats: stats.data ?? MOCK_STATS,
    cves: cves.data?.cves ?? MOCK_CVES,
    isLive: stats.isLive,
    statsLoading: stats.loading && !stats.data,
    cvesLoading: cves.loading && !cves.data,
    refreshStats: stats.refresh,
    refreshCves: cves.refresh,
  };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useDashboardData(): DashboardData {
  const v = useContext(Ctx);
  if (!v) throw new Error('useDashboardData must be used inside DashboardDataProvider');
  return v;
}
