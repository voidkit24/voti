'use client';

import { fmtNum } from '@/lib/utils';
import React, { useMemo } from 'react';
import { useDashboardData } from '@/lib/dashboardData';
import { DemoBadge, WidgetStatus } from '@/components/common/WidgetStatus';

const TOP_N = 12;

/** Vendors ranked by number of actively exploited CVEs, with ransomware share. */
export function CveVendorBreakdown() {
  const { cves, cvesLoading, isLive } = useDashboardData();

  const vendors = useMemo(() => {
    const m = new Map<string, { total: number; ransomware: number }>();
    for (const c of cves) {
      const v = m.get(c.vendor) ?? { total: 0, ransomware: 0 };
      v.total++;
      if (c.known_ransomware_campaign_use.toLowerCase() === 'known') v.ransomware++;
      m.set(c.vendor, v);
    }
    return [...m.entries()].sort((a, b) => b[1].total - a[1].total || a[0].localeCompare(b[0])).slice(0, TOP_N);
  }, [cves]);
  const max = vendors[0]?.[1].total ?? 1;

  return (
    <div className="flex flex-col gap-2 h-full min-h-0">
      <div className="flex items-center justify-between font-mono text-[11px] text-zinc-500">
        <span>
          {fmtNum(cves.length)} CVEs ·{' '}
          <span className="inline-flex items-center gap-1">
            <span className="w-2 h-2 bg-red-500 inline-block" /> ransomware-linked
          </span>
        </span>
        <DemoBadge show={!isLive} />
      </div>
      <div className="flex-1 min-h-0 overflow-auto space-y-1.5 pr-1">
        {cvesLoading ? (
          <WidgetStatus kind="loading">Loading KEV catalog...</WidgetStatus>
        ) : vendors.length === 0 ? (
          <WidgetStatus kind="empty">No KEV entries indexed.</WidgetStatus>
        ) : (
          vendors.map(([vendor, { total, ransomware }]) => (
            <div key={vendor} className="font-mono text-[11px]">
              <div className="flex justify-between mb-0.5">
                <span className="text-zinc-200 truncate">{vendor}</span>
                <span className="text-zinc-400 shrink-0">
                  {total} <span className="text-red-400">({ransomware})</span>
                </span>
              </div>
              <div className="h-2 bg-[#120f20] border border-zinc-800 flex overflow-hidden" style={{ width: `${Math.max((total / max) * 100, 4)}%` }}>
                <div className="h-full bg-red-500/80" style={{ width: `${(ransomware / total) * 100}%` }} />
                <div className="h-full flex-1 bg-gradient-to-r from-violet-deep to-violet-neon" />
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
