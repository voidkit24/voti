import React from 'react';
import { FeedStatus } from '@/types/contracts';
import { CyberCard } from '@/components/common/CyberCard';
import { formatTimeAgo } from '@/lib/utils';
import { Clock, Zap } from 'lucide-react';

interface FeedHealthGridProps {
  feeds: FeedStatus[];
}

export function FeedHealthGrid({ feeds }: FeedHealthGridProps) {
  return (
    <CyberCard
      title="Active Feed Telemetry"
      subtitle="Multi-feed synchronization & latency matrix"
      badge="PIPELINE"
    >
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {feeds.map((feed) => {
          const isHealthy = feed.status === 'healthy';

          return (
            <div
              key={feed.name}
              className="p-3 bg-[#08060f] border border-[rgba(168,85,247,0.18)] hover:border-[#a855f7]/40 transition-colors flex flex-col justify-between gap-3"
            >
              <div className="flex items-start justify-between">
                <div className="flex items-center gap-2">
                  <span
                    className={`w-2 h-2 rounded-full ${
                      isHealthy
                        ? 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.6)] animate-pulse'
                        : 'bg-amber-400'
                    }`}
                  />
                  <span className="font-mono text-xs font-bold uppercase text-zinc-200">
                    {feed.name.replace('_', ' ')}
                  </span>
                </div>
                <span className="font-mono text-[10px] text-zinc-500 uppercase">
                  {feed.status}
                </span>
              </div>

              <div className="flex items-baseline justify-between border-t border-[rgba(168,85,247,0.1)] pt-2 font-mono">
                <div>
                  <span className="text-[10px] text-zinc-500 block uppercase">
                    Indexed
                  </span>
                  <span className="text-sm font-bold text-zinc-100">
                    {feed.count.toLocaleString()}
                  </span>
                </div>

                <div className="text-right">
                  <span className="text-[10px] text-zinc-500 block uppercase">
                    Sync Latency
                  </span>
                  <div className="flex items-center gap-1 text-xs text-[#c084fc] font-semibold">
                    <Zap className="w-3 h-3 text-[#a855f7]" />
                    <span>{feed.sync_duration_ms}ms</span>
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-1.5 text-[10px] font-mono text-zinc-500 border-t border-[rgba(168,85,247,0.06)] pt-1.5">
                <Clock className="w-3 h-3 text-zinc-600" />
                <span>Synced {formatTimeAgo(feed.last_sync)}</span>
              </div>
            </div>
          );
        })}
      </div>
    </CyberCard>
  );
}
