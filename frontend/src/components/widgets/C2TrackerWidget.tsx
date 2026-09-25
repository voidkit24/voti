'use client';

import React from 'react';
import { Server } from 'lucide-react';
import { fetchIndicators } from '@/lib/api';
import { usePolledQuery } from '@/lib/hooks';
import { defangIndicator, feedName, formatTimeAgo, fmtNum } from '@/lib/utils';
import { CopyButton } from '@/components/common/CopyButton';
import { DemoBadge, WidgetStatus } from '@/components/common/WidgetStatus';
import type { WidgetProps } from './types';

/** Botnet C2 alert list: verified command-and-control nodes, newest first. */
export function C2TrackerWidget({ refreshToken, onInvestigate }: WidgetProps) {
  const { data, isLive, error, loading } = usePolledQuery(
    (signal) => fetchIndicators({ threat_type: 'botnet_c2', limit: 100 }, signal),
    'c2',
    30_000,
    refreshToken,
  );
  const nodes = (data?.indicators ?? []).filter((i) => i.type === 'ipv4' || i.type === 'ipv6' || i.type === 'domain');

  return (
    <div className="flex flex-col gap-2 h-full min-h-0">
      <div className="flex items-center justify-between font-mono text-[11px] text-zinc-500">
        <span>
          {fmtNum(data?.total ?? 0)} C2 indicators indexed · showing {nodes.length} newest nodes
        </span>
        <DemoBadge show={!!data && !isLive} />
      </div>
      <div className="flex-1 min-h-0 overflow-auto space-y-1.5 pr-1">
        {error ? (
          <WidgetStatus kind="error">{error}</WidgetStatus>
        ) : !data && loading ? (
          <WidgetStatus kind="loading">Loading C2 infrastructure...</WidgetStatus>
        ) : nodes.length === 0 ? (
          <WidgetStatus kind="empty">No botnet C2 nodes currently indexed.</WidgetStatus>
        ) : (
          nodes.map((node) => {
            const isIP = node.type !== 'domain';
            const bin = node.type === 'ipv6' ? 'ip6tables' : 'iptables';
            const block = isIP
              ? `${bin} -A INPUT -s ${node.value} -j DROP\n${bin} -A OUTPUT -d ${node.value} -j DROP`
              : `# Sinkhole at your resolver (unbound):\nlocal-zone: "${node.value}" always_nxdomain`;
            const online = node.context.status === 'online';
            return (
              <div
                key={node.id}
                className="p-2 bg-void-deep border border-red-950/70 hover:border-red-500/40 flex items-center justify-between gap-3 transition-colors"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <div className="w-8 h-8 shrink-0 bg-red-950/50 border border-red-500/30 flex items-center justify-center text-red-400">
                    <Server className="w-4 h-4" />
                  </div>
                  <div className="min-w-0 font-mono">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="text-xs font-bold text-zinc-200 truncate">{defangIndicator(node.value, node.type)}</span>
                      {node.context.port ? <span className="text-[10px] text-zinc-500">:{node.context.port}</span> : null}
                      {node.context.country && (
                        <span className="px-1 border border-zinc-800 bg-zinc-900 text-[9px] text-zinc-400">{node.context.country}</span>
                      )}
                      {online && <span className="w-1.5 h-1.5 rounded-full bg-red-500 animate-pulse" title="Online" />}
                    </div>
                    <div className="flex items-center gap-2 text-[10px]">
                      <span className="font-semibold text-red-400 uppercase truncate">{node.malware_family || 'Unattributed'}</span>
                      <span className="text-zinc-600">·</span>
                      <span className="text-zinc-500 whitespace-nowrap">
                        {feedName(node.source)} · {formatTimeAgo(node.last_seen)}
                      </span>
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <CopyButton text={block} label="Block" title="Copy block rule" />
                  <button
                    onClick={() => onInvestigate(node.value)}
                    className="px-2 py-1 border border-violet-dim hover:border-violet-neon hover:bg-violet-neon/20 text-telemetry text-[10px] font-mono uppercase tracking-wider"
                  >
                    Triage
                  </button>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
