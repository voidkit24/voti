'use client';

import React from 'react';
import { Search, ShieldBan } from 'lucide-react';
import { fetchIndicators } from '@/lib/api';
import { usePolledQuery } from '@/lib/hooks';
import { cn, defangIndicator, feedName, fmtNum, formatTimeAgo } from '@/lib/utils';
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
    <div className="flex flex-col gap-1.5 h-full min-h-0">
      <div className="flex items-center justify-between font-mono text-[10px] text-zinc-500">
        <span>{fmtNum(data?.total ?? 0)} total</span>
        <DemoBadge show={!!data && !isLive} />
      </div>
      <ul className="flex-1 min-h-0 overflow-auto pr-1 divide-y divide-violet-neon/10">
        {error ? (
          <WidgetStatus kind="error">{error}</WidgetStatus>
        ) : !data && loading ? (
          <WidgetStatus kind="loading">Loading C2 nodes…</WidgetStatus>
        ) : nodes.length === 0 ? (
          <WidgetStatus kind="empty">No botnet C2 nodes indexed.</WidgetStatus>
        ) : (
          nodes.map((node) => {
            const isIP = node.type !== 'domain';
            const bin = node.type === 'ipv6' ? 'ip6tables' : 'iptables';
            const block = isIP
              ? `${bin} -A INPUT -s ${node.value} -j DROP\n${bin} -A OUTPUT -d ${node.value} -j DROP`
              : `# Sinkhole at your resolver (unbound):\nlocal-zone: "${node.value}" always_nxdomain`;
            const online = node.context.status === 'online';
            return (
              <li key={node.id} className="group/row flex items-center gap-2 py-1.5 px-1 hover:bg-void-hover focus-within:bg-void-hover">
                <span
                  className={cn('w-1.5 h-1.5 rounded-full shrink-0', online ? 'bg-red-500 shadow-[0_0_6px_rgba(239,68,68,0.9)]' : 'bg-red-900')}
                  title={online ? 'Online' : 'Last seen offline'}
                />
                <span className="font-mono text-xs text-zinc-200 truncate">
                  {defangIndicator(node.value, node.type)}
                  {node.context.port ? <span className="text-zinc-600">:{node.context.port}</span> : null}
                </span>
                {node.malware_family && (
                  <span className="shrink-0 px-1 border border-red-500/30 text-red-300 font-mono text-[10px] truncate max-w-[40%]">{node.malware_family}</span>
                )}
                <span className="ml-auto shrink-0 font-mono text-[10px] text-zinc-600" title={`${feedName(node.source)} · ${node.last_seen}`}>
                  {node.context.country ? `${node.context.country} · ` : ''}
                  {formatTimeAgo(node.last_seen).replace(' ago', '')}
                </span>
                <span className="flex shrink-0 opacity-0 group-hover/row:opacity-100 group-focus-within/row:opacity-100 transition-opacity">
                  <CopyButton text={block} title="Copy block rule" className="px-1.5 py-1 border-transparent bg-transparent" icon={<ShieldBan className="w-3.5 h-3.5" />} />
                  <button
                    type="button"
                    onClick={() => onInvestigate(node.value)}
                    title="Triage"
                    aria-label={`Triage ${node.value}`}
                    className="px-1.5 py-1 text-telemetry hover:text-zinc-100"
                  >
                    <Search className="w-3.5 h-3.5" />
                  </button>
                </span>
              </li>
            );
          })
        )}
      </ul>
    </div>
  );
}
