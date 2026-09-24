import React, { useState } from 'react';
import { Indicator } from '@/types/contracts';
import { CyberCard } from '@/components/common/CyberCard';
import { defangIndicator, formatTimeAgo } from '@/lib/utils';
import { Server, Copy, Check } from 'lucide-react';

interface C2TrackerWidgetProps {
  indicators: Indicator[];
  onInvestigate: (ioc: string) => void;
}

export function C2TrackerWidget({ indicators, onInvestigate }: C2TrackerWidgetProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Filter only active C2 indicators
  const c2Nodes = indicators.filter(
    (i) =>
      i.threat_type.toLowerCase().includes('c2') ||
      i.threat_type.toLowerCase().includes('botnet') ||
      i.source === 'feodo_tracker'
  );

  const copyFirewallRule = (ip: string, id: string) => {
    const cmd = `iptables -A INPUT -s ${ip} -j DROP && iptables -A OUTPUT -d ${ip} -j DROP`;
    navigator.clipboard.writeText(cmd);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  return (
    <CyberCard
      title="Active C2 Controller Nodes"
      subtitle="Verified Botnet Command & Control Infrastructure"
      badge="CRITICAL C2"
      accentTop={false}
    >
      <div className="space-y-2 overflow-y-auto max-h-[380px] pr-1">
        {c2Nodes.length === 0 ? (
          <div className="py-6 text-center text-zinc-500 font-mono text-xs">
            No active C2 nodes currently identified in stream.
          </div>
        ) : (
          c2Nodes.map((node) => {
            const defanged = defangIndicator(node.value);
            const port = node.context?.port || 443;
            const country = node.context?.country || 'GLOBAL';
            const isCopied = copiedId === node.id;

            return (
              <div
                key={node.id}
                className="p-2.5 bg-[#08060f] border border-red-950/60 hover:border-red-500/40 transition-all flex items-center justify-between gap-3 group"
              >
                <div className="flex items-center gap-3">
                  <div className="w-8 h-8 bg-red-950/50 border border-red-500/30 flex items-center justify-center text-red-400">
                    <Server className="w-4 h-4" />
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-bold text-zinc-200 select-all">
                        {defanged}
                      </span>
                      <span className="font-mono text-[10px] text-zinc-500">
                        :{port}
                      </span>
                      <span className="px-1 py-0.2 bg-zinc-900 border border-zinc-800 text-[9px] font-mono text-zinc-400">
                        {country}
                      </span>
                    </div>
                    <div className="flex items-center gap-2 mt-0.5">
                      <span className="font-mono text-[10px] font-semibold text-red-400 uppercase">
                        {node.malware_family}
                      </span>
                      <span className="text-zinc-600 text-[10px]">•</span>
                      <span className="font-mono text-[10px] text-zinc-500">
                        {formatTimeAgo(node.last_seen)}
                      </span>
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => copyFirewallRule(node.value, node.id)}
                    className="flex items-center gap-1 px-2 py-1 bg-black/60 hover:bg-[#1a0f18] border border-zinc-800 hover:border-red-500/50 text-[10px] font-mono text-zinc-300 transition-colors"
                    title="Copy iptables Drop Rule"
                  >
                    {isCopied ? (
                      <Check className="w-3 h-3 text-emerald-400" />
                    ) : (
                      <Copy className="w-3 h-3 text-zinc-400" />
                    )}
                    <span className="hidden sm:inline">Block Rule</span>
                  </button>

                  <button
                    onClick={() => onInvestigate(node.value)}
                    className="px-2 py-1 bg-[#161028] hover:bg-[#a855f7]/30 border border-[#a855f7]/40 text-[#c084fc] text-[10px] font-mono uppercase tracking-wider transition-colors"
                  >
                    Triage
                  </button>
                </div>
              </div>
            );
          })
        )}
      </div>
    </CyberCard>
  );
}
