import React, { useState, useMemo } from 'react';
import { Indicator } from '@/types/contracts';
import { CyberCard } from '@/components/common/CyberCard';
import { SeverityTag } from '@/components/common/SeverityTag';
import { defangIndicator, formatTimeAgo } from '@/lib/utils';
import { Search, Copy, Check, ExternalLink } from 'lucide-react';

interface IocStreamTableProps {
  indicators: Indicator[];
  onInvestigate: (ioc: string) => void;
  isLoading?: boolean;
}

export function IocStreamTable({
  indicators,
  onInvestigate,
  isLoading = false,
}: IocStreamTableProps) {
  const [search, setSearch] = useState('');
  const [selectedType, setSelectedType] = useState<string>('all');
  const [defangEnabled, setDefangEnabled] = useState(true);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const filtered = useMemo(() => {
    return indicators.filter((ioc) => {
      const matchesType =
        selectedType === 'all' || ioc.type.toLowerCase() === selectedType.toLowerCase();
      const matchesSearch =
        !search ||
        ioc.value.toLowerCase().includes(search.toLowerCase()) ||
        ioc.malware_family.toLowerCase().includes(search.toLowerCase()) ||
        ioc.threat_type.toLowerCase().includes(search.toLowerCase()) ||
        ioc.tags.some((t) => t.toLowerCase().includes(search.toLowerCase()));
      return matchesType && matchesSearch;
    });
  }, [indicators, selectedType, search]);

  const copyToClipboard = (val: string, id: string) => {
    const textToCopy = defangEnabled ? defangIndicator(val) : val;
    navigator.clipboard.writeText(textToCopy);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  const types: { label: string; value: string }[] = [
    { label: 'ALL', value: 'all' },
    { label: 'IPv4', value: 'ipv4' },
    { label: 'SHA256', value: 'sha256' },
    { label: 'URL', value: 'url' },
    { label: 'DOMAIN', value: 'domain' },
  ];

  return (
    <CyberCard
      title="Live IOC Firehose"
      subtitle={`Streaming threat telemetry • ${filtered.length} visible`}
      badge="STREAM"
      headerAction={
        <div className="flex items-center gap-2">
          <label className="flex items-center gap-1.5 cursor-pointer text-[11px] font-mono text-zinc-400 select-none">
            <input
              type="checkbox"
              checked={defangEnabled}
              onChange={(e) => setDefangEnabled(e.target.checked)}
              className="accent-[#a855f7] rounded-none cursor-pointer"
            />
            <span>Defang IOCs</span>
          </label>
        </div>
      }
    >
      {/* Controls row */}
      <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
        {/* Search */}
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-zinc-500" />
          <input
            type="text"
            placeholder="Filter by hash, IP, malware, tag..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full pl-9 pr-3 py-1.5 bg-[#08060f] border border-[rgba(168,85,247,0.2)] focus:border-[#a855f7] outline-none text-xs font-mono text-zinc-200 placeholder-zinc-600 transition-colors"
          />
        </div>

        {/* Type Filter Buttons */}
        <div className="flex items-center gap-1">
          {types.map((t) => (
            <button
              key={t.value}
              onClick={() => setSelectedType(t.value)}
              className={`px-2.5 py-1 font-mono text-[10px] tracking-wider uppercase border transition-colors ${
                selectedType === t.value
                  ? 'bg-[#a855f7]/20 border-[#a855f7] text-[#e9d5ff] shadow-[0_0_8px_rgba(168,85,247,0.3)]'
                  : 'bg-[#08060f] border-zinc-800 text-zinc-500 hover:text-zinc-300 hover:border-zinc-700'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {/* Table container */}
      <div className="overflow-x-auto border border-[rgba(168,85,247,0.15)] bg-[#07050d]">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-[rgba(168,85,247,0.2)] bg-[#0b0916] text-[10px] font-mono uppercase tracking-wider text-zinc-400">
              <th className="py-2.5 px-3">Indicator</th>
              <th className="py-2.5 px-3">Type</th>
              <th className="py-2.5 px-3">Threat / Malware</th>
              <th className="py-2.5 px-3">Severity</th>
              <th className="py-2.5 px-3">Feed Source</th>
              <th className="py-2.5 px-3">Last Seen</th>
              <th className="py-2.5 px-3 text-right">Triage</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[rgba(168,85,247,0.08)] font-mono text-xs">
            {isLoading ? (
              <tr>
                <td colSpan={7} className="py-8 text-center text-zinc-500">
                  <div className="flex items-center justify-center gap-2">
                    <span className="w-2 h-2 rounded-full bg-[#a855f7] animate-ping" />
                    <span>Syncing feed stream...</span>
                  </div>
                </td>
              </tr>
            ) : filtered.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-8 text-center text-zinc-500">
                  No threat indicators matching query.
                </td>
              </tr>
            ) : (
              filtered.map((ioc) => {
                const displayValue = defangEnabled
                  ? defangIndicator(ioc.value)
                  : ioc.value;
                const isCopied = copiedId === ioc.id;

                return (
                  <tr
                    key={ioc.id}
                    className="hover:bg-[#120f22]/70 transition-colors group"
                  >
                    <td className="py-2 px-3 font-mono text-xs max-w-[320px]">
                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => copyToClipboard(ioc.value, ioc.id)}
                          className="text-zinc-500 hover:text-[#c084fc] transition-colors p-1"
                          title="Copy Indicator"
                        >
                          {isCopied ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="w-3.5 h-3.5 opacity-60 group-hover:opacity-100" />
                          )}
                        </button>
                        <span
                          className="truncate text-zinc-200 select-all font-mono"
                          title={ioc.value}
                        >
                          {displayValue}
                        </span>
                      </div>
                    </td>
                    <td className="py-2 px-3 text-[11px] uppercase tracking-wider text-zinc-400">
                      <span className="px-1.5 py-0.5 bg-zinc-900 border border-zinc-800 text-[10px]">
                        {ioc.type}
                      </span>
                    </td>
                    <td className="py-2 px-3">
                      <div className="flex flex-col">
                        <span className="font-semibold text-zinc-100">
                          {ioc.malware_family || 'Generic Suspicious'}
                        </span>
                        <span className="text-[10px] text-zinc-500 tracking-tight">
                          {ioc.threat_type}
                        </span>
                      </div>
                    </td>
                    <td className="py-2 px-3">
                      <SeverityTag severity={ioc.severity} />
                    </td>
                    <td className="py-2 px-3">
                      <span className="text-[11px] text-zinc-400 uppercase tracking-tight">
                        {ioc.source.replace('_', ' ')}
                      </span>
                    </td>
                    <td className="py-2 px-3 text-[11px] text-zinc-500 whitespace-nowrap">
                      {formatTimeAgo(ioc.last_seen)}
                    </td>
                    <td className="py-2 px-3 text-right">
                      <button
                        onClick={() => onInvestigate(ioc.value)}
                        className="inline-flex items-center gap-1 px-2 py-1 bg-[#151126] hover:bg-[#a855f7]/20 border border-[rgba(168,85,247,0.3)] hover:border-[#a855f7] text-[#c084fc] text-[10px] uppercase font-mono tracking-wider transition-colors"
                      >
                        <span>PIVOT</span>
                        <ExternalLink className="w-2.5 h-2.5" />
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </CyberCard>
  );
}
