import React, { useState, useEffect, useCallback } from 'react';
import { TriageVerdict } from '@/types/contracts';
import { lookupIoc } from '@/lib/api';
import {
  Search,
  X,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Copy,
  Check,
  Terminal,
} from 'lucide-react';

interface QuickLookupModalProps {
  isOpen: boolean;
  onClose: () => void;
  initialQuery?: string;
}

export function QuickLookupModal({
  isOpen,
  onClose,
  initialQuery = '',
}: QuickLookupModalProps) {
  const [query, setQuery] = useState(initialQuery);
  const [verdict, setVerdict] = useState<TriageVerdict | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [activeTab, setActiveTab] = useState<'suricata' | 'iptables' | 'markdown'>('suricata');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const handleSearch = useCallback(async (valToSearch?: string) => {
    const target = (valToSearch !== undefined ? valToSearch : query).trim();
    if (!target) return;
    setIsLoading(true);
    try {
      const { data } = await lookupIoc(target);
      setVerdict(data);
    } finally {
      setIsLoading(false);
    }
  }, [query]);

  useEffect(() => {
    if (initialQuery) {
      setQuery(initialQuery);
      handleSearch(initialQuery);
    }
  }, [initialQuery, handleSearch]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        onClose();
      }
    };
    if (isOpen) window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const verdictStyles = {
    MALICIOUS: {
      border: 'border-red-500/80',
      bg: 'bg-red-950/40',
      text: 'text-red-400',
      glow: 'shadow-[0_0_20px_rgba(239,68,68,0.3)]',
      icon: <ShieldAlert className="w-5 h-5 text-red-500 animate-pulse" />,
    },
    SUSPICIOUS: {
      border: 'border-amber-500/80',
      bg: 'bg-amber-950/40',
      text: 'text-amber-400',
      glow: 'shadow-[0_0_20px_rgba(245,158,11,0.3)]',
      icon: <AlertTriangle className="w-5 h-5 text-amber-500" />,
    },
    SAFE: {
      border: 'border-emerald-500/80',
      bg: 'bg-emerald-950/40',
      text: 'text-emerald-400',
      glow: 'shadow-[0_0_20px_rgba(16,185,129,0.3)]',
      icon: <ShieldCheck className="w-5 h-5 text-emerald-500" />,
    },
    UNKNOWN: {
      border: 'border-zinc-700',
      bg: 'bg-zinc-900/40',
      text: 'text-zinc-400',
      glow: '',
      icon: <Terminal className="w-5 h-5 text-zinc-400" />,
    },
  }[verdict?.verdict || 'UNKNOWN'];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-150">
      <div className="relative w-full max-w-3xl bg-[#0c0a14] border border-[#a855f7]/50 shadow-[0_0_40px_rgba(168,85,247,0.25)] flex flex-col max-h-[90vh]">
        {/* Header bar */}
        <div className="flex items-center justify-between px-4 py-3 border-b border-[rgba(168,85,247,0.2)] bg-[#07050d]">
          <div className="flex items-center gap-2">
            <span className="w-2.5 h-2.5 bg-[#a855f7] shadow-[0_0_8px_#a855f7]" />
            <h2 className="font-mono text-xs font-bold uppercase tracking-wider text-zinc-100">
              VOTI // SOC IOC Triage Dossier
            </h2>
          </div>
          <button
            onClick={onClose}
            className="p-1 text-zinc-500 hover:text-zinc-200 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Search input bar */}
        <div className="p-4 border-b border-[rgba(168,85,247,0.15)] bg-[#090712]">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleSearch();
            }}
            className="relative flex items-center gap-2"
          >
            <div className="relative flex-1">
              <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-[#c084fc]" />
              <input
                type="text"
                autoFocus
                placeholder="Enter IPv4, Domain, SHA256 Hash, URL, or CVE to triage..."
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                className="w-full pl-9 pr-3 py-2 bg-[#05040a] border border-[rgba(168,85,247,0.3)] focus:border-[#a855f7] outline-none font-mono text-xs text-zinc-100 placeholder-zinc-600 transition-colors"
              />
            </div>
            <button
              type="submit"
              disabled={isLoading}
              className="px-4 py-2 bg-[#a855f7] hover:bg-[#9333ea] text-white font-mono text-xs font-bold uppercase tracking-wider transition-colors disabled:opacity-50"
            >
              {isLoading ? 'Querying...' : 'Triage'}
            </button>
          </form>
        </div>

        {/* Results Body */}
        <div className="p-4 overflow-y-auto space-y-4">
          {verdict ? (
            <>
              {/* Verdict Banner */}
              <div
                className={`p-3.5 border flex items-center justify-between gap-4 ${verdictStyles.border} ${verdictStyles.bg} ${verdictStyles.glow}`}
              >
                <div className="flex items-center gap-3">
                  {verdictStyles.icon}
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs text-zinc-400 uppercase">
                        Triage Verdict:
                      </span>
                      <span
                        className={`font-mono text-sm font-black tracking-widest uppercase ${verdictStyles.text}`}
                      >
                        {verdict.verdict}
                      </span>
                    </div>
                    <span className="font-mono text-[11px] text-zinc-400">
                      Detected: {verdict.detected_type.toUpperCase()} • Defanged:{' '}
                      <span className="text-zinc-200 font-bold select-all">
                        {verdict.defanged}
                      </span>
                    </span>
                  </div>
                </div>

                <div className="flex items-center gap-3">
                  <button
                    onClick={() => handleCopy(verdict.defanged, 'defanged')}
                    className="flex items-center gap-1.5 px-2.5 py-1 bg-black/50 border border-zinc-700 hover:border-zinc-500 font-mono text-[10px] text-zinc-300 transition-colors"
                  >
                    {copiedKey === 'defanged' ? (
                      <Check className="w-3 h-3 text-emerald-400" />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                    <span>Copy Defanged</span>
                  </button>

                  <div className="text-right font-mono">
                    <span className="text-[9px] uppercase tracking-wider text-zinc-400 block">
                      Risk Score
                    </span>
                    <span
                      className={`text-lg font-black ${
                        verdict.composite_score >= 75
                          ? 'text-red-400'
                          : verdict.composite_score >= 40
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                      }`}
                    >
                      {verdict.composite_score}
                      <span className="text-xs text-zinc-500">/100</span>
                    </span>
                  </div>
                </div>
              </div>

              {/* Feed Matches & Enrichment */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-xs">
                {/* Feeds */}
                <div className="p-3 bg-[#08060f] border border-[rgba(168,85,247,0.18)] flex flex-col gap-2">
                  <span className="text-[10px] font-bold uppercase tracking-wider text-[#c084fc]">
                    Matched Feed Intelligence
                  </span>
                  {verdict.matched_feeds.length > 0 ? (
                    verdict.matched_feeds.map((m, idx) => (
                      <div
                        key={idx}
                        className="p-2 bg-[#0c0a16] border border-zinc-800 text-[11px] flex flex-col gap-1"
                      >
                        <div className="flex items-center justify-between text-zinc-300 font-semibold uppercase">
                          <span>{m.feed.replace('_', ' ')}</span>
                          <span className="text-[#a855f7]">{m.confidence}% Conf</span>
                        </div>
                        <p className="text-[10px] text-zinc-400 font-sans">
                          {m.details}
                        </p>
                      </div>
                    ))
                  ) : (
                    <span className="text-zinc-500 text-[11px]">
                      No immediate match in active C2 blocklists.
                    </span>
                  )}
                </div>

                {/* Enrichment */}
                <div className="p-3 bg-[#08060f] border border-[rgba(168,85,247,0.18)] flex flex-col gap-2">
                  <span className="text-[10px] font-bold uppercase tracking-wider text-[#c084fc]">
                    Infrastructure & Geolocation
                  </span>
                  {verdict.enrichment?.geo && (
                    <div className="p-2 bg-[#0c0a16] border border-zinc-800 text-[11px] space-y-1">
                      <div className="flex justify-between">
                        <span className="text-zinc-500">Country:</span>
                        <span className="text-zinc-200">
                          {verdict.enrichment.geo.country} ({verdict.enrichment.geo.country_code})
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-zinc-500">Autonomous System:</span>
                        <span className="text-zinc-200">{verdict.enrichment.geo.asn}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-zinc-500">Organization:</span>
                        <span className="text-zinc-200 truncate max-w-[180px]">
                          {verdict.enrichment.geo.org}
                        </span>
                      </div>
                    </div>
                  )}

                  {verdict.enrichment?.abuseipdb && (
                    <div className="p-2 bg-[#0c0a16] border border-zinc-800 text-[11px] flex justify-between">
                      <span className="text-zinc-500">AbuseIPDB Reports:</span>
                      <span className="text-amber-400 font-bold">
                        {verdict.enrichment.abuseipdb.total_reports} reports (
                        {verdict.enrichment.abuseipdb.abuse_confidence_score}% abuse score)
                      </span>
                    </div>
                  )}
                </div>
              </div>

              {/* 1-Click Defensive Artifacts */}
              <div className="border border-[rgba(168,85,247,0.2)] bg-[#08060f]">
                <div className="flex items-center justify-between border-b border-[rgba(168,85,247,0.15)] bg-[#0c0a16] px-3">
                  <div className="flex items-center gap-1">
                    {(['suricata', 'iptables', 'markdown'] as const).map((tab) => (
                      <button
                        key={tab}
                        onClick={() => setActiveTab(tab)}
                        className={`px-3 py-2 font-mono text-[10px] uppercase tracking-wider border-b-2 transition-colors ${
                          activeTab === tab
                            ? 'border-[#a855f7] text-[#e9d5ff] font-bold bg-[#141026]'
                            : 'border-transparent text-zinc-500 hover:text-zinc-300'
                        }`}
                      >
                        {tab === 'suricata'
                          ? 'Suricata Rule'
                          : tab === 'iptables'
                          ? 'iptables Block'
                          : 'Incident Markdown'}
                      </button>
                    ))}
                  </div>

                  <button
                    onClick={() => {
                      const text =
                        activeTab === 'suricata'
                          ? verdict.defensive_artifacts.suricata_rule
                          : activeTab === 'iptables'
                          ? verdict.defensive_artifacts.iptables_command
                          : verdict.defensive_artifacts.incident_summary_md;
                      handleCopy(text, activeTab);
                    }}
                    className="flex items-center gap-1.5 px-2.5 py-1 bg-[#151126] border border-[#a855f7]/30 hover:border-[#a855f7] text-[#c084fc] font-mono text-[10px] uppercase tracking-wider transition-colors"
                  >
                    {copiedKey === activeTab ? (
                      <Check className="w-3 h-3 text-emerald-400" />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                    <span>Copy Artifact</span>
                  </button>
                </div>

                <div className="p-3 bg-[#05040a]">
                  <pre className="font-mono text-xs text-zinc-300 overflow-x-auto whitespace-pre-wrap select-all">
                    {activeTab === 'suricata' && verdict.defensive_artifacts.suricata_rule}
                    {activeTab === 'iptables' && verdict.defensive_artifacts.iptables_command}
                    {activeTab === 'markdown' && verdict.defensive_artifacts.incident_summary_md}
                  </pre>
                </div>
              </div>
            </>
          ) : (
            <div className="py-12 text-center text-zinc-500 font-mono text-xs">
              Enter any indicator above to perform sub-50ms multi-source correlation.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
