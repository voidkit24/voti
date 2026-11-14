'use client';

import React, { useEffect, useState } from 'react';
import { AlertTriangle, Clock, FileText, Flame, Globe, ShieldAlert, ShieldCheck, Terminal, TriangleAlert, type LucideIcon } from 'lucide-react';
import type { TriageVerdict, Verdict } from '@/types/contracts';
import { CopyButton } from '@/components/common/CopyButton';
import { ScoreDial } from '@/components/common/ScoreDial';
import { TypeIcon } from '@/components/common/TypeIcon';
import { isTyping } from '@/lib/shortcuts';
import { cn, copyText, feedName, formatTimeAgo, typeLabel } from '@/lib/utils';

const VERDICT_STYLE: Record<Verdict, { box: string; text: string; icon: React.ReactNode }> = {
  MALICIOUS: {
    box: 'border-red-500/80 bg-red-950/40 shadow-[0_0_24px_rgba(239,68,68,0.35)]',
    text: 'text-red-400 drop-shadow-[0_0_8px_rgba(239,68,68,0.8)]',
    icon: <ShieldAlert className="w-6 h-6 text-red-500 animate-pulse" />,
  },
  SUSPICIOUS: {
    box: 'border-orange-500/80 bg-orange-950/30 shadow-[0_0_20px_rgba(249,115,22,0.3)]',
    text: 'text-orange-400',
    icon: <AlertTriangle className="w-6 h-6 text-orange-500" />,
  },
  SAFE: {
    box: 'border-emerald-500/80 bg-emerald-950/30 shadow-[0_0_20px_rgba(16,185,129,0.3)]',
    text: 'text-emerald-400',
    icon: <ShieldCheck className="w-6 h-6 text-emerald-500" />,
  },
  UNKNOWN: {
    box: 'border-slate-600 bg-slate-900/40',
    text: 'text-slate-400',
    icon: <Terminal className="w-6 h-6 text-slate-400" />,
  },
};

type ArtifactKey = 'suricata_rule' | 'iptables_command' | 'incident_summary_md';
const ARTIFACTS: { key: ArtifactKey; tab: string; icon: LucideIcon; copy: string }[] = [
  { key: 'suricata_rule', tab: 'Suricata', icon: ShieldAlert, copy: 'Copy Suricata rule' },
  { key: 'iptables_command', tab: 'iptables', icon: Flame, copy: 'Copy iptables command' },
  { key: 'incident_summary_md', tab: 'Ticket', icon: FileText, copy: 'Copy Markdown ticket' },
];

interface TriageDossierCardProps {
  verdict: TriageVerdict;
  isLive: boolean;
  /** Compact mode stacks sections for narrow grid tiles. */
  compact?: boolean;
  /** Enables 1/2/3, C and D hotkeys (used by the Cmd+K modal only). */
  hotkeys?: boolean;
}

/** Verdict banner, score dial, defanged IOC and one-click defensive artifacts. */
export function TriageDossierCard({ verdict: v, isLive, compact = false, hotkeys = false }: TriageDossierCardProps) {
  const [tab, setTab] = useState<ArtifactKey>('suricata_rule');
  const [flash, setFlash] = useState<string | null>(null);
  const style = VERDICT_STYLE[v.verdict];
  const artifact = ARTIFACTS.find((a) => a.key === tab)!;
  const abuse = v.enrichment.abuseipdb;
  const geo = v.enrichment.geo;

  useEffect(() => {
    if (!hotkeys) return;
    const onKey = async (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey || isTyping(e)) return;
      const k = e.key.toLowerCase();
      if (k === '1' || k === '2' || k === '3') setTab(ARTIFACTS[Number(k) - 1].key);
      else if (k === 'c' || k === 'd') {
        const text = k === 'c' ? v.defensive_artifacts[tab] : v.defanged;
        setFlash((await copyText(text)) ? (k === 'c' ? `${artifact.tab} copied` : 'Defanged IOC copied') : 'Copy failed');
        setTimeout(() => setFlash(null), 1500);
      } else return;
      e.preventDefault();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [hotkeys, tab, v, artifact.tab]);

  return (
    <div className="flex flex-col gap-2.5 font-mono text-xs">
      {!isLive && (
        <div className="flex items-center gap-1.5 px-2 py-1 border border-amber-500/40 bg-amber-950/20 text-amber-300 text-[10px]">
          <TriangleAlert className="w-3 h-3" /> Demo data, not live intelligence
        </div>
      )}

      {/* Verdict banner */}
      <div className={cn('p-3 border flex items-center gap-3', style.box)}>
        <ScoreDial score={v.composite_score} verdict={v.verdict} size={compact ? 64 : 84} />
        <div className="flex-1 min-w-0 space-y-1.5">
          <div className="flex items-center gap-2">
            {style.icon}
            <span className={cn('font-black tracking-[0.2em]', compact ? 'text-lg' : 'text-2xl', style.text)}>{v.verdict}</span>
          </div>
          <div className="flex items-center gap-3 text-[11px] text-zinc-400">
            <span className="inline-flex items-center gap-1" title="Indicator type">
              <TypeIcon type={v.detected_type} className="w-3 h-3" /> {typeLabel(v.detected_type)}
            </span>
            {v.last_detected && (
              <span className="inline-flex items-center gap-1" title={`Last seen ${v.last_detected}`}>
                <Clock className="w-3 h-3" /> {formatTimeAgo(v.last_detected)}
              </span>
            )}
          </div>
          <div className="flex items-center gap-1.5 min-w-0">
            <code className="px-2 py-0.5 bg-black/50 border border-zinc-800 text-zinc-100 truncate select-all" title={v.defanged}>
              {v.defanged}
            </code>
            <CopyButton text={v.defanged} title={hotkeys ? 'Copy defanged IOC [D]' : 'Copy defanged IOC'} className="px-1.5" />
          </div>
        </div>
      </div>

      {/* Evidence */}
      <div className={cn('grid gap-2.5', compact ? 'grid-cols-1' : 'grid-cols-1 md:grid-cols-2')}>
        <section className="p-2.5 bg-void-deep border border-violet-dim/70 space-y-1.5" aria-label="Matched feeds">
          {v.matched_feeds.length === 0 ? (
            <p className="text-zinc-500 text-[11px]">No feed lists this indicator.</p>
          ) : (
            v.matched_feeds.map((m, i) => (
              <div key={i}>
                <div className="flex justify-between text-[11px]">
                  <span className="text-zinc-200 font-semibold">{feedName(m.feed)}</span>
                  <span className="text-violet-neon" title="Feed confidence">
                    {m.confidence}%
                  </span>
                </div>
                <p className="text-[10px] text-zinc-500 font-sans leading-snug">{m.details}</p>
              </div>
            ))
          )}
          {(v.associated_malware.length > 0 || v.threat_categories.length > 0) && (
            <div className="flex flex-wrap gap-1 pt-1">
              {v.associated_malware.map((f) => (
                <span key={f} className="px-1 border border-red-500/40 text-red-300 text-[10px]">
                  {f}
                </span>
              ))}
              {v.threat_categories.map((c) => (
                <span key={c} className="px-1 border border-violet-dim text-telemetry text-[10px]">
                  {c}
                </span>
              ))}
            </div>
          )}
        </section>

        {(geo || abuse || v.enrichment.otx) && (
          <section className="p-2.5 bg-void-deep border border-violet-dim/70 space-y-1.5 text-[11px]" aria-label="Enrichment">
            {geo && (
              <div className="flex items-start gap-2" title="Location / network">
                <Globe className="w-3.5 h-3.5 text-violet-neon mt-0.5 shrink-0" />
                <span className="text-zinc-300 min-w-0">
                  {geo.country ? `${geo.country} (${geo.country_code})` : 'Unknown country'}
                  <span className="block text-zinc-500 truncate">{[geo.asn, geo.org].filter(Boolean).join(' · ') || '—'}</span>
                </span>
              </div>
            )}
            {abuse && (
              <div className="flex items-center justify-between gap-2" title={abuse.note ?? 'AbuseIPDB reputation'}>
                <span className="text-zinc-500">AbuseIPDB{abuse.note ? ' (demo)' : ''}</span>
                <span className="text-orange-300 font-bold">
                  {abuse.abuse_confidence_score}% · {abuse.total_reports} reports
                </span>
              </div>
            )}
            {v.enrichment.otx && (
              <div className="flex items-center justify-between gap-2">
                <span className="text-zinc-500">OTX</span>
                <span className="text-zinc-200">{v.enrichment.otx.pulse_count} pulses</span>
              </div>
            )}
          </section>
        )}
      </div>

      {/* Defensive artifacts */}
      <section className="border border-violet-dim/70 bg-void-deep" aria-label="Defensive artifacts">
        <div className="flex items-center justify-between gap-2 border-b border-violet-dim/70 bg-void-surface pl-1 pr-1.5">
          <div className="flex" role="tablist">
            {ARTIFACTS.map((a, i) => {
              const Icon = a.icon;
              return (
                <button
                  key={a.key}
                  role="tab"
                  aria-selected={tab === a.key}
                  onClick={() => setTab(a.key)}
                  title={hotkeys ? `${a.tab} [${i + 1}]` : a.tab}
                  className={cn(
                    'inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[10px] uppercase tracking-wider border-b-2 transition-colors',
                    tab === a.key ? 'border-violet-neon text-violet-100' : 'border-transparent text-zinc-500 hover:text-zinc-300',
                  )}
                >
                  <Icon className="w-3.5 h-3.5" /> {a.tab}
                </button>
              );
            })}
          </div>
          <span className="flex items-center gap-2">
            {flash && <span className="text-[10px] text-emerald-400">{flash}</span>}
            <CopyButton text={v.defensive_artifacts[tab]} label="Copy" title={hotkeys ? `${artifact.copy} [C]` : artifact.copy} />
          </span>
        </div>
        <pre className="p-2.5 max-h-52 overflow-auto whitespace-pre-wrap break-all text-[11px] text-zinc-300">{v.defensive_artifacts[tab]}</pre>
      </section>
    </div>
  );
}
