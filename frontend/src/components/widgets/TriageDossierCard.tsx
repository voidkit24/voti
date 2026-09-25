'use client';

import React, { useState } from 'react';
import { AlertTriangle, ShieldAlert, ShieldCheck, Terminal } from 'lucide-react';
import type { TriageVerdict, Verdict } from '@/types/contracts';
import { CopyButton } from '@/components/common/CopyButton';
import { ScoreDial } from '@/components/common/ScoreDial';
import { cn, feedName, formatTimeAgo, typeLabel } from '@/lib/utils';

const VERDICT_STYLE: Record<Verdict, { box: string; text: string; icon: React.ReactNode }> = {
  MALICIOUS: {
    box: 'border-red-500/80 bg-red-950/40 shadow-[0_0_24px_rgba(239,68,68,0.35)]',
    text: 'text-red-400 drop-shadow-[0_0_8px_rgba(239,68,68,0.8)]',
    icon: <ShieldAlert className="w-7 h-7 text-red-500 animate-pulse" />,
  },
  SUSPICIOUS: {
    box: 'border-orange-500/80 bg-orange-950/30 shadow-[0_0_20px_rgba(249,115,22,0.3)]',
    text: 'text-orange-400',
    icon: <AlertTriangle className="w-7 h-7 text-orange-500" />,
  },
  SAFE: {
    box: 'border-emerald-500/80 bg-emerald-950/30 shadow-[0_0_20px_rgba(16,185,129,0.3)]',
    text: 'text-emerald-400',
    icon: <ShieldCheck className="w-7 h-7 text-emerald-500" />,
  },
  UNKNOWN: {
    box: 'border-slate-600 bg-slate-900/40',
    text: 'text-slate-400',
    icon: <Terminal className="w-7 h-7 text-slate-400" />,
  },
};

const ARTIFACTS = [
  { key: 'suricata_rule', tab: 'Suricata Rule', copy: 'Copy Suricata Rule' },
  { key: 'iptables_command', tab: 'iptables Drop', copy: 'Copy iptables Command' },
  { key: 'incident_summary_md', tab: 'Incident Markdown', copy: 'Copy Markdown Summary' },
] as const;

interface TriageDossierCardProps {
  verdict: TriageVerdict;
  isLive: boolean;
  /** Compact mode stacks sections for narrow grid tiles. */
  compact?: boolean;
}

/** Verdict banner, score dial, defanged IOC and one-click defensive artifacts. */
export function TriageDossierCard({ verdict: v, isLive, compact = false }: TriageDossierCardProps) {
  const [tab, setTab] = useState<(typeof ARTIFACTS)[number]['key']>('suricata_rule');
  const style = VERDICT_STYLE[v.verdict];
  const artifact = ARTIFACTS.find((a) => a.key === tab)!;
  const abuse = v.enrichment.abuseipdb;
  const geo = v.enrichment.geo;

  return (
    <div className="flex flex-col gap-3 font-mono text-xs">
      {!isLive && (
        <div className="px-2 py-1 border border-amber-500/40 bg-amber-950/20 text-amber-300 text-[10px]">
          DEMO MODE — verdict computed from the embedded sample dataset, not live intelligence.
        </div>
      )}

      {/* Verdict banner */}
      <div className={cn('p-3 border flex items-center gap-4', style.box, compact && 'flex-wrap')}>
        <ScoreDial score={v.composite_score} verdict={v.verdict} size={compact ? 76 : 92} />
        <div className="flex-1 min-w-0 space-y-1.5">
          <div className="flex items-center gap-2">
            {style.icon}
            <span className={cn('font-black tracking-[0.2em]', compact ? 'text-xl' : 'text-3xl', style.text)}>{v.verdict}</span>
          </div>
          <div className="text-[11px] text-zinc-400">
            {typeLabel(v.detected_type)} · {v.matched_feeds.length} feed match{v.matched_feeds.length === 1 ? '' : 'es'}
            {v.last_detected && <> · last seen {formatTimeAgo(v.last_detected)}</>}
          </div>
          <div className="flex items-center gap-2 min-w-0">
            <code className="px-2 py-1 bg-black/50 border border-zinc-800 text-zinc-100 truncate select-all" title={v.defanged}>
              {v.defanged}
            </code>
            <CopyButton text={v.defanged} label="Copy Defanged" copiedLabel="Copied" />
          </div>
        </div>
      </div>

      {/* Feeds, malware, enrichment */}
      <div className={cn('grid gap-3', compact ? 'grid-cols-1' : 'grid-cols-1 md:grid-cols-2')}>
        <section className="p-3 bg-void-deep border border-violet-dim space-y-2">
          <h4 className="text-[10px] font-bold uppercase tracking-wider text-telemetry">Matched Threat Feeds</h4>
          {v.matched_feeds.length === 0 ? (
            <p className="text-zinc-500 text-[11px]">Not listed in any indexed feed.</p>
          ) : (
            v.matched_feeds.map((m, i) => (
              <div key={i} className="p-2 bg-void-surface border border-zinc-800">
                <div className="flex justify-between text-zinc-200 font-semibold uppercase text-[11px]">
                  <span>{feedName(m.feed)}</span>
                  <span className="text-violet-neon">{m.confidence}% conf</span>
                </div>
                <p className="mt-1 text-[11px] text-zinc-400 font-sans">{m.details}</p>
              </div>
            ))
          )}
          {v.associated_malware.length > 0 && (
            <div className="flex flex-wrap gap-1.5 pt-1">
              {v.associated_malware.map((f) => (
                <span key={f} className="px-1.5 py-0.5 border border-red-500/40 bg-red-950/30 text-red-300 text-[10px] uppercase">
                  {f}
                </span>
              ))}
              {v.threat_categories.map((c) => (
                <span key={c} className="px-1.5 py-0.5 border border-violet-dim text-telemetry text-[10px] uppercase">
                  {c}
                </span>
              ))}
            </div>
          )}
        </section>

        <section className="p-3 bg-void-deep border border-violet-dim space-y-2">
          <h4 className="text-[10px] font-bold uppercase tracking-wider text-telemetry">Enrichment</h4>
          {!geo && !abuse && !v.enrichment.otx && <p className="text-zinc-500 text-[11px]">No enrichment applies to this indicator type.</p>}
          {geo && (
            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-[11px]">
              <dt className="text-zinc-500">Country</dt>
              <dd className="text-zinc-200 truncate">{geo.country ? `${geo.country} (${geo.country_code})` : '—'}</dd>
              <dt className="text-zinc-500">ASN</dt>
              <dd className="text-zinc-200 truncate">{geo.asn || '—'}</dd>
              <dt className="text-zinc-500">Org</dt>
              <dd className="text-zinc-200 truncate">{geo.org || '—'}</dd>
            </dl>
          )}
          {abuse && (
            <div className="text-[11px] flex flex-wrap justify-between gap-2 border-t border-zinc-800 pt-2">
              <span className="text-zinc-500">AbuseIPDB</span>
              <span className="text-orange-300 font-bold">
                {abuse.abuse_confidence_score}% · {abuse.total_reports} reports
              </span>
              {abuse.note && <span className="w-full text-[10px] text-amber-400/80">{abuse.note}</span>}
            </div>
          )}
          {v.enrichment.otx && (
            <div className="text-[11px] flex justify-between border-t border-zinc-800 pt-2">
              <span className="text-zinc-500">AlienVault OTX</span>
              <span className="text-zinc-200">{v.enrichment.otx.pulse_count} pulses</span>
            </div>
          )}
        </section>
      </div>

      {/* Defensive artifacts */}
      <section className="border border-violet-dim bg-void-deep">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-violet-dim bg-void-surface px-2">
          <div className="flex" role="tablist">
            {ARTIFACTS.map((a) => (
              <button
                key={a.key}
                role="tab"
                aria-selected={tab === a.key}
                onClick={() => setTab(a.key)}
                className={cn(
                  'px-3 py-2 text-[10px] uppercase tracking-wider border-b-2 transition-colors',
                  tab === a.key ? 'border-violet-neon text-violet-100 font-bold' : 'border-transparent text-zinc-500 hover:text-zinc-300',
                )}
              >
                {a.tab}
              </button>
            ))}
          </div>
          <CopyButton text={v.defensive_artifacts[tab]} label={artifact.copy} copiedLabel="Copied to clipboard" />
        </div>
        <pre className="p-3 max-h-56 overflow-auto whitespace-pre-wrap break-all text-[11px] text-zinc-300">{v.defensive_artifacts[tab]}</pre>
      </section>
    </div>
  );
}
