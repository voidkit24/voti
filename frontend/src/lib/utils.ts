import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';
import type { FeedSource, IndicatorType, SeverityLevel } from '@/types/contracts';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

/**
 * Defangs an IOC for safe display, matching the engine's rules: URL schemes
 * become hxxp(s) and only host dots are bracketed; IPs and domains get every
 * dot bracketed; hashes and CVE IDs are unchanged.
 */
export function defangIndicator(val: string, type?: IndicatorType): string {
  if (!val) return '';
  if (type === 'sha256' || type === 'md5' || type === 'cve') return val;
  const scheme = val.match(/^(https?|ftp):\/\//i);
  if (scheme) {
    const rest = val.slice(scheme[0].length);
    const hostEnd = rest.search(/[/?#]/);
    const host = hostEnd < 0 ? rest : rest.slice(0, hostEnd);
    const tail = hostEnd < 0 ? '' : rest.slice(hostEnd);
    const s = scheme[1].toLowerCase();
    const defScheme = s === 'https' ? 'hxxps' : s === 'http' ? 'hxxp' : 'fxp';
    return `${defScheme}://${host.replace(/\./g, '[.]')}${tail}`;
  }
  if (type === 'ipv6') return val.replace(/:/g, '[:]');
  return val.replace(/\./g, '[.]');
}

const NUM = new Intl.NumberFormat('en-US');

/** Locale-independent number formatting so server and client render identically. */
export function fmtNum(n: number): string {
  return NUM.format(n);
}

const COMPACT = new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 1 });

/** Short number for dense chips: 24070 -> "24.1K". */
export function fmtCompact(n: number): string {
  return COMPACT.format(n);
}

/** Relative time ("5m ago"); returns fallback for missing or invalid input. */
export function formatTimeAgo(iso: string | null | undefined, fallback = 'never'): string {
  if (!iso) return fallback;
  const past = new Date(iso).getTime();
  if (Number.isNaN(past)) return fallback;
  const diffSec = Math.max(0, Math.floor((Date.now() - past) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHours = Math.floor(diffMin / 60);
  if (diffHours < 24) return `${diffHours}h ago`;
  return `${Math.floor(diffHours / 24)}d ago`;
}

/** Whole days from today (UTC) until a YYYY-MM-DD date; negative when overdue. */
export function daysUntil(date: string): number {
  const target = Date.parse(`${date}T00:00:00Z`);
  const now = new Date();
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  return Math.round((target - today) / 86_400_000);
}

export function formatUptime(seconds: number): string {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${seconds % 60}s`;
}

const FEED_NAMES: Record<string, string> = {
  cisa_kev: 'CISA KEV',
  threatfox: 'ThreatFox',
  urlhaus: 'URLhaus',
  feodo_tracker: 'Feodo Tracker',
  alienvault_otx: 'AlienVault OTX',
  abuseipdb: 'AbuseIPDB',
};

export function feedName(source: FeedSource | string): string {
  return FEED_NAMES[source] ?? source;
}

const TYPE_LABELS: Record<IndicatorType, string> = {
  ipv4: 'IPv4',
  ipv6: 'IPv6',
  domain: 'Domain',
  url: 'URL',
  sha256: 'SHA256',
  md5: 'MD5',
  cve: 'CVE',
};

export function typeLabel(t: IndicatorType | string): string {
  return TYPE_LABELS[t as IndicatorType] ?? t.toUpperCase();
}

export function threatLabel(threatType: string): string {
  return threatType.replace(/_/g, ' ').replace(/\bc2\b/i, 'C2');
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

export function getSeverityStyle(severity: SeverityLevel) {
  switch (severity) {
    case 'critical':
      return {
        badge: 'bg-red-950/80 border-severity-critical/60 text-red-400',
        glow: 'shadow-[0_0_10px_rgba(239,68,68,0.2)]',
        indicator: 'bg-severity-critical',
      };
    case 'high':
      return {
        badge: 'bg-orange-950/80 border-severity-high/60 text-orange-400',
        glow: 'shadow-[0_0_10px_rgba(249,115,22,0.2)]',
        indicator: 'bg-severity-high',
      };
    case 'medium':
      return {
        badge: 'bg-yellow-950/80 border-severity-medium/60 text-yellow-400',
        glow: 'shadow-[0_0_10px_rgba(234,179,8,0.2)]',
        indicator: 'bg-severity-medium',
      };
    case 'low':
      return {
        badge: 'bg-cyan-950/80 border-severity-low/60 text-cyan-400',
        glow: 'shadow-[0_0_10px_rgba(6,182,212,0.2)]',
        indicator: 'bg-severity-low',
      };
    case 'info':
    default:
      return {
        badge: 'bg-zinc-900 border-severity-info/60 text-zinc-400',
        glow: '',
        indicator: 'bg-severity-info',
      };
  }
}
