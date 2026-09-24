import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';
import { SeverityLevel } from '@/types/contracts';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function defangIndicator(val: string): string {
  if (!val) return '';
  return val
    .replace(/^https?:\/\//, (match) => match.replace('http', 'hxxp'))
    .replace(/\./g, '[.]');
}

export function formatTimeAgo(isoString: string): string {
  try {
    const past = new Date(isoString).getTime();
    const diffSec = Math.floor((Date.now() - past) / 1000);
    if (diffSec < 60) return `${diffSec}s ago`;
    const diffMin = Math.floor(diffSec / 60);
    if (diffMin < 60) return `${diffMin}m ago`;
    const diffHours = Math.floor(diffMin / 60);
    if (diffHours < 24) return `${diffHours}h ago`;
    const diffDays = Math.floor(diffHours / 24);
    return `${diffDays}d ago`;
  } catch {
    return isoString;
  }
}

export function getSeverityStyle(severity: SeverityLevel) {
  switch (severity) {
    case 'critical':
      return {
        badge: 'bg-red-950/80 border-red-500/60 text-red-400',
        glow: 'shadow-[0_0_10px_rgba(239,68,68,0.2)]',
        indicator: 'bg-red-500',
      };
    case 'high':
      return {
        badge: 'bg-orange-950/80 border-orange-500/60 text-orange-400',
        glow: 'shadow-[0_0_10px_rgba(249,115,22,0.2)]',
        indicator: 'bg-orange-500',
      };
    case 'medium':
      return {
        badge: 'bg-yellow-950/80 border-yellow-500/60 text-yellow-400',
        glow: 'shadow-[0_0_10px_rgba(234,179,8,0.2)]',
        indicator: 'bg-yellow-500',
      };
    case 'low':
      return {
        badge: 'bg-cyan-950/80 border-cyan-500/60 text-cyan-400',
        glow: 'shadow-[0_0_10px_rgba(6,182,212,0.2)]',
        indicator: 'bg-cyan-400',
      };
    case 'info':
    default:
      return {
        badge: 'bg-zinc-900 border-zinc-700 text-zinc-400',
        glow: '',
        indicator: 'bg-zinc-500',
      };
  }
}
