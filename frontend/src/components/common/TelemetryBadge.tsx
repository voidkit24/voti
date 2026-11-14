import React from 'react';
import type { LucideIcon } from 'lucide-react';
import { cn } from '@/lib/utils';

interface TelemetryBadgeProps {
  icon: LucideIcon;
  value: string;
  /** Tooltip text explaining the metric. */
  label: string;
  tone?: 'default' | 'good' | 'warn';
  className?: string;
}

/** Compact icon + value telemetry chip; the label lives in the tooltip. */
export function TelemetryBadge({ icon: Icon, value, label, tone = 'default', className }: TelemetryBadgeProps) {
  return (
    <span
      data-tip={label}
      tabIndex={0}
      aria-label={`${label}: ${value}`}
      className={cn('inline-flex items-center gap-1.5 h-8 px-2 font-mono text-xs text-zinc-200 border border-transparent hover:border-violet-dim outline-none focus-visible:border-violet-neon', className)}
    >
      <Icon
        className={cn('w-3.5 h-3.5', tone === 'good' ? 'text-emerald-400' : tone === 'warn' ? 'text-amber-400' : 'text-violet-neon')}
        aria-hidden
      />
      {value}
    </span>
  );
}
