import React from 'react';
import { cn } from '@/lib/utils';

interface TelemetryBadgeProps {
  label: string;
  value: string | number;
  unit?: string;
  statusDot?: 'healthy' | 'warning' | 'alert' | 'offline';
  className?: string;
}

export function TelemetryBadge({
  label,
  value,
  unit,
  statusDot,
  className,
}: TelemetryBadgeProps) {
  const dotColor = {
    healthy: 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.6)]',
    warning: 'bg-yellow-400 shadow-[0_0_8px_rgba(250,204,21,0.6)]',
    alert: 'bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.7)]',
    offline: 'bg-zinc-500',
  }[statusDot || 'healthy'];

  return (
    <div
      className={cn(
        'flex items-center gap-2.5 px-3 py-1.5 bg-[#090710] border border-[rgba(168,85,247,0.2)]',
        'hover:border-[#a855f7]/40 transition-colors',
        className
      )}
    >
      {statusDot && (
        <span className={cn('w-2 h-2 rounded-full animate-pulse', dotColor)} />
      )}
      <div className="flex flex-col">
        <span className="font-mono text-[9px] uppercase tracking-wider text-zinc-500">
          {label}
        </span>
        <div className="flex items-baseline gap-1 font-mono">
          <span className="text-xs font-bold text-zinc-100">{value}</span>
          {unit && <span className="text-[10px] text-zinc-400">{unit}</span>}
        </div>
      </div>
    </div>
  );
}
