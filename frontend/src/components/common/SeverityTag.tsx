import React from 'react';
import { SeverityLevel } from '@/types/contracts';
import { getSeverityStyle, cn } from '@/lib/utils';

interface SeverityTagProps {
  severity: SeverityLevel;
  className?: string;
  showDot?: boolean;
  /** Three-letter label (CRI, HIG, MED, LOW, INF) for dense tables. */
  compact?: boolean;
}

export function SeverityTag({ severity, className, showDot = true, compact = false }: SeverityTagProps) {
  const styles = getSeverityStyle(severity);

  return (
    <span
      title={severity}
      className={cn(
        'inline-flex items-center gap-1.5 font-mono text-[10px] font-bold uppercase tracking-wider border',
        compact ? 'px-1 py-0' : 'px-2 py-0.5',
        styles.badge,
        !compact && styles.glow,
        className,
      )}
    >
      {showDot && !compact && <span className={cn('w-1.5 h-1.5 rounded-full', styles.indicator)} />}
      {compact ? severity.slice(0, 3) : severity}
    </span>
  );
}
