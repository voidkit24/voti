import React from 'react';
import { SeverityLevel } from '@/types/contracts';
import { getSeverityStyle, cn } from '@/lib/utils';

interface SeverityTagProps {
  severity: SeverityLevel;
  className?: string;
  showDot?: boolean;
}

export function SeverityTag({ severity, className, showDot = true }: SeverityTagProps) {
  const styles = getSeverityStyle(severity);

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 px-2 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wider border',
        styles.badge,
        styles.glow,
        className
      )}
    >
      {showDot && (
        <span className={cn('w-1.5 h-1.5 rounded-full', styles.indicator)} />
      )}
      {severity}
    </span>
  );
}
