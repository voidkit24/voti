import React from 'react';
import { cn } from '@/lib/utils';

interface IconButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  /** Tooltip and accessible name. */
  label: string;
  active?: boolean;
  /** Anchor the tooltip to the right edge (for buttons near the viewport edge). */
  tipRight?: boolean;
}

/** Square icon-only button with a styled tooltip. */
export function IconButton({ label, active, tipRight, className, children, ...rest }: IconButtonProps) {
  return (
    <button
      type="button"
      aria-label={label}
      data-tip={label}
      data-tip-align={tipRight ? 'right' : undefined}
      aria-pressed={active}
      className={cn(
        'inline-flex items-center justify-center gap-1 h-8 min-w-8 px-2 border transition-colors disabled:opacity-40',
        active
          ? 'border-violet-neon bg-violet-neon/15 text-violet-100 shadow-[0_0_10px_rgba(168,85,247,0.3)]'
          : 'border-violet-dim/70 text-zinc-400 hover:text-telemetry hover:border-violet-neon/70 bg-void-surface',
        className,
      )}
      {...rest}
    >
      {children}
    </button>
  );
}
