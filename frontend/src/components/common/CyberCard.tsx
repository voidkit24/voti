import React from 'react';
import { cn } from '@/lib/utils';

interface CyberCardProps extends React.HTMLAttributes<HTMLDivElement> {
  title?: string;
  subtitle?: string;
  badge?: string;
  accentTop?: boolean;
  headerAction?: React.ReactNode;
}

export function CyberCard({
  title,
  subtitle,
  badge,
  accentTop = true,
  headerAction,
  children,
  className,
  ...props
}: CyberCardProps) {
  return (
    <div
      className={cn(
        'relative bg-[#0c0a14] border border-[rgba(168,85,247,0.22)] transition-all duration-200',
        'hover:border-[rgba(168,85,247,0.45)] flex flex-col',
        accentTop && 'border-t-2 border-t-[#a855f7]/70',
        className
      )}
      {...props}
    >
      {(title || headerAction) && (
        <div className="flex items-center justify-between px-4 py-2.5 border-b border-[rgba(168,85,247,0.15)] bg-[#090710]/80">
          <div className="flex items-center gap-2.5">
            {badge && (
              <span className="font-mono text-[10px] tracking-wider uppercase px-1.5 py-0.5 bg-[#a855f7]/15 text-[#c084fc] border border-[#a855f7]/30">
                {badge}
              </span>
            )}
            <div>
              {title && (
                <h3 className="font-mono text-xs font-semibold tracking-wider uppercase text-zinc-200">
                  {title}
                </h3>
              )}
              {subtitle && (
                <p className="text-[11px] text-zinc-500 font-mono tracking-tight">{subtitle}</p>
              )}
            </div>
          </div>
          {headerAction && <div className="flex items-center gap-1.5">{headerAction}</div>}
        </div>
      )}
      <div className="p-4 flex-1 flex flex-col">{children}</div>
    </div>
  );
}
