import React from 'react';

/** Centered loading / error / empty message for widget bodies. */
export function WidgetStatus({ kind, children }: { kind: 'loading' | 'error' | 'empty'; children: React.ReactNode }) {
  return (
    <div className="flex-1 flex items-center justify-center gap-2 py-6 font-mono text-xs text-center">
      {kind === 'loading' && <span className="w-2 h-2 bg-violet-neon animate-ping" />}
      <span className={kind === 'error' ? 'text-red-400' : 'text-zinc-500'}>{children}</span>
    </div>
  );
}

/** Small "DEMO DATA" marker shown when a widget is served from the embedded dataset. */
export function DemoBadge({ show }: { show: boolean }) {
  if (!show) return null;
  return (
    <span className="px-1.5 py-0.5 border border-amber-500/40 text-amber-300 text-[9px] font-mono uppercase tracking-wider">
      demo data
    </span>
  );
}
