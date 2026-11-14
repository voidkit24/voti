'use client';

import React, { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { cn, copyText } from '@/lib/utils';

interface CopyButtonProps {
  text: string;
  label?: string;
  copiedLabel?: string;
  className?: string;
  title?: string;
  /** Replaces the default copy glyph (e.g. a shield for block rules). */
  icon?: React.ReactNode;
}

/** One-click clipboard button with a transient confirmation state. */
export function CopyButton({ text, label, copiedLabel = 'Copied', className, title, icon }: CopyButtonProps) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');

  const onClick = async (e: React.MouseEvent) => {
    e.stopPropagation();
    const ok = await copyText(text);
    setState(ok ? 'copied' : 'failed');
    setTimeout(() => setState('idle'), 1500);
  };

  const name = title ?? label ?? 'Copy to clipboard';
  return (
    <button
      type="button"
      onClick={onClick}
      title={name}
      aria-label={name}
      className={cn(
        'inline-flex items-center gap-1.5 px-2.5 py-1 border font-mono text-[10px] uppercase tracking-wider transition-colors',
        'bg-void-surface border-violet-dim text-telemetry hover:border-violet-neon hover:text-zinc-100',
        className,
      )}
    >
      {state === 'copied' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : (icon ?? <Copy className="w-3.5 h-3.5" />)}
      {label && <span>{state === 'copied' ? copiedLabel : state === 'failed' ? 'Copy failed' : label}</span>}
    </button>
  );
}
