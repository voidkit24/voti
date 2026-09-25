'use client';

import React, { useEffect } from 'react';
import { X } from 'lucide-react';
import { cn } from '@/lib/utils';

interface ModalProps {
  isOpen: boolean;
  onClose: () => void;
  title: string;
  icon?: React.ReactNode;
  /** Right-hand drawer instead of a centered dialog. */
  side?: boolean;
  className?: string;
  children: React.ReactNode;
}

/** Sharp-edged dialog shell; Esc and backdrop clicks close it. */
export function Modal({ isOpen, onClose, title, icon, side = false, className, children }: ModalProps) {
  useEffect(() => {
    if (!isOpen) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [isOpen, onClose]);

  if (!isOpen) return null;
  return (
    <div
      className={cn('fixed inset-0 z-50 flex bg-black/80 backdrop-blur-sm', side ? 'justify-end' : 'items-start justify-center p-4 pt-[8vh]')}
      onMouseDown={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        onMouseDown={(e) => e.stopPropagation()}
        className={cn(
          'flex flex-col bg-void-surface border border-violet-neon/50 shadow-[0_0_40px_rgba(168,85,247,0.25)]',
          side ? 'w-full max-w-md h-full border-y-0 border-r-0' : 'w-full max-w-3xl max-h-[85vh]',
          className,
        )}
      >
        <div className="flex items-center justify-between px-4 py-3 border-b border-violet-dim bg-void-deep">
          <div className="flex items-center gap-2">
            {icon ?? <span className="w-2.5 h-2.5 bg-violet-neon shadow-[0_0_8px_#a855f7]" />}
            <h2 className="font-mono text-xs font-bold uppercase tracking-wider text-zinc-100">VOTI {'//'} {title}</h2>
          </div>
          <button onClick={onClose} className="p-1 text-zinc-500 hover:text-zinc-200" aria-label="Close">
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-4 overflow-y-auto">{children}</div>
      </div>
    </div>
  );
}
