'use client';

import React from 'react';
import { Keyboard } from 'lucide-react';
import { SHORTCUTS } from '@/lib/shortcuts';
import { Modal } from './Modal';

/** "?" overlay listing every keyboard shortcut. */
export function ShortcutsModal({ isOpen, onClose }: { isOpen: boolean; onClose: () => void }) {
  return (
    <Modal isOpen={isOpen} onClose={onClose} title="Keyboard Shortcuts" icon={<Keyboard className="w-4 h-4 text-telemetry" />} className="max-w-2xl">
      <div className="grid gap-5 sm:grid-cols-2">
        {SHORTCUTS.map((g) => (
          <section key={g.title} className={g.title === 'Global' ? 'sm:row-span-2' : ''}>
            <h3 className="mb-2 font-mono text-[10px] uppercase tracking-wider text-telemetry">{g.title}</h3>
            <ul className="space-y-1.5">
              {g.items.map((s) => (
                <li key={s.label} className="flex items-center justify-between gap-3 text-xs">
                  <span className="text-zinc-400">{s.label}</span>
                  <span className="flex gap-1 shrink-0">
                    {s.keys.map((k) => (
                      <kbd key={k} className="min-w-6 px-1.5 py-0.5 text-center border border-violet-dim bg-void-deep font-mono text-[10px] text-zinc-200">
                        {k}
                      </kbd>
                    ))}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
    </Modal>
  );
}
