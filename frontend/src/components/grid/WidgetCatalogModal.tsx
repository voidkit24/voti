'use client';

import React from 'react';
import { Check, LayoutGrid, Plus, X } from 'lucide-react';
import { cn } from '@/lib/utils';
import { WIDGETS } from '@/lib/widgets';
import { useLayoutStore } from '@/store/useLayoutStore';
import { Modal } from '@/components/modals/Modal';

const CATEGORY_LABEL = {
  triage: 'Triage',
  intel: 'Threat Intel',
  infrastructure: 'Infrastructure',
  vulnerability: 'Vulnerability',
} as const;

/** "Add Widget" drawer: re-enable hidden widgets or remove visible ones. */
export function WidgetCatalogModal({ isOpen, onClose }: { isOpen: boolean; onClose: () => void }) {
  const visible = useLayoutStore((s) => s.visibleWidgets);
  const toggleWidget = useLayoutStore((s) => s.toggleWidget);

  return (
    <Modal isOpen={isOpen} onClose={onClose} title="Widget Catalog" icon={<LayoutGrid className="w-4 h-4 text-telemetry" />} side>
      <p className="font-mono text-[11px] text-zinc-500 mb-3">
        {visible.length} of {WIDGETS.length} widgets on the grid. Added widgets drop in at the bottom; drag them into place.
      </p>
      <div className="space-y-2">
        {WIDGETS.map((w) => {
          const on = visible.includes(w.id);
          return (
            <div key={w.id} className={cn('p-2.5 border flex items-center justify-between gap-3', on ? 'border-violet-neon/50 bg-[#140f26]' : 'border-violet-dim bg-void-deep')}>
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-bold text-zinc-200">{w.title}</span>
                  <span className="px-1 border border-zinc-800 text-[9px] font-mono text-zinc-500 uppercase">{CATEGORY_LABEL[w.category]}</span>
                </div>
                <p className="text-[11px] text-zinc-500 mt-0.5">{w.description}</p>
              </div>
              <button
                onClick={() => toggleWidget(w.id, !on)}
                className={cn(
                  'shrink-0 inline-flex items-center gap-1 px-2.5 py-1 border font-mono text-[10px] uppercase tracking-wider',
                  on ? 'border-zinc-700 text-zinc-400 hover:border-red-500/60 hover:text-red-400' : 'border-violet-neon text-telemetry hover:bg-violet-neon/20',
                )}
              >
                {on ? (
                  <>
                    <Check className="w-3 h-3" /> On grid <X className="w-3 h-3 ml-1" />
                  </>
                ) : (
                  <>
                    <Plus className="w-3 h-3" /> Add
                  </>
                )}
              </button>
            </div>
          );
        })}
      </div>
    </Modal>
  );
}
