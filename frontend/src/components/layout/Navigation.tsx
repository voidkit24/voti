'use client';

import React from 'react';
import { LayoutGrid, Lock, Search, SlidersHorizontal, Unlock } from 'lucide-react';
import { cn } from '@/lib/utils';
import { PRESETS, PresetName } from '@/lib/widgets';
import { useLayoutStore } from '@/store/useLayoutStore';

interface NavigationProps {
  onOpenLookup: () => void;
  onOpenConfig: () => void;
  onOpenCatalog: () => void;
}

/** Brutalist nav strip: preset tabs, layout lock, widget catalog and quick search. */
export function Navigation({ onOpenLookup, onOpenConfig, onOpenCatalog }: NavigationProps) {
  const currentPreset = useLayoutStore((s) => s.currentPreset);
  const locked = useLayoutStore((s) => s.locked);
  const { setPreset, setLocked } = useLayoutStore.getState();
  const tab = 'px-3 py-2 font-mono text-[11px] uppercase tracking-wider border-b-2 transition-colors whitespace-nowrap';
  const action = 'inline-flex items-center gap-1.5 px-2.5 py-1.5 border font-mono text-[11px] uppercase tracking-wider transition-colors';

  return (
    <nav className="sticky top-0 z-30 border-b border-violet-dim bg-void/95 backdrop-blur-md" aria-label="Workspace">
      <div className="max-w-[1920px] mx-auto px-4 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center overflow-x-auto">
          {(Object.keys(PRESETS) as PresetName[]).map((id) => (
            <button
              key={id}
              onClick={() => setPreset(id)}
              className={cn(tab, currentPreset === id ? 'border-violet-neon text-violet-100 font-bold' : 'border-transparent text-zinc-500 hover:text-zinc-300')}
            >
              {PRESETS[id].name}
            </button>
          ))}
          {currentPreset === 'custom' && <span className={cn(tab, 'border-violet-neon/60 text-telemetry')}>Custom</span>}
        </div>

        <div className="flex items-center gap-2 py-1.5">
          <button
            onClick={() => setLocked(!locked)}
            className={cn(action, locked ? 'border-zinc-700 text-zinc-400 hover:border-zinc-500' : 'border-violet-neon/60 text-telemetry bg-violet-neon/10')}
            title={locked ? 'Unlock to drag and resize tiles' : 'Lock the layout'}
          >
            {locked ? <Lock className="w-3.5 h-3.5" /> : <Unlock className="w-3.5 h-3.5" />}
            {locked ? 'Locked' : 'Editing'}
          </button>
          <button onClick={onOpenCatalog} className={cn(action, 'border-violet-dim text-zinc-300 hover:border-violet-neon')}>
            <LayoutGrid className="w-3.5 h-3.5 text-telemetry" /> Add Widget
          </button>
          <button onClick={onOpenConfig} className={cn(action, 'border-violet-dim text-zinc-300 hover:border-violet-neon')}>
            <SlidersHorizontal className="w-3.5 h-3.5 text-telemetry" /> Presets
          </button>
          <button
            onClick={onOpenLookup}
            className={cn(action, 'border-violet-neon/50 text-zinc-100 bg-[#120f24] hover:border-violet-neon shadow-[0_0_10px_rgba(168,85,247,0.15)]')}
          >
            <Search className="w-3.5 h-3.5 text-telemetry" /> Quick Triage
            <kbd className="ml-1 px-1.5 border border-zinc-700 bg-void-deep text-[10px] text-zinc-400">⌘K</kbd>
          </button>
        </div>
      </div>
    </nav>
  );
}
