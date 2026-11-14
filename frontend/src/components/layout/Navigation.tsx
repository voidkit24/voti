'use client';

import React from 'react';
import { Keyboard, LayoutGrid, Lock, RefreshCw, Search, SlidersHorizontal, Unlock } from 'lucide-react';
import { PRESETS, PresetName } from '@/lib/widgets';
import { useLayoutStore } from '@/store/useLayoutStore';
import { IconButton } from '@/components/common/IconButton';

/** Icon-only preset switcher (keys 1–3). */
export function PresetSwitcher() {
  const currentPreset = useLayoutStore((s) => s.currentPreset);
  const setPreset = useLayoutStore((s) => s.setPreset);
  return (
    <div className="flex items-center gap-1" role="group" aria-label="Layout presets">
      {(Object.keys(PRESETS) as PresetName[]).map((id, i) => {
        const Icon = PRESETS[id].icon;
        return (
          <IconButton key={id} label={`${PRESETS[id].name}  [${i + 1}]`} active={currentPreset === id} onClick={() => setPreset(id)}>
            <Icon className="w-4 h-4" />
          </IconButton>
        );
      })}
      {currentPreset === 'custom' && <span className="ml-1 font-mono text-[10px] uppercase tracking-wider text-telemetry/80">custom</span>}
    </div>
  );
}

interface ActionsProps {
  onOpenLookup: () => void;
  onOpenConfig: () => void;
  onOpenCatalog: () => void;
  onOpenShortcuts: () => void;
  onRefresh: () => void;
  refreshing: boolean;
}

/** Icon-only workspace actions; each tooltip names its hotkey. */
export function Navigation({ onOpenLookup, onOpenConfig, onOpenCatalog, onOpenShortcuts, onRefresh, refreshing }: ActionsProps) {
  const locked = useLayoutStore((s) => s.locked);
  const setLocked = useLayoutStore((s) => s.setLocked);
  return (
    <nav className="flex items-center gap-1" aria-label="Workspace actions">
      <IconButton label="Triage an IOC  [⌘K / T]" onClick={onOpenLookup} className="px-2.5 border-violet-neon/60 text-zinc-100">
        <Search className="w-4 h-4 text-telemetry" />
        <kbd className="hidden md:inline font-mono text-[10px] text-zinc-500">⌘K</kbd>
      </IconButton>
      <IconButton label="Add / remove widgets  [A]" onClick={onOpenCatalog}>
        <LayoutGrid className="w-4 h-4" />
      </IconButton>
      <IconButton label="Presets & layout file  [P]" onClick={onOpenConfig}>
        <SlidersHorizontal className="w-4 h-4" />
      </IconButton>
      <IconButton label={locked ? 'Unlock layout  [L]' : 'Lock layout  [L]'} active={!locked} onClick={() => setLocked(!locked)}>
        {locked ? <Lock className="w-4 h-4" /> : <Unlock className="w-4 h-4" />}
      </IconButton>
      <IconButton label="Refresh everything  [R]" onClick={onRefresh} disabled={refreshing}>
        <RefreshCw className={`w-4 h-4 ${refreshing ? 'animate-spin' : ''}`} />
      </IconButton>
      <IconButton label="Keyboard shortcuts  [?]" onClick={onOpenShortcuts} tipRight>
        <Keyboard className="w-4 h-4" />
      </IconButton>
    </nav>
  );
}
