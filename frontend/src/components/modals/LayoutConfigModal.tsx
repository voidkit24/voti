'use client';

import React, { useRef, useState } from 'react';
import { Check, Download, FileUp, RotateCcw, SlidersHorizontal, Upload } from 'lucide-react';
import { cn } from '@/lib/utils';
import { PRESETS, PresetName, WIDGET_BY_ID } from '@/lib/widgets';
import { useLayoutStore } from '@/store/useLayoutStore';
import { CopyButton } from '@/components/common/CopyButton';
import { Modal } from './Modal';

const MAX_IMPORT_BYTES = 64 * 1024;

/** Layout presets plus JSON export (file download) and import (file or paste). */
export function LayoutConfigModal({ isOpen, onClose }: { isOpen: boolean; onClose: () => void }) {
  const currentPreset = useLayoutStore((s) => s.currentPreset);
  const { setPreset, exportLayoutJson, importLayoutJson, resetToDefault } = useLayoutStore.getState();
  const [importText, setImportText] = useState('');
  const [status, setStatus] = useState<{ ok: boolean; msg: string } | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const download = () => {
    const blob = new Blob([exportLayoutJson()], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'voti-layout.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  const doImport = (json: string) => {
    const ok = importLayoutJson(json);
    setStatus(ok ? { ok, msg: 'Layout imported.' } : { ok, msg: 'Not a valid VOTI layout file.' });
    if (ok) setImportText('');
  };

  const onFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > MAX_IMPORT_BYTES) {
      setStatus({ ok: false, msg: 'Layout file is too large.' });
      return;
    }
    doImport(await file.text());
  };

  return (
    <Modal isOpen={isOpen} onClose={onClose} title="Workspace & Grid Customizer" icon={<SlidersHorizontal className="w-4 h-4 text-telemetry" />}>
      <div className="space-y-5">
        <section>
          <h3 className="font-mono text-[10px] uppercase tracking-wider text-telemetry font-bold mb-2">1. Layout Presets</h3>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            {(Object.keys(PRESETS) as PresetName[]).map((id) => {
              const p = PRESETS[id];
              const active = currentPreset === id;
              return (
                <button
                  key={id}
                  onClick={() => setPreset(id)}
                  className={cn(
                    'p-3 text-left border flex flex-col gap-1.5 transition-all',
                    active ? 'bg-[#18112e] border-violet-neon shadow-[0_0_12px_rgba(168,85,247,0.3)]' : 'bg-void-deep border-zinc-800 hover:border-zinc-600',
                  )}
                >
                  <span className="flex items-center justify-between font-mono text-xs font-bold text-zinc-200">
                    {p.name} {active && <Check className="w-3.5 h-3.5 text-telemetry" />}
                  </span>
                  <span className="text-[10px] text-zinc-500 leading-snug">{p.description}</span>
                  <span className="text-[9px] font-mono text-zinc-600 uppercase">{p.layout.map((l) => WIDGET_BY_ID[l.i].title).join(' · ')}</span>
                </button>
              );
            })}
          </div>
          {currentPreset === 'custom' && <p className="mt-2 font-mono text-[10px] text-zinc-500">Current layout: custom (modified).</p>}
        </section>

        <section className="border-t border-violet-dim pt-4">
          <h3 className="font-mono text-[10px] uppercase tracking-wider text-telemetry font-bold mb-2">2. Export / Import</h3>
          <div className="flex flex-wrap gap-2 mb-3">
            <button onClick={download} className="inline-flex items-center gap-1.5 px-3 py-1.5 border border-violet-neon/50 hover:border-violet-neon text-telemetry font-mono text-xs">
              <Download className="w-3.5 h-3.5" /> Export Layout
            </button>
            <CopyButton text={exportLayoutJson()} label="Copy JSON" className="py-1.5 text-xs normal-case" />
            <button onClick={() => fileRef.current?.click()} className="inline-flex items-center gap-1.5 px-3 py-1.5 border border-violet-dim hover:border-violet-neon text-zinc-300 font-mono text-xs">
              <FileUp className="w-3.5 h-3.5" /> Import File
            </button>
            <input ref={fileRef} type="file" accept="application/json,.json" className="hidden" onChange={onFile} />
            <button onClick={resetToDefault} className="inline-flex items-center gap-1.5 px-3 py-1.5 border border-zinc-800 hover:border-zinc-600 text-zinc-400 font-mono text-xs">
              <RotateCcw className="w-3.5 h-3.5" /> Reset to Default
            </button>
          </div>
          <div className="flex gap-2">
            <textarea
              value={importText}
              onChange={(e) => setImportText(e.target.value)}
              placeholder="...or paste layout JSON here"
              rows={3}
              className="flex-1 px-3 py-1.5 bg-void border border-zinc-800 focus:border-violet-neon outline-none font-mono text-[11px] text-zinc-200 placeholder-zinc-600 resize-none"
            />
            <button
              onClick={() => doImport(importText)}
              disabled={!importText.trim()}
              className="self-start inline-flex items-center gap-1.5 px-3 py-1.5 bg-violet-neon hover:bg-violet-deep disabled:opacity-40 text-white font-mono text-xs font-bold"
            >
              <Upload className="w-3.5 h-3.5" /> Import
            </button>
          </div>
          {status && <p className={cn('mt-2 font-mono text-[11px]', status.ok ? 'text-emerald-400' : 'text-red-400')}>{status.msg}</p>}
        </section>
      </div>
    </Modal>
  );
}
