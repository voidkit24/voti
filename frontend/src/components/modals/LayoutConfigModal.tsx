import React, { useState } from 'react';
import {
  useDashboardStore,
  AVAILABLE_WIDGETS,
  PresetType,
} from '@/store/useDashboardStore';
import {
  SlidersHorizontal,
  X,
  Download,
  Upload,
  RotateCcw,
  Check,
  Eye,
  EyeOff,
} from 'lucide-react';

interface LayoutConfigModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export function LayoutConfigModal({ isOpen, onClose }: LayoutConfigModalProps) {
  const {
    currentPreset,
    setPreset,
    visibleWidgets,
    toggleWidget,
    resetLayout,
    exportLayoutJson,
    importLayoutJson,
  } = useDashboardStore();

  const [importText, setImportText] = useState('');
  const [copiedExport, setCopiedExport] = useState(false);
  const [importStatus, setImportStatus] = useState<string | null>(null);

  if (!isOpen) return null;

  const presets: { id: PresetType; name: string; desc: string }[] = [
    {
      id: 'soc_triage',
      name: 'SOC Shift Triage',
      desc: 'Optimized for high-velocity incident response: Feed Health, C2 Nodes, and Live Stream.',
    },
    {
      id: 'ransomware_watch',
      name: 'Ransomware & C2 Watch',
      desc: 'Focused on active malware campaigns, infostealers, and payload distribution.',
    },
    {
      id: 'kev_hotlist',
      name: 'Vulnerability Radar',
      desc: 'Dedicated to CISA KEV actively weaponized zero-days and remediation deadlines.',
    },
  ];

  const handleExport = () => {
    const json = exportLayoutJson();
    navigator.clipboard.writeText(json);
    setCopiedExport(true);
    setTimeout(() => setCopiedExport(false), 2000);
  };

  const handleImport = () => {
    if (!importText.trim()) return;
    const ok = importLayoutJson(importText);
    if (ok) {
      setImportStatus('Layout imported successfully!');
      setTimeout(() => setImportStatus(null), 2000);
      setImportText('');
    } else {
      setImportStatus('Invalid layout JSON format.');
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-150">
      <div className="relative w-full max-w-2xl bg-[#0c0a14] border border-[#a855f7]/50 shadow-[0_0_40px_rgba(168,85,247,0.3)] flex flex-col max-h-[90vh]">
        {/* Modal Header */}
        <div className="flex items-center justify-between px-4 py-3 border-b border-[rgba(168,85,247,0.2)] bg-[#07050d]">
          <div className="flex items-center gap-2">
            <SlidersHorizontal className="w-4 h-4 text-[#c084fc]" />
            <h2 className="font-mono text-xs font-bold uppercase tracking-wider text-zinc-100">
              VOTI // Workspace & Grid Customizer
            </h2>
          </div>
          <button
            onClick={onClose}
            className="p-1 text-zinc-500 hover:text-zinc-200 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Modal Content */}
        <div className="p-4 overflow-y-auto space-y-5">
          {/* Preset Selection */}
          <div>
            <span className="font-mono text-[10px] uppercase tracking-wider text-[#c084fc] block mb-2 font-bold">
              1. Operational Layout Presets
            </span>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              {presets.map((p) => {
                const isActive = currentPreset === p.id;
                return (
                  <button
                    key={p.id}
                    onClick={() => setPreset(p.id)}
                    className={`p-3 text-left border transition-all flex flex-col justify-between gap-1.5 ${
                      isActive
                        ? 'bg-[#18112e] border-[#a855f7] shadow-[0_0_12px_rgba(168,85,247,0.3)]'
                        : 'bg-[#08060f] border-zinc-800 hover:border-zinc-700'
                    }`}
                  >
                    <div className="flex items-center justify-between w-full">
                      <span className="font-mono text-xs font-bold text-zinc-200">
                        {p.name}
                      </span>
                      {isActive && <Check className="w-3.5 h-3.5 text-[#c084fc]" />}
                    </div>
                    <p className="text-[10px] text-zinc-500 font-sans leading-tight">
                      {p.desc}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Toggle Widgets */}
          <div>
            <span className="font-mono text-[10px] uppercase tracking-wider text-[#c084fc] block mb-2 font-bold">
              2. Toggle Active Widgets
            </span>
            <div className="space-y-2">
              {AVAILABLE_WIDGETS.map((w) => {
                const isVisible = visibleWidgets[w.id] ?? true;

                return (
                  <div
                    key={w.id}
                    className="p-2.5 bg-[#08060f] border border-[rgba(168,85,247,0.15)] flex items-center justify-between gap-3"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs font-bold text-zinc-200">
                          {w.name}
                        </span>
                        <span className="px-1.5 py-0.2 bg-zinc-900 border border-zinc-800 text-[9px] font-mono text-zinc-500 uppercase">
                          {w.category}
                        </span>
                      </div>
                      <p className="text-[11px] text-zinc-500 font-sans mt-0.5">
                        {w.description}
                      </p>
                    </div>

                    <button
                      onClick={() => toggleWidget(w.id)}
                      className={`flex items-center gap-1.5 px-3 py-1 font-mono text-[10px] uppercase font-bold tracking-wider border transition-colors ${
                        isVisible
                          ? 'bg-[#1a1233] border-[#a855f7] text-[#c084fc]'
                          : 'bg-[#0a0812] border-zinc-800 text-zinc-600 hover:text-zinc-400'
                      }`}
                    >
                      {isVisible ? (
                        <>
                          <Eye className="w-3 h-3" />
                          <span>ACTIVE</span>
                        </>
                      ) : (
                        <>
                          <EyeOff className="w-3 h-3" />
                          <span>HIDDEN</span>
                        </>
                      )}
                    </button>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Import / Export JSON */}
          <div className="border-t border-[rgba(168,85,247,0.15)] pt-4">
            <span className="font-mono text-[10px] uppercase tracking-wider text-[#c084fc] block mb-2 font-bold">
              3. Portability & State Sync
            </span>

            <div className="flex flex-wrap items-center gap-2 mb-3">
              <button
                onClick={handleExport}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-[#141026] hover:bg-[#1f173d] border border-[#a855f7]/40 text-[#c084fc] font-mono text-xs transition-colors"
              >
                {copiedExport ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Download className="w-3.5 h-3.5" />}
                <span>{copiedExport ? 'Copied to Clipboard!' : 'Export Layout JSON'}</span>
              </button>

              <button
                onClick={resetLayout}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-[#090710] hover:bg-zinc-900 border border-zinc-800 text-zinc-400 font-mono text-xs transition-colors"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>Reset to Default</span>
              </button>
            </div>

            <div className="flex items-center gap-2">
              <input
                type="text"
                placeholder="Paste layout JSON here to import..."
                value={importText}
                onChange={(e) => setImportText(e.target.value)}
                className="flex-1 px-3 py-1.5 bg-[#06050b] border border-zinc-800 focus:border-[#a855f7] outline-none font-mono text-xs text-zinc-200 placeholder-zinc-600"
              />
              <button
                onClick={handleImport}
                className="flex items-center gap-1.5 px-3 py-1.5 bg-[#a855f7] hover:bg-[#9333ea] text-white font-mono text-xs font-bold transition-colors"
              >
                <Upload className="w-3.5 h-3.5" />
                <span>Import</span>
              </button>
            </div>
            {importStatus && (
              <span className="font-mono text-[11px] text-[#c084fc] block mt-1.5">
                {importStatus}
              </span>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
