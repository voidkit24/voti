import React from 'react';
import { WidgetSize, useDashboardStore } from '@/store/useDashboardStore';
import {
  ChevronLeft,
  ChevronRight,
  Maximize2,
  Minimize2,
  X,
  Columns,
  Square,
  StretchHorizontal,
} from 'lucide-react';

interface WidgetWrapperProps {
  id: string;
  title: string;
  badge?: string;
  size: WidgetSize;
  children: React.ReactNode;
}

export function WidgetWrapper({ id, title, badge, size, children }: WidgetWrapperProps) {
  const {
    moveWidget,
    toggleWidget,
    setWidgetSize,
    maximizedWidget,
    setMaximized,
  } = useDashboardStore();

  const isMaximized = maximizedWidget === id;

  // Grid column span classes based on size
  const colSpanClass = isMaximized
    ? 'col-span-1 md:col-span-2 xl:col-span-3 z-30'
    : size === 'full'
    ? 'col-span-1 md:col-span-2 xl:col-span-3'
    : size === 'wide'
    ? 'col-span-1 md:col-span-2 xl:col-span-2'
    : 'col-span-1';

  return (
    <div
      className={`relative flex flex-col transition-all duration-200 ${colSpanClass} ${
        isMaximized
          ? 'fixed inset-4 z-50 bg-[#090712] border-2 border-[#a855f7] shadow-[0_0_50px_rgba(168,85,247,0.4)] overflow-auto'
          : ''
      }`}
    >
      {/* Widget Control Ribbon */}
      <div className="flex items-center justify-between px-3 py-1.5 bg-[#0a0815] border-x border-t border-[rgba(168,85,247,0.25)] text-zinc-400 select-none">
        <div className="flex items-center gap-2">
          {badge && (
            <span className="font-mono text-[9px] px-1 py-0.2 bg-[#a855f7]/20 text-[#c084fc] border border-[#a855f7]/40 uppercase tracking-widest">
              {badge}
            </span>
          )}
          <span className="font-mono text-xs font-bold uppercase tracking-wider text-zinc-300">
            {title}
          </span>
        </div>

        <div className="flex items-center gap-1">
          {/* Re-order arrows */}
          <button
            onClick={() => moveWidget(id, 'up')}
            className="p-1 hover:text-[#c084fc] hover:bg-[#151128] transition-colors"
            title="Move Widget Left/Up"
          >
            <ChevronLeft className="w-3.5 h-3.5" />
          </button>
          <button
            onClick={() => moveWidget(id, 'down')}
            className="p-1 hover:text-[#c084fc] hover:bg-[#151128] transition-colors"
            title="Move Widget Right/Down"
          >
            <ChevronRight className="w-3.5 h-3.5" />
          </button>

          <span className="w-px h-3 bg-zinc-800 mx-0.5" />

          {/* Size toggles */}
          <button
            onClick={() => setWidgetSize(id, 'normal')}
            className={`p-1 hover:text-[#c084fc] transition-colors ${
              size === 'normal' ? 'text-[#c084fc] bg-[#1a1433]' : 'text-zinc-500'
            }`}
            title="Normal Width (1 Col)"
          >
            <Square className="w-3 h-3" />
          </button>
          <button
            onClick={() => setWidgetSize(id, 'wide')}
            className={`p-1 hover:text-[#c084fc] transition-colors ${
              size === 'wide' ? 'text-[#c084fc] bg-[#1a1433]' : 'text-zinc-500'
            }`}
            title="Wide Width (2 Cols)"
          >
            <Columns className="w-3 h-3" />
          </button>
          <button
            onClick={() => setWidgetSize(id, 'full')}
            className={`p-1 hover:text-[#c084fc] transition-colors ${
              size === 'full' ? 'text-[#c084fc] bg-[#1a1433]' : 'text-zinc-500'
            }`}
            title="Full Width (3 Cols)"
          >
            <StretchHorizontal className="w-3 h-3" />
          </button>

          <span className="w-px h-3 bg-zinc-800 mx-0.5" />

          {/* Maximize */}
          <button
            onClick={() => setMaximized(id)}
            className="p-1 hover:text-[#c084fc] transition-colors"
            title={isMaximized ? 'Restore Size' : 'Maximize Widget'}
          >
            {isMaximized ? (
              <Minimize2 className="w-3.5 h-3.5" />
            ) : (
              <Maximize2 className="w-3.5 h-3.5" />
            )}
          </button>

          {/* Close/Hide */}
          <button
            onClick={() => toggleWidget(id)}
            className="p-1 hover:text-red-400 hover:bg-red-950/40 transition-colors"
            title="Hide Widget"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Widget Body */}
      <div className="flex-1 flex flex-col">{children}</div>
    </div>
  );
}
