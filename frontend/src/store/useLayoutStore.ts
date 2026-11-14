import { create } from 'zustand';
import { moveElement, verticalCompactor, type LayoutItem as RGLItem } from 'react-grid-layout';
import { createJSONStorage, persist } from 'zustand/middleware';
import {
  DEFAULT_PRESET,
  LayoutItem,
  PRESETS,
  PresetName,
  WIDGET_BY_ID,
} from '@/lib/widgets';

export type PresetId = PresetName | 'custom';

const COLS = 12;
const LAYOUT_VERSION = 1;

export interface LayoutState {
  currentPreset: PresetId;
  layouts: { lg: LayoutItem[] };
  visibleWidgets: string[];
  /** Locked layouts cannot be dragged or resized. */
  locked: boolean;
  /** Widget shown in the full-screen overlay (not persisted). */
  maximizedWidget: string | null;
  /** Per-widget refresh counters bumped by the tile refresh button (not persisted). */
  refreshTokens: Record<string, number>;
  /** Tile with keyboard focus (not persisted). */
  focusedWidget: string | null;
  /** Search pushed into the IOC firehose by other widgets (not persisted). */
  firehoseQuery: { q: string; nonce: number } | null;

  setPreset: (presetName: string) => void;
  updateLayout: (newLayout: readonly LayoutItem[]) => void;
  toggleWidget: (widgetId: string, visible: boolean) => void;
  setLocked: (locked: boolean) => void;
  setMaximized: (widgetId: string | null) => void;
  refreshWidget: (widgetId: string) => void;
  setFocused: (widgetId: string | null) => void;
  /** Keyboard move: horizontal steps by one column, vertical swaps with the neighbouring tile. */
  moveWidget: (widgetId: string, dir: 'left' | 'right' | 'up' | 'down') => void;
  /** Keyboard resize by one grid unit, respecting the widget's minimums. */
  resizeWidget: (widgetId: string, dw: number, dh: number) => void;
  /** Shows the IOC firehose (adding it if hidden) filtered by q. */
  searchFirehose: (q: string) => void;
  exportLayoutJson: () => string;
  importLayoutJson: (json: string) => boolean;
  resetToDefault: () => void;
}

function presetState(name: PresetName) {
  const layout = PRESETS[name].layout.map((l) => ({ ...l }));
  return { currentPreset: name as PresetId, layouts: { lg: layout }, visibleWidgets: layout.map((l) => l.i) };
}

function sameLayout(a: readonly LayoutItem[], b: readonly LayoutItem[]): boolean {
  if (a.length !== b.length) return false;
  const byId = new Map(b.map((l) => [l.i, l]));
  return a.every((l) => {
    const o = byId.get(l.i);
    return o !== undefined && o.x === l.x && o.y === l.y && o.w === l.w && o.h === l.h;
  });
}

/** Validates and normalizes an untrusted layout (e.g. from an imported file). */
function sanitizeLayout(raw: unknown): LayoutItem[] | null {
  if (!Array.isArray(raw)) return null;
  const seen = new Set<string>();
  const out: LayoutItem[] = [];
  for (const item of raw) {
    if (typeof item !== 'object' || item === null) return null;
    const { i, x, y, w, h } = item as Record<string, unknown>;
    if (typeof i !== 'string' || !WIDGET_BY_ID[i] || seen.has(i)) return null;
    if (![x, y, w, h].every((n) => typeof n === 'number' && Number.isInteger(n) && n >= 0)) return null;
    const cfg = WIDGET_BY_ID[i];
    const width = Math.min(Math.max(w as number, cfg.minW ?? 1), COLS);
    out.push({
      i,
      x: Math.min(x as number, COLS - width),
      y: Math.min(y as number, 1000),
      w: width,
      h: Math.min(Math.max(h as number, cfg.minH ?? 1), 60),
    });
    seen.add(i);
  }
  return out;
}

export const useLayoutStore = create<LayoutState>()(
  persist(
    (set, get) => ({
      ...presetState(DEFAULT_PRESET),
      locked: false,
      maximizedWidget: null,
      refreshTokens: {},
      firehoseQuery: null,
      focusedWidget: null,

      setFocused: (widgetId) => set({ focusedWidget: widgetId }),

      moveWidget: (widgetId, dir) => {
        const lg = get().layouts.lg;
        const item = lg.find((l) => l.i === widgetId);
        if (!item || get().locked) return;
        let x = item.x;
        let y = item.y;
        const overlapsX = (o: LayoutItem) => o.i !== item.i && o.x < item.x + item.w && item.x < o.x + o.w;
        if (dir === 'left') x = Math.max(0, item.x - 1);
        if (dir === 'right') x = Math.min(COLS - item.w, item.x + 1);
        if (dir === 'up') {
          const above = lg.filter((o) => overlapsX(o) && o.y + o.h <= item.y).sort((a, b) => b.y - a.y)[0];
          if (!above) return;
          y = above.y;
        }
        if (dir === 'down') {
          const below = lg.filter((o) => overlapsX(o) && o.y >= item.y + item.h).sort((a, b) => a.y - b.y)[0];
          if (!below) return;
          y = below.y + below.h;
        }
        if (x === item.x && y === item.y) return;
        const working: RGLItem[] = lg.map((l) => ({ ...l }));
        const target = working.find((l) => l.i === widgetId)!;
        const moved = moveElement(working, target, x, y, true, false, 'vertical', COLS);
        get().updateLayout(verticalCompactor.compact(moved, COLS) as LayoutItem[]);
      },

      resizeWidget: (widgetId, dw, dh) => {
        const cfg = WIDGET_BY_ID[widgetId];
        const lg = get().layouts.lg;
        const item = lg.find((l) => l.i === widgetId);
        if (!item || !cfg || get().locked) return;
        const w = Math.min(Math.max(item.w + dw, cfg.minW ?? 1), COLS - item.x);
        const h = Math.min(Math.max(item.h + dh, cfg.minH ?? 1), 60);
        if (w === item.w && h === item.h) return;
        const resized: RGLItem[] = lg.map((l) => (l.i === widgetId ? { ...l, w, h } : { ...l }));
        get().updateLayout(verticalCompactor.compact(resized, COLS) as LayoutItem[]);
      },

      setPreset: (presetName) => {
        if (!(presetName in PRESETS)) return;
        set({ ...presetState(presetName as PresetName), maximizedWidget: null });
      },

      updateLayout: (newLayout) => {
        const current = get().layouts.lg;
        const next = newLayout
          .filter((l) => WIDGET_BY_ID[l.i])
          .map(({ i, x, y, w, h }) => ({ i, x, y, w, h }));
        // The grid reports its layout on mount; only real edits make it custom.
        if (sameLayout(current, next)) return;
        set({ layouts: { lg: next }, currentPreset: 'custom' });
      },

      toggleWidget: (widgetId, visible) => {
        const cfg = WIDGET_BY_ID[widgetId];
        if (!cfg) return;
        const { visibleWidgets, layouts, maximizedWidget } = get();
        if (visible) {
          if (visibleWidgets.includes(widgetId)) return;
          // Append below everything; the grid's vertical compactor pulls it up.
          const bottom = layouts.lg.reduce((m, l) => Math.max(m, l.y + l.h), 0);
          set({
            visibleWidgets: [...visibleWidgets, widgetId],
            layouts: { lg: [...layouts.lg, { i: widgetId, ...cfg.defaultPosition, y: bottom }] },
            currentPreset: 'custom',
          });
        } else {
          set({
            visibleWidgets: visibleWidgets.filter((id) => id !== widgetId),
            layouts: { lg: layouts.lg.filter((l) => l.i !== widgetId) },
            currentPreset: 'custom',
            maximizedWidget: maximizedWidget === widgetId ? null : maximizedWidget,
          });
        }
      },

      setLocked: (locked) => set({ locked }),

      setMaximized: (widgetId) => set({ maximizedWidget: widgetId }),

      refreshWidget: (widgetId) =>
        set({ refreshTokens: { ...get().refreshTokens, [widgetId]: (get().refreshTokens[widgetId] ?? 0) + 1 } }),

      searchFirehose: (q) => {
        if (!get().visibleWidgets.includes('ioc_stream')) get().toggleWidget('ioc_stream', true);
        set({ firehoseQuery: { q, nonce: Date.now() }, maximizedWidget: null });
      },

      exportLayoutJson: () => {
        const { currentPreset, layouts, visibleWidgets } = get();
        return JSON.stringify(
          { app: 'voti', version: LAYOUT_VERSION, exportedAt: new Date().toISOString(), currentPreset, layouts, visibleWidgets },
          null,
          2,
        );
      },

      importLayoutJson: (json) => {
        try {
          const parsed = JSON.parse(json) as { layouts?: { lg?: unknown }; currentPreset?: unknown };
          const lg = sanitizeLayout(parsed?.layouts?.lg);
          if (!lg || lg.length === 0) return false;
          const preset =
            typeof parsed.currentPreset === 'string' && parsed.currentPreset in PRESETS &&
            sameLayout(lg, PRESETS[parsed.currentPreset as PresetName].layout)
              ? (parsed.currentPreset as PresetId)
              : 'custom';
          set({ layouts: { lg }, visibleWidgets: lg.map((l) => l.i), currentPreset: preset, maximizedWidget: null });
          return true;
        } catch {
          return false;
        }
      },

      resetToDefault: () => set({ ...presetState(DEFAULT_PRESET), maximizedWidget: null, locked: false }),
    }),
    {
      name: 'voti-layout',
      version: LAYOUT_VERSION,
      // Rehydrated explicitly after mount (see app/page.tsx) to avoid SSR mismatches.
      skipHydration: true,
      storage: createJSONStorage(() => localStorage),
      partialize: (s) => ({ currentPreset: s.currentPreset, layouts: s.layouts, visibleWidgets: s.visibleWidgets, locked: s.locked }),
      // Drop persisted state that no longer matches the widget catalog.
      merge: (persisted, current) => {
        const p = persisted as Partial<LayoutState> | undefined;
        const lg = sanitizeLayout(p?.layouts?.lg);
        if (!p || !lg) return current;
        return { ...current, ...p, layouts: { lg }, visibleWidgets: lg.map((l) => l.i) };
      },
    },
  ),
);
