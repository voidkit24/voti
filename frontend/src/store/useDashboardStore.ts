import { create } from 'zustand';
import { persist } from 'zustand/middleware';

export type PresetType = 'soc_triage' | 'ransomware_watch' | 'kev_hotlist' | 'custom';

export type WidgetSize = 'normal' | 'wide' | 'full';

export interface WidgetMeta {
  id: string;
  name: string;
  description: string;
  category: 'triage' | 'intel' | 'infrastructure';
}

export const AVAILABLE_WIDGETS: WidgetMeta[] = [
  {
    id: 'feed_health',
    name: 'Feed Telemetry & Health',
    description: 'Real-time multi-feed synchronization and ingestion latency matrix',
    category: 'infrastructure',
  },
  {
    id: 'ioc_stream',
    name: 'Live IOC Firehose',
    description: 'High-density streaming indicator table with search, type filters, and defanging',
    category: 'triage',
  },
  {
    id: 'c2_tracker',
    name: 'Active C2 Controller Nodes',
    description: 'Direct tracker for verified Botnet Command & Control infrastructure',
    category: 'triage',
  },
  {
    id: 'cisa_kev',
    name: 'CISA KEV Exploit Watch',
    description: 'Actively weaponized zero-days and remediation deadlines catalog',
    category: 'intel',
  },
  {
    id: 'malware_breakdown',
    name: 'Malware Family Distribution',
    description: 'Tactical breakdown and telemetry volume of top active malware strains',
    category: 'intel',
  },
];

const PRESETS: Record<
  PresetType,
  {
    visible: Record<string, boolean>;
    order: string[];
    sizes: Record<string, WidgetSize>;
  }
> = {
  soc_triage: {
    visible: {
      feed_health: true,
      c2_tracker: true,
      ioc_stream: true,
      cisa_kev: true,
      malware_breakdown: true,
    },
    order: ['feed_health', 'c2_tracker', 'ioc_stream', 'malware_breakdown', 'cisa_kev'],
    sizes: {
      feed_health: 'full',
      c2_tracker: 'wide',
      ioc_stream: 'wide',
      malware_breakdown: 'normal',
      cisa_kev: 'normal',
    },
  },
  ransomware_watch: {
    visible: {
      feed_health: false,
      c2_tracker: true,
      ioc_stream: true,
      cisa_kev: true,
      malware_breakdown: true,
    },
    order: ['malware_breakdown', 'cisa_kev', 'ioc_stream', 'c2_tracker'],
    sizes: {
      malware_breakdown: 'wide',
      cisa_kev: 'wide',
      ioc_stream: 'full',
      c2_tracker: 'normal',
    },
  },
  kev_hotlist: {
    visible: {
      feed_health: false,
      c2_tracker: false,
      ioc_stream: false,
      cisa_kev: true,
      malware_breakdown: true,
    },
    order: ['cisa_kev', 'malware_breakdown'],
    sizes: {
      cisa_kev: 'full',
      malware_breakdown: 'full',
    },
  },
  custom: {
    visible: {
      feed_health: true,
      c2_tracker: true,
      ioc_stream: true,
      cisa_kev: true,
      malware_breakdown: true,
    },
    order: ['feed_health', 'c2_tracker', 'ioc_stream', 'cisa_kev', 'malware_breakdown'],
    sizes: {
      feed_health: 'full',
      c2_tracker: 'normal',
      ioc_stream: 'wide',
      cisa_kev: 'normal',
      malware_breakdown: 'normal',
    },
  },
};

interface DashboardState {
  currentPreset: PresetType;
  visibleWidgets: Record<string, boolean>;
  widgetOrder: string[];
  widgetSizes: Record<string, WidgetSize>;
  maximizedWidget: string | null;

  setPreset: (preset: PresetType) => void;
  toggleWidget: (id: string) => void;
  setWidgetSize: (id: string, size: WidgetSize) => void;
  moveWidget: (id: string, direction: 'up' | 'down') => void;
  setMaximized: (id: string | null) => void;
  resetLayout: () => void;
  exportLayoutJson: () => string;
  importLayoutJson: (jsonStr: string) => boolean;
}

export const useDashboardStore = create<DashboardState>()(
  persist(
    (set, get) => ({
      currentPreset: 'soc_triage',
      visibleWidgets: PRESETS.soc_triage.visible,
      widgetOrder: PRESETS.soc_triage.order,
      widgetSizes: PRESETS.soc_triage.sizes,
      maximizedWidget: null,

      setPreset: (preset) => {
        const config = PRESETS[preset];
        if (config) {
          set({
            currentPreset: preset,
            visibleWidgets: { ...config.visible },
            widgetOrder: [...config.order],
            widgetSizes: { ...config.sizes },
            maximizedWidget: null,
          });
        }
      },

      toggleWidget: (id) => {
        const current = get().visibleWidgets;
        set({
          visibleWidgets: {
            ...current,
            [id]: !current[id],
          },
          currentPreset: 'custom',
        });
      },

      setWidgetSize: (id, size) => {
        set({
          widgetSizes: {
            ...get().widgetSizes,
            [id]: size,
          },
          currentPreset: 'custom',
        });
      },

      moveWidget: (id, direction) => {
        const order = [...get().widgetOrder];
        const index = order.indexOf(id);
        if (index === -1) return;
        const targetIndex = direction === 'up' ? index - 1 : index + 1;
        if (targetIndex < 0 || targetIndex >= order.length) return;

        const temp = order[index];
        order[index] = order[targetIndex];
        order[targetIndex] = temp;

        set({
          widgetOrder: order,
          currentPreset: 'custom',
        });
      },

      setMaximized: (id) => {
        set({ maximizedWidget: get().maximizedWidget === id ? null : id });
      },

      resetLayout: () => {
        const config = PRESETS.soc_triage;
        set({
          currentPreset: 'soc_triage',
          visibleWidgets: { ...config.visible },
          widgetOrder: [...config.order],
          widgetSizes: { ...config.sizes },
          maximizedWidget: null,
        });
      },

      exportLayoutJson: () => {
        const { currentPreset, visibleWidgets, widgetOrder, widgetSizes } = get();
        return JSON.stringify(
          {
            version: '1.0',
            exportedAt: new Date().toISOString(),
            preset: currentPreset,
            visibleWidgets,
            widgetOrder,
            widgetSizes,
          },
          null,
          2
        );
      },

      importLayoutJson: (jsonStr) => {
        try {
          const parsed = JSON.parse(jsonStr);
          if (parsed && parsed.visibleWidgets && parsed.widgetOrder) {
            set({
              currentPreset: 'custom',
              visibleWidgets: parsed.visibleWidgets,
              widgetOrder: parsed.widgetOrder,
              widgetSizes: parsed.widgetSizes || PRESETS.custom.sizes,
              maximizedWidget: null,
            });
            return true;
          }
          return false;
        } catch {
          return false;
        }
      },
    }),
    {
      name: 'voti-dashboard-layout-v1',
    }
  )
);
