// Widget catalog and layout presets for the 12-column dashboard grid.
import {
  Bug,
  Building2,
  CalendarClock,
  Crosshair,
  Flame,
  Package,
  Radar,
  Rss,
  Search,
  Server,
  ShieldAlert,
  Skull,
  type LucideIcon,
} from 'lucide-react';

export interface GridPosition {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface WidgetConfig {
  id: string;
  title: string;
  icon: LucideIcon;
  /** Key of the React component rendered for this widget (see DashboardGrid). */
  component: string;
  description: string;
  category: 'triage' | 'intel' | 'infrastructure' | 'vulnerability';
  defaultPosition: GridPosition;
  minW?: number;
  minH?: number;
  visible: boolean;
}

export const WIDGETS: WidgetConfig[] = [
  {
    id: 'quick_lookup',
    title: 'Quick Triage',
    icon: Search,
    component: 'QuickLookupWidget',
    description: 'Embedded IOC search with verdict, score dial and rule export',
    category: 'triage',
    defaultPosition: { x: 0, y: 0, w: 5, h: 12 },
    minW: 3,
    minH: 6,
    visible: true,
  },
  {
    id: 'ioc_stream',
    title: 'IOC Firehose',
    icon: Radar,
    component: 'IocStreamTable',
    description: 'Server-paginated indicator table with search, type filter and defanging',
    category: 'triage',
    defaultPosition: { x: 0, y: 12, w: 12, h: 15 },
    minW: 5,
    minH: 8,
    visible: true,
  },
  {
    id: 'c2_tracker',
    title: 'C2 Nodes',
    icon: Server,
    component: 'C2TrackerWidget',
    description: 'Verified botnet command-and-control nodes with one-click block rules',
    category: 'triage',
    defaultPosition: { x: 5, y: 0, w: 7, h: 12 },
    minW: 3,
    minH: 6,
    visible: true,
  },
  {
    id: 'feed_health',
    title: 'Feed Health',
    icon: Rss,
    component: 'FeedHealthGrid',
    description: 'Per-feed sync status, indexed counts and ingestion latency',
    category: 'infrastructure',
    defaultPosition: { x: 0, y: 27, w: 12, h: 6 },
    minW: 3,
    minH: 5,
    visible: false,
  },
  {
    id: 'malware_breakdown',
    title: 'Malware Families',
    icon: Bug,
    component: 'MalwareBreakdown',
    description: 'Top malware families across the entire indexed dataset',
    category: 'intel',
    defaultPosition: { x: 0, y: 0, w: 4, h: 12 },
    minW: 3,
    minH: 6,
    visible: false,
  },
  {
    id: 'threatfox_payloads',
    title: 'ThreatFox Payloads',
    icon: Package,
    component: 'ThreatFoxPayloadTracker',
    description: 'Payload delivery infrastructure and malware sample hashes from ThreatFox',
    category: 'intel',
    defaultPosition: { x: 4, y: 0, w: 8, h: 12 },
    minW: 4,
    minH: 6,
    visible: false,
  },
  {
    id: 'cisa_kev',
    title: 'KEV Watch',
    icon: ShieldAlert,
    component: 'CisaKevWatch',
    description: 'Actively exploited vulnerabilities with ransomware flags',
    category: 'vulnerability',
    defaultPosition: { x: 0, y: 0, w: 7, h: 16 },
    minW: 3,
    minH: 6,
    visible: false,
  },
  {
    id: 'kev_countdown',
    title: 'KEV Deadlines',
    icon: CalendarClock,
    component: 'KevDueDateCountdown',
    description: 'Remediation deadlines, overdue and upcoming',
    category: 'vulnerability',
    defaultPosition: { x: 7, y: 0, w: 5, h: 8 },
    minW: 3,
    minH: 5,
    visible: false,
  },
  {
    id: 'cve_vendors',
    title: 'KEV Vendors',
    icon: Building2,
    component: 'CveVendorBreakdown',
    description: 'Vendors with the most actively exploited vulnerabilities',
    category: 'vulnerability',
    defaultPosition: { x: 7, y: 8, w: 5, h: 8 },
    minW: 3,
    minH: 5,
    visible: false,
  },
];

export const WIDGET_BY_ID: Record<string, WidgetConfig> = Object.fromEntries(WIDGETS.map((w) => [w.id, w]));

export type PresetName = 'soc_triage' | 'ransomware_watch' | 'kev_hotlist';

export interface LayoutItem extends GridPosition {
  i: string;
}

export interface PresetDef {
  name: string;
  icon: LucideIcon;
  description: string;
  layout: LayoutItem[];
}

export const PRESETS: Record<PresetName, PresetDef> = {
  soc_triage: {
    name: 'Active SOC Triage',
    icon: Crosshair,
    description: 'Quick Lookup at top, Live IOC firehose and the C2 botnet alert list.',
    layout: [
      { i: 'quick_lookup', x: 0, y: 0, w: 5, h: 12 },
      { i: 'c2_tracker', x: 5, y: 0, w: 7, h: 12 },
      { i: 'ioc_stream', x: 0, y: 12, w: 12, h: 15 },
    ],
  },
  ransomware_watch: {
    name: 'Ransomware & C2 Watch',
    icon: Skull,
    description: 'Malware family breakdown, ThreatFox payload tracker and botnet nodes.',
    layout: [
      { i: 'malware_breakdown', x: 0, y: 0, w: 4, h: 13 },
      { i: 'threatfox_payloads', x: 4, y: 0, w: 8, h: 13 },
      { i: 'c2_tracker', x: 0, y: 13, w: 12, h: 11 },
    ],
  },
  kev_hotlist: {
    name: 'Vulnerability / KEV Hotlist',
    icon: Flame,
    description: 'CISA KEV exploitation watch, due date countdowns and CVE vendor breakdown.',
    layout: [
      { i: 'cisa_kev', x: 0, y: 0, w: 7, h: 17 },
      { i: 'kev_countdown', x: 7, y: 0, w: 5, h: 9 },
      { i: 'cve_vendors', x: 7, y: 9, w: 5, h: 8 },
    ],
  },
};

export const DEFAULT_PRESET: PresetName = 'soc_triage';
