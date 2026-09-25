import type { ComponentType } from 'react';
import type { WidgetProps } from '@/components/widgets/types';
import { C2TrackerWidget } from '@/components/widgets/C2TrackerWidget';
import { CisaKevWatch } from '@/components/widgets/CisaKevWatch';
import { CveVendorBreakdown } from '@/components/widgets/CveVendorBreakdown';
import { FeedHealthGrid } from '@/components/widgets/FeedHealthGrid';
import { IocStreamTable } from '@/components/widgets/IocStreamTable';
import { KevDueDateCountdown } from '@/components/widgets/KevDueDateCountdown';
import { MalwareBreakdown } from '@/components/widgets/MalwareBreakdown';
import { QuickLookupWidget } from '@/components/widgets/QuickLookupWidget';
import { ThreatFoxPayloadTracker } from '@/components/widgets/ThreatFoxPayloadTracker';

/** Maps WidgetConfig.component keys to React components. */
export const WIDGET_COMPONENTS: Record<string, ComponentType<WidgetProps>> = {
  QuickLookupWidget,
  IocStreamTable,
  C2TrackerWidget,
  FeedHealthGrid,
  MalwareBreakdown,
  ThreatFoxPayloadTracker,
  CisaKevWatch,
  KevDueDateCountdown,
  CveVendorBreakdown,
};
