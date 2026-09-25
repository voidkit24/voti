// Embedded demo dataset used when the Go engine is unreachable.
// Generated from the engine's own offline fixtures so demo mode mirrors the
// real API; all IOCs are RFC 5737 / RFC 2606 documentation values.
import type {
  CVEItem,
  EngineStats,
  Indicator,
  IndicatorsResponse,
  MalwareFamiliesResponse,
} from '@/types/contracts';
import type { IndicatorQuery } from './api';
import dataset from './mock/dataset.json';

export const MOCK_STATS = dataset.stats as EngineStats;
export const MOCK_INDICATORS = dataset.indicators as Indicator[];
export const MOCK_CVES = dataset.cves as CVEItem[];
export const MOCK_MALWARE = dataset.malware as MalwareFamiliesResponse;

/** Applies the backend's filter and pagination semantics to the demo set. */
export function mockIndicatorPage(q: IndicatorQuery): IndicatorsResponse {
  const page = Math.max(q.page ?? 1, 1);
  const limit = Math.min(Math.max(q.limit ?? 50, 1), 200);
  const s = q.search?.trim().toLowerCase() ?? '';
  const matches = MOCK_INDICATORS.filter(
    (i) =>
      (!q.type || q.type === 'all' || i.type === q.type) &&
      (!q.severity || i.severity === q.severity) &&
      (!q.source || i.source === q.source) &&
      (!q.threat_type || i.threat_type === q.threat_type) &&
      (!s ||
        i.value.toLowerCase().includes(s) ||
        i.malware_family.toLowerCase().includes(s) ||
        i.tags.some((t) => t.toLowerCase() === s)),
  );
  return {
    total: matches.length,
    page,
    limit,
    indicators: matches.slice((page - 1) * limit, page * limit),
  };
}
