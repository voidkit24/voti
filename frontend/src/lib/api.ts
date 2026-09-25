import {
  ApiErrorBody,
  CVEResponse,
  EngineStats,
  IndicatorsResponse,
  MalwareFamiliesResponse,
  TriageVerdict,
} from '@/types/contracts';
import {
  MOCK_CVES,
  MOCK_MALWARE,
  MOCK_STATS,
  mockIndicatorPage,
} from './mockData';
import { demoLookup } from './demoTriage';

export const API_BASE = (process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8080').replace(/\/$/, '');

/** An error response from a reachable backend (bad input, etc.). */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

/** Result of a query; isLive is false when served from the embedded demo dataset. */
export interface Result<T> {
  data: T;
  isLive: boolean;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    cache: 'no-store',
    ...init,
    headers: { Accept: 'application/json', ...init?.headers },
  });
  if (!res.ok) {
    let body: Partial<ApiErrorBody> = {};
    try {
      body = await res.json();
    } catch {
      // non-JSON error body
    }
    throw new ApiError(res.status, body.code ?? 'HTTP_ERROR', body.message ?? `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

/**
 * Runs a live query, falling back to demo data only when the engine is
 * unreachable. Errors from a reachable engine (e.g. 400 for an invalid IOC)
 * are rethrown so the UI never presents demo data as a real answer.
 */
async function withFallback<T>(live: () => Promise<T>, demo: () => T): Promise<Result<T>> {
  try {
    return { data: await live(), isLive: true };
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    return { data: demo(), isLive: false };
  }
}

export interface IndicatorQuery {
  page?: number;
  limit?: number;
  type?: string;
  search?: string;
  severity?: string;
  source?: string;
  threat_type?: string;
}

function query(params: Record<string, string | number | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== '' && v !== 'all') q.set(k, String(v));
  }
  const s = q.toString();
  return s ? `?${s}` : '';
}

export function fetchEngineStats(signal?: AbortSignal): Promise<Result<EngineStats>> {
  return withFallback(
    () => request<EngineStats>('/api/v1/stats', { signal }),
    () => MOCK_STATS,
  );
}

export function fetchIndicators(q: IndicatorQuery = {}, signal?: AbortSignal): Promise<Result<IndicatorsResponse>> {
  return withFallback(
    () => request<IndicatorsResponse>(`/api/v1/indicators${query({ ...q })}`, { signal }),
    () => mockIndicatorPage(q),
  );
}

export function fetchCves(search?: string, signal?: AbortSignal): Promise<Result<CVEResponse>> {
  return withFallback(
    () => request<CVEResponse>(`/api/v1/cve/kev${query({ search })}`, { signal }),
    () => {
      const s = search?.toLowerCase() ?? '';
      const cves = MOCK_CVES.filter(
        (c) => !s || [c.cve_id, c.vendor, c.product, c.vulnerability_name].some((v) => v.toLowerCase().includes(s)),
      );
      return { total: cves.length, cves };
    },
  );
}

export function fetchTopMalware(limit = 8, signal?: AbortSignal): Promise<Result<MalwareFamiliesResponse>> {
  return withFallback(
    () => request<MalwareFamiliesResponse>(`/api/v1/malware/top${query({ limit })}`, { signal }),
    () => ({ ...MOCK_MALWARE, families: MOCK_MALWARE.families.slice(0, limit) }),
  );
}

export function lookupIoc(ioc: string, signal?: AbortSignal): Promise<Result<TriageVerdict>> {
  return withFallback(
    () => request<TriageVerdict>(`/api/v1/lookup${query({ ioc })}`, { signal }),
    () => {
      const v = demoLookup(ioc);
      if (!v) throw new ApiError(400, 'BAD_REQUEST', 'Invalid IOC format supplied.');
      return v;
    },
  );
}
