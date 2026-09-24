import { EngineStats, IndicatorsResponse, CVEResponse, TriageVerdict } from '@/types/contracts';
import { MOCK_STATS, MOCK_INDICATORS, MOCK_CVES, MOCK_LOOKUP_VERDICT } from './mockData';

const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8080';

export async function fetchEngineStats(): Promise<{ data: EngineStats; isLive: boolean }> {
  try {
    const res = await fetch(`${API_BASE}/api/v1/stats`, {
      cache: 'no-store',
      headers: { Accept: 'application/json' },
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    return { data, isLive: true };
  } catch {
    // Return embedded mock fallback if backend is offline or during static build
    return { data: MOCK_STATS, isLive: false };
  }
}

export async function fetchIndicators(
  page = 1,
  limit = 50,
  type?: string,
  search?: string
): Promise<{ data: IndicatorsResponse; isLive: boolean }> {
  try {
    const params = new URLSearchParams({
      page: String(page),
      limit: String(limit),
    });
    if (type && type !== 'all') params.set('type', type);
    if (search) params.set('search', search);

    const res = await fetch(`${API_BASE}/api/v1/indicators?${params.toString()}`, {
      cache: 'no-store',
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    return { data, isLive: true };
  } catch {
    let filtered = [...MOCK_INDICATORS];
    if (type && type !== 'all') {
      filtered = filtered.filter((i) => i.type === type);
    }
    if (search) {
      const q = search.toLowerCase();
      filtered = filtered.filter(
        (i) =>
          i.value.toLowerCase().includes(q) ||
          i.malware_family.toLowerCase().includes(q) ||
          i.threat_type.toLowerCase().includes(q)
      );
    }
    return {
      data: {
        total: filtered.length,
        page,
        limit,
        indicators: filtered,
      },
      isLive: false,
    };
  }
}

export async function fetchCves(
  search?: string
): Promise<{ data: CVEResponse; isLive: boolean }> {
  try {
    const params = new URLSearchParams();
    if (search) params.set('search', search);

    const res = await fetch(`${API_BASE}/api/v1/cve/kev?${params.toString()}`, {
      cache: 'no-store',
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    return { data, isLive: true };
  } catch {
    let filtered = [...MOCK_CVES];
    if (search) {
      const q = search.toLowerCase();
      filtered = filtered.filter(
        (c) =>
          c.cve_id.toLowerCase().includes(q) ||
          c.vendor.toLowerCase().includes(q) ||
          c.product.toLowerCase().includes(q)
      );
    }
    return {
      data: {
        total: filtered.length,
        cves: filtered,
      },
      isLive: false,
    };
  }
}

export async function lookupIoc(ioc: string): Promise<{ data: TriageVerdict; isLive: boolean }> {
  try {
    const res = await fetch(`${API_BASE}/api/v1/lookup?ioc=${encodeURIComponent(ioc)}`, {
      cache: 'no-store',
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    return { data, isLive: true };
  } catch {
    // Return sample lookup result defanged for demonstration
    const fallback: TriageVerdict = {
      ...MOCK_LOOKUP_VERDICT,
      query: ioc,
      defanged: ioc.replace(/\./g, '[.]').replace(/^https?:\/\//, 'hxxp://'),
    };
    return { data: fallback, isLive: false };
  }
}
