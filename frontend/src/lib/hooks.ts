'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import type { Result } from './api';

export interface PolledQuery<T> {
  data?: T;
  isLive: boolean;
  error: string | null;
  loading: boolean;
  refresh: () => void;
}

/**
 * Runs fetcher on mount, whenever key changes, on every refresh(), whenever
 * refreshToken changes, and every intervalMs (0 disables polling). Stale
 * responses from superseded requests are discarded.
 */
export function usePolledQuery<T>(
  fetcher: (signal: AbortSignal) => Promise<Result<T>>,
  key: string,
  intervalMs: number,
  refreshToken = 0,
): PolledQuery<T> {
  const [state, setState] = useState<{ data?: T; isLive: boolean; error: string | null; loading: boolean }>({
    isLive: false,
    error: null,
    loading: true,
  });
  const [tick, setTick] = useState(0);
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  useEffect(() => {
    const ctrl = new AbortController();
    setState((s) => ({ ...s, loading: true }));
    fetcherRef
      .current(ctrl.signal)
      .then((r) => setState({ data: r.data, isLive: r.isLive, error: null, loading: false }))
      .catch((err: unknown) => {
        if (ctrl.signal.aborted) return;
        setState((s) => ({ ...s, error: err instanceof Error ? err.message : String(err), loading: false }));
      });
    return () => ctrl.abort();
  }, [key, tick, refreshToken]);

  useEffect(() => {
    if (!intervalMs) return;
    const id = setInterval(() => setTick((t) => t + 1), intervalMs);
    return () => clearInterval(id);
  }, [intervalMs]);

  const refresh = useCallback(() => setTick((t) => t + 1), []);
  return { ...state, refresh };
}

/** Debounces a fast-changing value (e.g. a search box). */
export function useDebounced<T>(value: T, ms = 300): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const id = setTimeout(() => setV(value), ms);
    return () => clearTimeout(id);
  }, [value, ms]);
  return v;
}

/** False during SSR and the hydration render, true afterwards. */
export function useMounted(): boolean {
  const [mounted, setMounted] = useState(false);
  useEffect(() => setMounted(true), []);
  return mounted;
}
