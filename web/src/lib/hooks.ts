import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, get, streamTenantOK } from "./api";

export interface Loaded<T> {
  data: T | undefined;
  error: ApiError | undefined;
  loading: boolean;
  reload: () => void;
}

/** Loads a GET endpoint, optionally polling. Keeps the last good data while refreshing. */
export function useGet<T>(path: string | null, pollMs = 0): Loaded<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<ApiError>();
  const [loading, setLoading] = useState(true);
  const [n, setN] = useState(0);
  const reload = useCallback(() => setN((x) => x + 1), []);
  useEffect(() => {
    if (!path) return;
    let alive = true;
    const load = () =>
      get<T>(path)
        .then((d) => {
          if (alive) {
            setData(d);
            setError(undefined);
          }
        })
        .catch((e: ApiError) => alive && setError(e))
        .finally(() => alive && setLoading(false));
    load();
    const t = pollMs > 0 ? window.setInterval(load, pollMs) : 0;
    return () => {
      alive = false;
      if (t) window.clearInterval(t);
    };
  }, [path, pollMs, n]);
  return { data, error, loading, reload };
}

export interface LiveEvent {
  type: string;
  data: unknown;
}

/** Subscribes to the server-sent event stream for the caller's tenant. */
export function useEvents(onEvent: (e: LiveEvent) => void): "connecting" | "live" | "offline" {
  const [state, setState] = useState<"connecting" | "live" | "offline">("connecting");
  const cb = useRef(onEvent);
  cb.current = onEvent;
  useEffect(() => {
    const es = new EventSource("/api/v1/events", { withCredentials: true });
    es.onopen = () => setState("live");
    // The first frame names the stream's tenant. A stream of another tenant (the session switched in another tab and
    // the stream reconnected there) is closed before it shows anything; the tab reloads (see streamTenantOK).
    es.addEventListener("tenant", (m) => {
      if (!streamTenantOK((m as MessageEvent<string>).data)) es.close();
    });
    es.onerror = () => setState(es.readyState === EventSource.CLOSED ? "offline" : "connecting");
    es.onmessage = (m) => {
      try {
        cb.current(JSON.parse(m.data) as LiveEvent);
      } catch {
        /* ignore malformed frames */
      }
    };
    return () => es.close();
  }, []);
  return state;
}

export function useNow(everyMs = 1000): number {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), everyMs);
    return () => window.clearInterval(t);
  }, [everyMs]);
  return now;
}

export function usePrefersReducedMotion(): boolean {
  const q = typeof window !== "undefined" ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
  const [v, setV] = useState(q?.matches ?? false);
  useEffect(() => {
    if (!q) return;
    const f = () => setV(q.matches);
    q.addEventListener("change", f);
    return () => q.removeEventListener("change", f);
  }, [q]);
  return v;
}
