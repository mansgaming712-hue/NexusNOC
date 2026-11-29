import { useEffect, useRef, useState } from "react";
import { get } from "./api";
import { useEvents, type LiveEvent } from "./hooks";
import type { Incident, Live, MTRStatus, Overview, Point } from "./types";

const KEEP = 120;

export interface FeedItem {
  id: string;
  at: number;
  kind: "opened" | "resolved" | "suppressed" | "mtr";
  text: string;
  severity?: string;
  href?: string;
}

/** Overview data kept fresh by the event stream, plus a short per-monitor history for sparklines. */
export function useLiveOverview() {
  const [ov, setOv] = useState<Overview>();
  const [error, setError] = useState<Error>();
  const [points, setPoints] = useState<Record<number, Point[]>>({});
  const [feed, setFeed] = useState<FeedItem[]>([]);
  const seeded = useRef(false);

  const load = () =>
    get<Overview>("/api/v1/overview")
      .then((d) => {
        setOv(d);
        setError(undefined);
        if (!seeded.current) {
          seeded.current = true;
          d.live.slice(0, 60).forEach((l) =>
            get<{ recent?: Point[] }>(`/api/v1/monitors/${l.monitor_id}`)
              .then((m) => m.recent && setPoints((p) => ({ ...p, [l.monitor_id]: m.recent!.slice(-KEEP) })))
              .catch(() => undefined),
          );
        }
      })
      .catch((e: Error) => setError(e));

  useEffect(() => {
    void load();
    const t = window.setInterval(load, 15000);
    return () => window.clearInterval(t);
  }, []);

  const state = useEvents((e: LiveEvent) => {
    if (e.type === "sample") {
      const l = e.data as Live;
      setOv((o) => (o ? { ...o, live: o.live.map((x) => (x.monitor_id === l.monitor_id ? l : x)) } : o));
      setPoints((p) => {
        const arr = (p[l.monitor_id] ?? []).concat({ t: Date.parse(l.last_at), ok: l.last_ok, ms: l.last_ok ? (l.last_rtt_ms ?? undefined) : undefined });
        return { ...p, [l.monitor_id]: arr.slice(-KEEP) };
      });
    } else if (e.type === "incident.opened" || e.type === "incident.resolved") {
      const inc = e.data as Incident;
      const opened = e.type === "incident.opened";
      setFeed((f) => [{ id: e.type + inc.id + Date.now(), at: Date.now(), kind: opened ? ("opened" as const) : ("resolved" as const), text: inc.title, severity: inc.severity, href: `#/incidents/${inc.id}` }, ...f].slice(0, 50));
      void load();
    } else if (e.type === "alert.suppressed") {
      const d = e.data as { monitor_id: number; reason: string };
      setFeed((f) => [{ id: "s" + Date.now() + Math.random(), at: Date.now(), kind: "suppressed" as const, text: `Alert suppressed for monitor ${d.monitor_id}: ${d.reason}`, href: `#/monitors/${d.monitor_id}` }, ...f].slice(0, 50));
    } else if (e.type === "mtr") {
      const st = e.data as MTRStatus;
      setOv((o) => (o ? { ...o, mtr: o.mtr.map((x) => (x.target_id === st.target_id ? st : x)) } : o));
      const ch = st.snapshot?.changes ?? [];
      const last = ch[ch.length - 1];
      const at = last?.at;
      if (last && at && Date.now() - Date.parse(at) < 5000) {
        setFeed((f) => (f.some((x) => x.id === "r" + st.target_id + at) ? f : [{ id: "r" + st.target_id + at, at: Date.parse(at), kind: "mtr" as const, text: `${st.name}: hop ${last.ttl} changed ${last.before || "?"} → ${last.after || "?"}`, href: `#/mtr/${st.target_id}` }, ...f].slice(0, 50)));
      }
    }
  });

  return { ov, error, points, feed, state, reload: load };
}
