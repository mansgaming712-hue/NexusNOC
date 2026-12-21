import { useMemo, useState } from "react";
import { navigate } from "../lib/router";
import { useLiveOverview } from "../lib/live";
import { useNow } from "../lib/hooks";
import { ago, duration, kindLabel, ms, pct } from "../lib/format";
import type { Live, Overview, Point } from "../lib/types";
import { Sparkline } from "../components/charts";
import { Card, DemoTag, Empty, ErrorState, Loading, PageHead, Pill, Seg } from "../components/ui";
import { Icon } from "../components/Icons";
import { Wordmark } from "../components/Brand";
import { useSession } from "../lib/session";
import { t } from "../lib/i18n";

const ORDER: Record<string, number> = { down: 0, degraded: 1, pending: 2, up: 3, paused: 4 };

function median(xs: number[]): number | null {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

function Kpis({ ov }: { ov: Overview }) {
  const by = ov.monitors.by_status;
  const crit = ov.incidents.filter((i) => i.severity === "critical").length;
  const lat = median(ov.live.filter((l) => l.status !== "down").map((l) => l.summary.p50_ms).filter((v): v is number => v !== null));
  const sent = ov.live.reduce((a, l) => a + l.summary.sent, 0);
  const recv = ov.live.reduce((a, l) => a + l.summary.received, 0);
  return (
    <div className="kpis" role="list">
      <div className="kpi" role="listitem">
        <div className="label">{t("Monitors")}</div>
        <div className="value">{ov.monitors.total}</div>
        <div className="hint">{ov.monitors.paused ? t("{n} paused", { n: ov.monitors.paused }) : t("all enabled")}</div>
      </div>
      <div className={"kpi" + (by.down ? " down" : "")} role="listitem">
        <div className="label">
          <span className="dot down" /> {t("Down")}
        </div>
        <div className="value">{by.down ?? 0}</div>
        <div className="hint">{t("last 2 checks failed")}</div>
      </div>
      <div className={"kpi" + (by.degraded ? " warn" : "")} role="listitem">
        <div className="label">
          <span className="dot degraded" /> {t("Degraded")}
        </div>
        <div className="value">{by.degraded ?? 0}</div>
        <div className="hint">{t("loss in recent checks")}</div>
      </div>
      <div className="kpi" role="listitem">
        <div className="label">
          <span className="dot up" /> {t("Up")}
        </div>
        <div className="value">{by.up ?? 0}</div>
        <div className="hint">{by.pending ? t("{n} waiting for data", { n: by.pending }) : " "}</div>
      </div>
      <div className={"kpi" + (crit ? " down" : ov.incidents.length ? " warn" : "")} role="listitem">
        <div className="label">{t("Active incidents")}</div>
        <div className="value">{ov.incidents.length}</div>
        <div className="hint">{crit ? t("{n} critical", { n: crit }) : t("none critical")}</div>
      </div>
      <div className="kpi" role="listitem">
        <div className="label">{t("Check success")}</div>
        <div className="value">{sent ? pct((recv / sent) * 100, 2) : "—"}</div>
        <div className="hint">{t("median p50 {lat} · {n} checks in window", { lat: ms(lat), n: sent })}</div>
      </div>
    </div>
  );
}

export function MonitorTile({ l, points }: { l: Live; points?: Point[] }) {
  return (
    <button className={"tile " + l.status} onClick={() => navigate(`/monitors/${l.monitor_id}`)} aria-label={`${l.name}: ${t(l.status)}`}>
      <div className="top">
        <span className={"dot " + l.status} aria-hidden="true" />
        <span className="nm">{l.name}</span>
        {l.demo && <DemoTag />}
        <span className="badge" style={{ marginLeft: "auto" }}>
          {kindLabel(l.kind)}
        </span>
      </div>
      <Sparkline points={points ?? []} />
      <div className="meta">
        <span title={t("median latency in the window")}>p50 {ms(l.summary.p50_ms)}</span>
        <span title={t("95th percentile")}>p95 {ms(l.summary.p95_ms)}</span>
        <span title={t("loss in the window")} className={l.summary.loss_pct > 0 ? "" : "faint"}>
          {t("loss")} {pct(l.summary.loss_pct)}
        </span>
      </div>
      {l.status !== "up" && l.last_error && <div className="small ellipsis" style={{ color: "var(--down)" }}>{l.last_error}</div>}
    </button>
  );
}

export function OverviewPage() {
  const { ov, error, points, feed, state, reload } = useLiveOverview();
  const now = useNow(5000);
  const [filter, setFilter] = useState<"all" | "problems">("all");
  const [q, setQ] = useState("");
  const live = useMemo(() => {
    const l = (ov?.live ?? []).filter((x) => (filter === "all" || x.status === "down" || x.status === "degraded") && (!q || (x.name + " " + x.target).toLowerCase().includes(q.toLowerCase())));
    return l.sort((a, b) => (ORDER[a.status] ?? 9) - (ORDER[b.status] ?? 9) || a.name.localeCompare(b.name));
  }, [ov, filter, q]);

  return (
    <>
      <PageHead
        title={t("Command center")}
        sub={
          <span className="row">
            <span className={"dot " + (state === "live" ? "live" : "pending")} aria-hidden="true" />
            {state === "live" ? t("Live") : state === "connecting" ? t("Connecting to live updates…") : t("Live updates offline, refreshing every 15 s")}
            {ov && <span className="faint">· {t("updated {when}", { when: ago(ov.generated_at, now) })}</span>}
          </span>
        }
        actions={
          <>
            <a className="btn" href="#/wall">
              <Icon name="wall" /> {t("Wallboard")}
            </a>
            <a className="btn primary" href="#/monitors?new=1">
              <Icon name="plus" /> {t("Monitor")}
            </a>
          </>
        }
      />
      {error && !ov && <ErrorState error={error} retry={reload} />}
      {!ov && !error && <Loading rows={6} />}
      {ov && (
        <div className="stack">
          <Kpis ov={ov} />
          <div className="grid main-side">
            <Card
              title={t("Monitors")}
              right={
                <>
                  <input className="sm" placeholder={t("Filter")} value={q} onChange={(e) => setQ(e.target.value)} aria-label={t("Filter monitors")} style={{ width: 160, minHeight: 28, padding: "3px 8px" }} />
                  <Seg
                    label={t("Show")}
                    value={filter}
                    onChange={setFilter}
                    options={[
                      { value: "all", label: t("All") },
                      { value: "problems", label: t("Problems") },
                    ]}
                  />
                </>
              }
            >
              {ov.live.length === 0 ? (
                <Empty title={t("No monitors yet")} action={<a className="btn primary" href="#/monitors?new=1">{t("Create a monitor")}</a>}>
                  {t("Add an ICMP, TCP, HTTP, TLS, DNS or NTP check. Results appear here within seconds.")}
                </Empty>
              ) : live.length === 0 ? (
                <Empty title={filter === "problems" ? t("No problems right now") : t("Nothing matches the filter")} />
              ) : (
                <div className="tiles">
                  {live.map((l) => (
                    <MonitorTile key={l.monitor_id} l={l} points={points[l.monitor_id]} />
                  ))}
                </div>
              )}
            </Card>
            <div className="stack">
              <Card title={t("Active incidents")} right={<a href="#/incidents">{t("All")}</a>} flush>
                {ov.incidents.length === 0 ? (
                  <Empty title={t("No active incidents")} />
                ) : (
                  <ul className="feed">
                    {ov.incidents.slice(0, 8).map((i) => (
                      <li key={i.id}>
                        <Pill status={i.severity} />
                        <a href={`#/incidents/${i.id}`} className="ellipsis" style={{ color: "var(--text)" }}>
                          {i.title}
                        </a>
                        <span className="when">{duration(i.opened_at, now)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
              <Card title={t("Paths (MTR)")} right={<a href="#/mtr">{t("All")}</a>} flush>
                {ov.mtr.length === 0 ? (
                  <Empty title={t("No paths traced")}>
                    <a href="#/mtr?new=1">{t("Start a continuous MTR")}</a> {t("to see each hop.")}
                  </Empty>
                ) : (
                  <ul className="feed">
                    {ov.mtr.map((m) => (
                      <li key={m.target_id}>
                        <Pill status={m.state === "error" ? "down" : m.snapshot?.dest_ttl ? "up" : "pending"}>{m.state === "error" ? t("Error") : m.snapshot?.dest_ttl ? t("{n} hops", { n: m.snapshot.dest_ttl }) : t("Tracing")}</Pill>
                        <a href={`#/mtr/${m.target_id}`} className="ellipsis" style={{ color: "var(--text)" }}>
                          {m.name}
                        </a>
                        <span className="when">{t("loss")} {pct(m.snapshot?.end_to_end_loss_pct ?? null)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
              <Card title={t("Event feed")} flush>
                {feed.length === 0 ? (
                  <div className="empty small">{t("Incidents, suppressions and route changes appear here as they happen.")}</div>
                ) : (
                  <ul className="feed">
                    {feed.slice(0, 12).map((f) => (
                      <li key={f.id}>
                        <Pill status={f.kind === "opened" ? (f.severity ?? "warning") : f.kind === "resolved" ? "up" : "info"}>{f.kind === "opened" ? t("Opened") : f.kind === "resolved" ? t("Resolved") : f.kind === "mtr" ? t("Route") : t("Suppressed")}</Pill>
                        <a href={f.href} className="small" style={{ color: "var(--text-2)" }}>
                          {f.text}
                        </a>
                        <span className="when">{ago(f.at, now)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
              {ov.maintenance.length > 0 && (
                <Card title={t("Maintenance now")} flush>
                  <ul className="feed">
                    {ov.maintenance.map((m) => (
                      <li key={m.id}>
                        <Pill status="info">{t("Active")}</Pill>
                        <span>{m.name}</span>
                        <span className="when">{t("ends in {d}", { d: duration(now, m.ends_at) })}</span>
                      </li>
                    ))}
                  </ul>
                </Card>
              )}
            </div>
          </div>
        </div>
      )}
    </>
  );
}

export function Wallboard() {
  const { ov, points, state } = useLiveOverview();
  const s = useSession();
  const now = useNow(1000);
  const live = [...(ov?.live ?? [])].sort((a, b) => (ORDER[a.status] ?? 9) - (ORDER[b.status] ?? 9) || a.name.localeCompare(b.name));
  return (
    <div className="wall">
      <div className="wall-head">
        <Wordmark />
        {s.me.demo && <DemoTag />}
        <span className="muted">{s.me.tenant.name}</span>
        <span className="row small muted">
          <span className={"dot " + (state === "live" ? "live" : "pending")} /> {state === "live" ? t("Live") : t("Reconnecting")}
        </span>
        <span className="wall-clock">{new Date(now).toLocaleTimeString()}</span>
        <a className="btn sm" href="#/overview">
          {t("Exit")}
        </a>
        <button className="btn sm" onClick={() => void document.documentElement.requestFullscreen?.()}>
          {t("Full screen")}
        </button>
      </div>
      {ov ? (
        <>
          <Kpis ov={ov} />
          {ov.incidents.length > 0 && (
            <Card title={t("Active incidents ({n})", { n: ov.incidents.length })} flush>
              <ul className="feed">
                {ov.incidents.slice(0, 6).map((i) => (
                  <li key={i.id}>
                    <Pill status={i.severity} />
                    <span>{i.title}</span>
                    <span className="when">{duration(i.opened_at, now)}</span>
                  </li>
                ))}
              </ul>
            </Card>
          )}
          <div className="tiles">
            {live.map((l) => (
              <MonitorTile key={l.monitor_id} l={l} points={points[l.monitor_id]} />
            ))}
          </div>
        </>
      ) : (
        <Loading rows={6} />
      )}
    </div>
  );
}
