import { Table } from "../components/Table";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { ApiError, del, post, put } from "../lib/api";
import { useGet, useNow } from "../lib/hooks";
import { navigate, query } from "../lib/router";
import { useSession } from "../lib/session";
import { ago, availability, dateTime, kindLabel, ms, pct } from "../lib/format";
import type { Agent, Incident, Live, Monitor, Point, Rollup, SLA, Site } from "../lib/types";
import { AvailBar, LatencyChart } from "../components/charts";
import { Async, DownloadLink, Card, DemoTag, Empty, Field, Modal, PageHead, Pill, Seg } from "../components/ui";
import { PublicationSettings } from "./PublicStatus";
import { Icon } from "../components/Icons";

const KINDS = [
  { value: "icmp", label: "ICMP ping", help: "Host name or IP address. Needs the NET_RAW capability (granted in the Docker image)." },
  { value: "tcp", label: "TCP connect", help: "Host name or IP address, plus a port." },
  { value: "http", label: "HTTP(S)", help: "Full URL, for example https://example.com/health." },
  { value: "tls", label: "TLS certificate", help: "Host name. Reports days until expiry and whether the chain verifies." },
  { value: "dns", label: "DNS query", help: "Name to resolve. Optionally a resolver and an expected answer." },
  { value: "ntp", label: "NTP", help: "NTP server host. Reports clock offset." },
];

interface Draft {
  name: string;
  kind: string;
  target: string;
  port: string;
  interval_s: string;
  timeout_ms: string;
  tags: string;
  site_id: string;
  agent_id: string;
  enabled: boolean;
  options: Record<string, string>;
}

function toDraft(m?: Monitor): Draft {
  return {
    name: m?.name ?? "",
    kind: m?.kind ?? "http",
    target: m?.target ?? "",
    port: m?.port ? String(m.port) : "",
    interval_s: String(m?.interval_s ?? 30),
    timeout_ms: String(m?.timeout_ms ?? 5000),
    tags: m?.tags ?? "",
    site_id: m?.site_id ? String(m.site_id) : "",
    agent_id: m?.agent_id ? String(m.agent_id) : "",
    enabled: m?.enabled ?? true,
    options: { ...(m?.options ?? {}) },
  };
}

function toBody(d: Draft) {
  const options: Record<string, string> = {};
  Object.entries(d.options).forEach(([k, v]) => {
    if (v !== "" && v !== "false") options[k] = v;
  });
  return {
    name: d.name.trim(),
    kind: d.kind,
    target: d.target.trim(),
    port: d.port ? Number(d.port) : 0,
    interval_s: Number(d.interval_s),
    timeout_ms: Number(d.timeout_ms),
    tags: d.tags,
    site_id: d.site_id ? Number(d.site_id) : null,
    agent_id: d.agent_id ? Number(d.agent_id) : null,
    enabled: d.enabled,
    options,
  };
}

function Opt({ d, set, k, label, help, placeholder, check }: { d: Draft; set: (d: Draft) => void; k: string; label: string; help?: string; placeholder?: string; check?: boolean }) {
  if (check)
    return (
      <label className="check field full">
        <input type="checkbox" checked={d.options[k] === "true"} onChange={(e) => set({ ...d, options: { ...d.options, [k]: e.target.checked ? "true" : "" } })} />
        {label}
        {help && <span className="help">{help}</span>}
      </label>
    );
  return (
    <Field label={label} help={help}>
      <input value={d.options[k] ?? ""} placeholder={placeholder} onChange={(e) => set({ ...d, options: { ...d.options, [k]: e.target.value } })} />
    </Field>
  );
}

export function MonitorForm({ monitor, onClose, onSaved }: { monitor?: Monitor; onClose: () => void; onSaved: (m: Monitor) => void }) {
  const [d, setD] = useState<Draft>(toDraft(monitor));
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [test, setTest] = useState<{ ok: boolean; error?: string; rtt_ms?: number; detail?: Record<string, unknown> } | null>(null);
  const sites = useGet<Site[]>("/api/v1/sites");
  const agents = useGet<Agent[]>("/api/v1/agents");
  const mons = useGet<Monitor[]>("/api/v1/monitors");
  const kind = KINDS.find((k) => k.value === d.kind);
  const needsPort = d.kind === "tcp" || d.kind === "tls";

  async function save(e: FormEvent) {
    e.preventDefault();
    setErr("");
    setBusy(true);
    try {
      const m = monitor ? await put<Monitor>(`/api/v1/monitors/${monitor.id}`, toBody(d)) : await post<Monitor>("/api/v1/monitors", toBody(d));
      onSaved(m);
    } catch (e2) {
      setErr((e2 as ApiError).message);
    } finally {
      setBusy(false);
    }
  }
  async function runTest() {
    setErr("");
    setTest(null);
    setBusy(true);
    try {
      setTest(await post("/api/v1/monitors/test", toBody(d)));
    } catch (e2) {
      setErr((e2 as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title={monitor ? `Edit ${monitor.name}` : "New monitor"}
      onClose={onClose}
      wide
      footer={
        <>
          <button type="button" className="btn" onClick={runTest} disabled={busy || !d.target || d.agent_id !== ""} title={d.agent_id ? "Checks run by an agent are tested by that agent once saved." : undefined}>
            Test now
          </button>
          <span style={{ flex: 1 }} />
          <button type="button" className="btn ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" form="monitor-form" disabled={busy}>
            {monitor ? "Save" : "Create monitor"}
          </button>
        </>
      }
    >
      <form id="monitor-form" className="form two" onSubmit={save}>
        {err && (
          <div className="err field full" role="alert">
            {err}
          </div>
        )}
        <Field label="Name">
          <input required value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} placeholder="Checkout API" />
        </Field>
        <Field label="Type">
          <select value={d.kind} onChange={(e) => setD({ ...d, kind: e.target.value, options: {} })}>
            {KINDS.map((k) => (
              <option key={k.value} value={k.value}>
                {k.label}
              </option>
            ))}
          </select>
        </Field>
        <Field label={d.kind === "http" ? "URL" : d.kind === "dns" ? "Name to resolve" : "Host"} help={kind?.help} full={!needsPort}>
          <input required value={d.target} onChange={(e) => setD({ ...d, target: e.target.value })} placeholder={d.kind === "http" ? "https://example.com/health" : "example.com"} />
        </Field>
        {needsPort && (
          <Field label="Port">
            <input inputMode="numeric" value={d.port} onChange={(e) => setD({ ...d, port: e.target.value })} placeholder={d.kind === "tls" ? "443" : "443"} />
          </Field>
        )}
        <Field label="Interval (seconds)" help="How often to check, 1 to 86400.">
          <input inputMode="numeric" value={d.interval_s} onChange={(e) => setD({ ...d, interval_s: e.target.value })} />
        </Field>
        <Field label="Timeout (ms)" help="Must not exceed the interval.">
          <input inputMode="numeric" value={d.timeout_ms} onChange={(e) => setD({ ...d, timeout_ms: e.target.value })} />
        </Field>
        {d.kind === "http" && (
          <>
            <Opt d={d} set={setD} k="expect_status" label="Expected status" placeholder="200" help="Leave empty to accept 2xx and 3xx." />
            <Opt d={d} set={setD} k="keyword" label="Body must contain" placeholder="healthy" />
            <Opt d={d} set={setD} k="insecure" label="Skip certificate verification (shown in results)" check />
          </>
        )}
        {d.kind === "tls" && (
          <>
            <Opt d={d} set={setD} k="server_name" label="Server name (SNI)" placeholder="defaults to the host" />
            <Opt d={d} set={setD} k="allow_untrusted" label="Stay up when the chain does not verify (internal CA)" check />
          </>
        )}
        {d.kind === "dns" && (
          <>
            <Opt d={d} set={setD} k="type" label="Record type" placeholder="A" help="A, AAAA, CNAME, MX, TXT, NS" />
            <Opt d={d} set={setD} k="server" label="Resolver" placeholder="system resolver" help="host or host:port" />
            <Opt d={d} set={setD} k="expect" label="Expected answer contains" />
          </>
        )}
        {(d.kind === "icmp" || d.kind === "tcp") && <Opt d={d} set={setD} k="ipv6" label="Use IPv6" check />}
        <Field label="Run from" help="A probe agent runs the check from its own network; the server never contacts the target.">
          <select value={d.agent_id} onChange={(e) => setD({ ...d, agent_id: e.target.value })}>
            <option value="">This server</option>
            {agents.data
              ?.filter((a) => !a.revoked || String(a.id) === d.agent_id)
              .map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name}
                  {a.revoked ? " (revoked)" : ""}
                </option>
              ))}
          </select>
        </Field>
        <Field label="Site">
          <select value={d.site_id} onChange={(e) => setD({ ...d, site_id: e.target.value })}>
            <option value="">No site</option>
            {sites.data?.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Depends on" help="Upstream monitors. While every one of them is down, this monitor's alerts join the upstream incident instead of notifying on their own. Hold Ctrl or Cmd to choose several.">
          <select
            multiple
            size={Math.min(6, Math.max(3, mons.data?.length ?? 0))}
            value={(d.options.depends_on ?? "").split(",").filter(Boolean)}
            onChange={(e) => setD({ ...d, options: { ...d.options, depends_on: Array.from(e.target.selectedOptions, (o) => o.value).join(",") } })}
          >
            {mons.data
              ?.filter((m) => m.id !== monitor?.id)
              .map((m) => (
                <option key={m.id} value={m.id}>
                  {m.name}
                </option>
              ))}
          </select>
        </Field>
        <Field label="Tags" help="Comma separated.">
          <input value={d.tags} onChange={(e) => setD({ ...d, tags: e.target.value })} />
        </Field>
        <label className="check field">
          <input type="checkbox" checked={d.enabled} onChange={(e) => setD({ ...d, enabled: e.target.checked })} /> Enabled
        </label>
        {test && (
          <div className={"field full " + (test.ok ? "ok-note" : "err")} role="status">
            <b>{test.ok ? `Success in ${ms(test.rtt_ms ?? null)}` : `Failed: ${test.error}`}</b>
            {test.detail && (
              <div className="mono small" style={{ marginTop: 6, whiteSpace: "pre-wrap" }}>
                {Object.entries(test.detail)
                  .map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`)
                  .join("\n")}
              </div>
            )}
          </div>
        )}
      </form>
    </Modal>
  );
}

export function MonitorsPage({ path }: { path: string }) {
  const s = useSession();
  const q = useGet<Monitor[]>("/api/v1/monitors", 10000);
  const [edit, setEdit] = useState<Monitor | "new" | null>(query(path).get("new") ? "new" : null);
  const [filter, setFilter] = useState("");
  useEffect(() => {
    if (query(path).get("new")) setEdit("new");
  }, [path]);
  const list = useMemo(() => (q.data ?? []).filter((m) => !filter || `${m.name} ${m.target} ${m.tags} ${m.kind}`.toLowerCase().includes(filter.toLowerCase())), [q.data, filter]);
  const write = s.can("monitors:write");
  return (
    <>
      <PageHead
        title="Monitors"
        sub="Every check this server runs. Values are from the last 300 results held in memory."
        actions={
          <>
            <input placeholder="Filter by name, target, tag" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filter monitors" style={{ width: 240 }} />
            {write && (
              <button className="btn primary" onClick={() => setEdit("new")}>
                <Icon name="plus" /> New monitor
              </button>
            )}
          </>
        }
      />
      <Card flush>
        <Async q={q}>
          {(data) =>
            data.length === 0 ? (
              <Empty title="No monitors yet" action={write && <button className="btn primary" onClick={() => setEdit("new")}>Create the first monitor</button>}>
                Monitors check a host, port, URL, certificate, DNS name or NTP server on an interval.
              </Empty>
            ) : list.length === 0 ? (
              <Empty title="No matching monitors">Clear the filter to see all monitors.</Empty>
            ) : (
              <Table label="Monitors">
                  <thead>
                    <tr>
                      <th>Status</th>
                      <th>Name</th>
                      <th>Type</th>
                      <th>Target</th>
                      <th>Recent</th>
                      <th className="num">p50</th>
                      <th className="num">p95</th>
                      <th className="num">Jitter</th>
                      <th className="num">Loss</th>
                      <th>Last check</th>
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((m) => (
                      <MonitorRow key={m.id} m={m} />
                    ))}
                  </tbody>
                </Table>
            )
          }
        </Async>
      </Card>
      {edit && (
        <MonitorForm
          monitor={edit === "new" ? undefined : edit}
          onClose={() => {
            setEdit(null);
            if (query(path).get("new")) navigate("/monitors");
          }}
          onSaved={(m) => {
            setEdit(null);
            q.reload();
            navigate(`/monitors/${m.id}`);
          }}
        />
      )}
    </>
  );
}

function MonitorRow({ m }: { m: Monitor }) {
  const l = m.live;
  const st = !m.enabled ? "paused" : (l?.status ?? "pending");
  return (
    <tr className="click" onClick={() => navigate(`/monitors/${m.id}`)}>
      <td>
        <Pill status={st} />
      </td>
      <td className="name ellipsis">
        <a href={`#/monitors/${m.id}`} onClick={(e) => e.stopPropagation()} style={{ color: "var(--text)" }}>
          {m.name}
        </a>{" "}
        {m.demo && <DemoTag />}
        {m.tags && <div className="sub">{m.tags}</div>}
      </td>
      <td>
        <span className="badge">{kindLabel(m.kind)}</span>
      </td>
      <td className="mono ellipsis" style={{ maxWidth: 260 }}>
        {m.target}
        {m.port ? `:${m.port}` : ""}
      </td>
      <td style={{ width: 120 }}>
        <MiniRecent live={l} />
      </td>
      <td className="num">{ms(l?.summary.p50_ms)}</td>
      <td className="num">{ms(l?.summary.p95_ms)}</td>
      <td className="num">{ms(l?.summary.jitter_ms)}</td>
      <td className="num">{l ? pct(l.summary.loss_pct) : "—"}</td>
      <td className="nowrap faint">{l?.last_at && !l.last_at.startsWith("0001") ? ago(l.last_at) : "—"}</td>
    </tr>
  );
}

function MiniRecent({ live }: { live?: Live }) {
  if (!live || live.summary.sent === 0) return <span className="faint small">no data</span>;
  const bar = (live.summary.received / live.summary.sent) * 100;
  return (
    <div className="hop-bar" title={`${live.summary.received} of ${live.summary.sent} checks succeeded`}>
      <i style={{ width: `${100 - bar}%` }} />
    </div>
  );
}

type Range = "live" | "1h" | "24h" | "7d";
const RANGE_MS: Record<Range, number> = { live: 0, "1h": 3600e3, "24h": 86400e3, "7d": 7 * 86400e3 };

function RangeChart({ id, range }: { id: number; range: Range }) {
  const [to] = useState(() => Date.now());
  const from = to - RANGE_MS[range];
  const raw = useGet<{ ts: number; ok: boolean; rtt_us: number | null }[]>(range === "1h" ? `/api/v1/monitors/${id}/samples?from=${from}&to=${to}&limit=20000` : null);
  const roll = useGet<Rollup[]>(range === "24h" || range === "7d" ? `/api/v1/monitors/${id}/rollups?from=${from}&to=${to}` : null);
  if (range === "1h")
    return (
      <Async q={raw}>
        {(rows) => (
          <LatencyChart
            from={from}
            to={to}
            points={[...rows].reverse().map((r) => ({ t: r.ts, ok: r.ok, ms: r.rtt_us === null ? undefined : r.rtt_us / 1000 }))}
          />
        )}
      </Async>
    );
  return <Async q={roll}>{(rows) => <LatencyChart from={from} to={to} rollups={rows} bucketMs={300e3} />}</Async>;
}

function SLAStrip({ id }: { id: number }) {
  const [now] = useState(() => Date.now());
  const d1 = useGet<SLA>(`/api/v1/monitors/${id}/sla?from=${now - 86400e3}&to=${now}`);
  const d7 = useGet<SLA>(`/api/v1/monitors/${id}/sla?from=${now - 7 * 86400e3}&to=${now}`);
  const d30 = useGet<SLA>(`/api/v1/monitors/${id}/sla?from=${now - 30 * 86400e3}&to=${now}`);
  const row = (label: string, q: typeof d1) => (
    <tr>
      <td>{label}</td>
      <td className="num">{q.data ? availability(q.data.availability_pct) : "…"}</td>
      <td className="num">{q.data ? availability(q.data.measured_uptime_pct) : "…"}</td>
      <td className="num">{q.data ? pct(q.data.coverage_pct) : "…"}</td>
      <td style={{ width: 110 }}>{q.data && <AvailBar value={q.data.availability_pct} coverage={q.data.coverage_pct} />}</td>
    </tr>
  );
  return (
    <Card title="Availability" right={<a href={`#/reports?monitor=${id}`}>Report</a>} flush>
      <Table label="Availability periods">
        <thead>
          <tr>
            <th>Period</th>
            <th className="num" title="Successful checks / expected checks. Gaps count as unavailable.">
              SLA
            </th>
            <th className="num" title="Successful / measured checks, ignoring gaps">
              Measured
            </th>
            <th className="num" title="Measured / expected checks">
              Coverage
            </th>
            <th />
          </tr>
        </thead>
        <tbody>
          {row("24 hours", d1)}
          {row("7 days", d7)}
          {row("30 days", d30)}
        </tbody>
      </Table>
      <div className="card-body small faint">SLA counts periods without measurements as unavailable. Coverage shows how much of the period was measured.</div>
    </Card>
  );
}

export function MonitorDetail({ id }: { id: number }) {
  const s = useSession();
  const q = useGet<{ monitor: Monitor; live?: Live; recent?: Point[] }>(`/api/v1/monitors/${id}`, 3000);
  const inc = useGet<Incident[]>("/api/v1/incidents?limit=200", 15000);
  const errs = useGet<{ ts: number; ok: boolean; error?: string }[]>(`/api/v1/monitors/${id}/samples?limit=500`, 15000);
  const [range, setRange] = useState<Range>("live");
  const [edit, setEdit] = useState(false);
  const now = useNow(5000);
  const write = s.can("monitors:write");

  return (
    <Async q={q} rows={8}>
      {({ monitor: m, live: l, recent }) => {
        const st = !m.enabled ? "paused" : (l?.status ?? "pending");
        const mine = (inc.data ?? []).filter((i) => i.monitor_id === m.id).slice(0, 10);
        const failures = (errs.data ?? []).filter((x) => !x.ok).slice(0, 8);
        return (
          <>
            <PageHead
              title={m.name}
              sub={
                <span className="row">
                  <Pill status={st} />
                  <span className="badge">{kindLabel(m.kind)}</span>
                  <span className="mono">
                    {m.target}
                    {m.port ? `:${m.port}` : ""}
                  </span>
                  <span className="faint">every {m.interval_s}s</span>
                  {m.demo && <DemoTag />}
                </span>
              }
              actions={
                <>
                  <DownloadLink className="btn" href={`/api/v1/monitors/${m.id}/samples?format=csv&from=${now - 86400e3}`} name="samples.csv">
                    <Icon name="download" /> CSV (24h)
                  </DownloadLink>
                  {write && (
                    <>
                      <button className="btn" onClick={() => setEdit(true)}>
                        Edit
                      </button>
                      <button
                        className="btn danger"
                        onClick={async () => {
                          if (!window.confirm(`Delete monitor "${m.name}" and its history?`)) return;
                          await del(`/api/v1/monitors/${m.id}`);
                          navigate("/monitors");
                        }}
                      >
                        Delete
                      </button>
                    </>
                  )}
                </>
              }
            />
            <div className="stack">
              <div className="kpis">
                <div className="kpi">
                  <div className="label">Last</div>
                  <div className="value">{l?.last_ok ? ms(l.last_rtt_ms) : l && l.summary.sent ? "failed" : "—"}</div>
                  <div className="hint">{l?.last_at && !l.last_at.startsWith("0001") ? ago(l.last_at, now) : "no check yet"}</div>
                </div>
                <div className="kpi">
                  <div className="label">p50 / p95</div>
                  <div className="value">{ms(l?.summary.p50_ms)}</div>
                  <div className="hint">p95 {ms(l?.summary.p95_ms)} · p99 {ms(l?.summary.p99_ms)}</div>
                </div>
                <div className="kpi">
                  <div className="label">Min / max</div>
                  <div className="value">{ms(l?.summary.min_ms)}</div>
                  <div className="hint">max {ms(l?.summary.max_ms)}</div>
                </div>
                <div className="kpi">
                  <div className="label">Jitter</div>
                  <div className="value">{ms(l?.summary.jitter_ms)}</div>
                  <div className="hint">stddev {ms(l?.summary.stddev_ms)}</div>
                </div>
                <div className={"kpi" + (l && l.summary.loss_pct > 0 ? " warn" : "")}>
                  <div className="label">Loss</div>
                  <div className="value">{l ? pct(l.summary.loss_pct) : "—"}</div>
                  <div className="hint">
                    {l?.summary.received ?? 0} of {l?.summary.sent ?? 0} checks ok
                  </div>
                </div>
                <div className="kpi">
                  <div className="label">Window</div>
                  <div className="value">{l?.summary.sent ?? 0}</div>
                  <div className="hint">results in memory (max 300)</div>
                </div>
              </div>
              <Card
                title="Latency"
                right={
                  <Seg
                    label="Range"
                    value={range}
                    onChange={setRange}
                    options={[
                      { value: "live", label: "Live" },
                      { value: "1h", label: "1 h" },
                      { value: "24h", label: "24 h" },
                      { value: "7d", label: "7 d" },
                    ]}
                  />
                }
              >
                {range === "live" ? <LatencyChart points={recent ?? []} /> : <RangeChart id={m.id} range={range} />}
              </Card>
              <div className="grid cols-2">
                <SLAStrip id={m.id} />
                <Card title="Last result">
                  {l?.last_error && (
                    <div className="err" style={{ marginBottom: 10 }}>
                      {l.last_error}
                    </div>
                  )}
                  {l?.detail ? (
                    <Table label="Last probe result">
                      <tbody>
                        {Object.entries(l.detail).map(([k, v]) => (
                          <tr key={k}>
                            <td className="faint">{k.replace(/_/g, " ")}</td>
                            <td className="mono">{typeof v === "number" ? (k.endsWith("_ms") ? ms(v) : String(v)) : typeof v === "object" ? JSON.stringify(v) : String(v)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </Table>
                  ) : (
                    <div className="faint">No result yet.</div>
                  )}
                </Card>
              </div>
              <div className="grid cols-2">
                <Card title="Incidents" flush>
                  {mine.length === 0 ? (
                    <Empty title="No incidents for this monitor" />
                  ) : (
                    <ul className="feed">
                      {mine.map((i) => (
                        <li key={i.id}>
                          <Pill status={i.status === "resolved" ? "resolved" : i.severity} />
                          <a href={`#/incidents/${i.id}`} className="ellipsis">
                            {i.title}
                          </a>
                          <span className="when">{dateTime(i.opened_at)}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </Card>
                <Card title="Recent failures" flush>
                  {failures.length === 0 ? (
                    <Empty title="No failures in the last 500 checks" />
                  ) : (
                    <ul className="feed">
                      {failures.map((f) => (
                        <li key={f.ts}>
                          <span className="dot down" style={{ marginTop: 5 }} />
                          <span className="small">{f.error || "failed"}</span>
                          <span className="when">{dateTime(f.ts)}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </Card>
              </div>
            </div>
            {s.can("status:publish") && <PublicationSettings key={m.id} id={m.id} />}
            {edit && (
              <MonitorForm
                monitor={m}
                onClose={() => setEdit(false)}
                onSaved={() => {
                  setEdit(false);
                  q.reload();
                }}
              />
            )}
          </>
        );
      }}
    </Async>
  );
}

