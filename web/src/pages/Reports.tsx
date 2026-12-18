import { Table } from "../components/Table";
import { useMemo, useState } from "react";
import { useGet } from "../lib/hooks";
import { navigate, query } from "../lib/router";
import { availability, dateTime, pct, DASH } from "../lib/format";
import type { Incident, Monitor, MTRListItem, Rollup, RouteChange, SLA } from "../lib/types";
import { Async, DownloadLink, Card, DemoTag, Empty, Field, PageHead, Pill, Seg } from "../components/ui";
import { Icon } from "../components/Icons";

type Range = "24h" | "7d" | "30d";
const RANGE_MS: Record<Range, number> = { "24h": 86400e3, "7d": 7 * 86400e3, "30d": 30 * 86400e3 };

interface SLAReport {
  from: number;
  to: number;
  monitors: SLA[];
  method: string;
}

interface ISPReport {
  title: string;
  monitor: Monitor;
  from: number;
  to: number;
  generated_at: number;
  demo: boolean;
  availability: SLA;
  worst_loss_buckets: Rollup[];
  timeline: {at_ms:number;source:string;subject:string;observation:string}[];
  routing_evidence?: {prefix:string;collector:string;status:string;from_ms:number;to_ms:number};
  incidents: Incident[];
  limitations: string[];
  mtr?: { target: { id: number; name: string; target: string }; route_changes: RouteChange[] };
}

function useRange(): [Range, (r: Range) => void, number, number] {
  const [r, setR] = useState<Range>("7d");
  // Round "now" to the minute so the URL (and the request) is stable while the page is open.
  const to = useMemo(() => Math.floor(Date.now() / 60000) * 60000, [r]);
  return [r, setR, to - RANGE_MS[r], to];
}

function RangeSeg({ value, onChange }: { value: Range; onChange: (r: Range) => void }) {
  return (
    <Seg
      label="Period"
      value={value}
      onChange={onChange}
      options={[
        { value: "24h", label: "24 hours" },
        { value: "7d", label: "7 days" },
        { value: "30d", label: "30 days" },
      ]}
    />
  );
}

function SLAReportCard() {
  const [r, setR, from, to] = useRange();
  const q = useGet<SLAReport>(`/api/v1/reports/sla?from=${from}&to=${to}`);
  return (
    <Card
      title="Availability (SLA)"
      right={
        <div className="row">
          <RangeSeg value={r} onChange={setR} />
          <DownloadLink className="btn sm" href={`/api/v1/reports/sla?from=${from}&to=${to}&format=csv`} name="sla-report.csv">
            <Icon name="download" /> CSV
          </DownloadLink>
        </div>
      }
      flush
    >
      <Async q={q}>
        {(rep) =>
          rep.monitors.length === 0 ? (
            <Empty title="No monitors to report on" />
          ) : (
            <>
              <Table label="SLA report">
                <thead>
                  <tr>
                    <th>Monitor</th>
                    <th className="num">Availability</th>
                    <th className="num">Measured uptime</th>
                    <th className="num">Coverage</th>
                    <th className="num">Checks (ok / measured / expected)</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {rep.monitors.map((s) => (
                    <tr key={s.monitor_id}>
                      <td className="name">
                        <a href={`#/monitors/${s.monitor_id}`}>{s.name}</a>
                        {s.note && <div className="sub">{s.note}</div>}
                      </td>
                      <td className="num mono">{availability(s.availability_pct)}</td>
                      <td className="num mono">{availability(s.measured_uptime_pct)}</td>
                      <td className="num mono">{pct(s.coverage_pct)}</td>
                      <td className="num mono small">
                        {s.successful_checks} / {s.measured_checks} / {s.expected_checks}
                      </td>
                      <td>
                        <button className="btn sm" onClick={() => navigate(`/reports?monitor=${s.monitor_id}`)}>
                          Evidence
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
              <div className="note" style={{ margin: 12 }}>
                {rep.method}
              </div>
            </>
          )
        }
      </Async>
    </Card>
  );
}

function EvidenceSources({apply}: {apply:(params:string)=>void}) {
  const [device,setDevice]=useState("");
  const devices=useGet<{id:number;name:string}[]>("/api/v1/snmp/devices?limit=128");
  const detail=useGet<{id:number;snapshot?:{interfaces:{index:number;name?:string}[]}}>(device ? "/api/v1/snmp/devices/"+device : null);
  const rows=detail.data?.id===Number(device) ? detail.data.snapshot?.interfaces ?? [] : [];
  return <form className="form two" onSubmit={e=>{
    e.preventDefault();
    const f=new FormData(e.currentTarget), args=new URLSearchParams();
    for(const k of ["routing_prefix","device_id","if_index"]){const v=String(f.get(k)??"").trim();if(v)args.set(k,v)}
    apply(args.toString());
  }}>
   <Field label="Public BGP prefix (optional)" help="Applying sends the prefix to RIPEstat for the final hour of the report."><input name="routing_prefix" placeholder="IPv4 or IPv6 prefix"/></Field>
   <Field label="SNMP device (optional)"><select name="device_id" value={device} onChange={e=>setDevice(e.target.value)}><option value="">None</option>{devices.data?.map(d=><option key={d.id} value={d.id}>{d.name}</option>)}</select></Field>
   {device && <Field label="Measured interface"><select key={device} name="if_index" required defaultValue=""><option value="">Choose an interface</option>{rows.map(i=><option key={i.index} value={i.index}>{i.index} · {i.name || "Unnamed"}</option>)}</select></Field>}
   <button type="submit" className="btn">Apply evidence sources</button>
   {(devices.error || (device && detail.error)) && <p role="alert">SNMP inventory could not be loaded.</p>}
  </form>
}

function ISPReportView({ monitorId, mtrId }: { monitorId: number; mtrId: number }) {
  const [r, setR, from, to] = useRange();
  const [sources,setSources]=useState("");
  const q = useGet<ISPReport>(`/api/v1/reports/isp?monitor_id=${monitorId}&from=${from}&to=${to}${mtrId ? `&mtr_id=${mtrId}` : ""}&${sources}`);
  return (
    <Card
      title="Evidence report"
      right={
        <div className="row">
          <RangeSeg value={r} onChange={setR} />
          <button className="btn sm" onClick={() => window.print()}>
            Print or save as PDF
          </button>
        </div>
      }
    >
      <EvidenceSources apply={setSources}/>
      <Async q={q} rows={6}>
        {(rep) => (
          <div className="report">
            <div className="row" style={{ justifyContent: "space-between" }}>
              <h2 style={{ margin: 0 }}>{rep.title}</h2>
              {rep.demo && <DemoTag />}
            </div>
            <p className="muted">
              {rep.monitor.kind.toUpperCase()} check of <span className="mono">{rep.monitor.target}</span> from {dateTime(rep.from)} to {dateTime(rep.to)}. Generated {dateTime(rep.generated_at)}.
            </p>
            <div className="kpis">
              <div className="kpi">
                <div className="label">Availability</div>
                <div className="value">{availability(rep.availability.availability_pct)}</div>
                <div className="hint">gaps count as unavailable</div>
              </div>
              <div className="kpi">
                <div className="label">Measured uptime</div>
                <div className="value">{availability(rep.availability.measured_uptime_pct)}</div>
                <div className="hint">ignores gaps</div>
              </div>
              <div className="kpi">
                <div className="label">Coverage</div>
                <div className="value">{pct(rep.availability.coverage_pct)}</div>
                <div className="hint">of the period measured</div>
              </div>
              <div className="kpi">
                <div className="label">Incidents</div>
                <div className="value">{rep.incidents.length}</div>
                <div className="hint">in this period</div>
              </div>
            </div>
            <h3>Worst loss periods</h3>
            {rep.worst_loss_buckets.length === 0 ? (
              <p className="faint">No loss was measured in this period.</p>
            ) : (
              <Table label="Packet loss periods">
                <thead>
                  <tr>
                    <th>Period start</th>
                    <th className="num">Sent</th>
                    <th className="num">Received</th>
                    <th className="num">Loss</th>
                    <th className="num">Avg</th>
                    <th className="num">p95</th>
                  </tr>
                </thead>
                <tbody>
                  {rep.worst_loss_buckets.map((b) => (
                    <tr key={b.bucket}>
                      <td className="nowrap">{dateTime(b.bucket)}</td>
                      <td className="num">{b.sent}</td>
                      <td className="num">{b.recv}</td>
                      <td className="num mono">{pct(((b.sent - b.recv) / b.sent) * 100)}</td>
                      <td className="num mono">{b.avg_us === null ? DASH : `${(b.avg_us / 1000).toFixed(1)} ms`}</td>
                      <td className="num mono">{b.p95_us === null ? DASH : `${(b.p95_us / 1000).toFixed(1)} ms`}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
            <h3>Incidents</h3>
            {rep.incidents.length === 0 ? (
              <p className="faint">No incidents for this monitor in this period.</p>
            ) : (
              <Table label="Incidents in period">
                <thead>
                  <tr>
                    <th>Opened</th>
                    <th>Resolved</th>
                    <th>Severity</th>
                    <th>Title</th>
                  </tr>
                </thead>
                <tbody>
                  {rep.incidents.map((i) => (
                    <tr key={i.id}>
                      <td className="nowrap">{dateTime(i.opened_at)}</td>
                      <td className="nowrap">{i.resolved_at ? dateTime(i.resolved_at) : "still open"}</td>
                      <td>
                        <Pill status={i.severity} />
                      </td>
                      <td>
                        <a href={`#/incidents/${i.id}`}>{i.title}</a>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
            {rep.mtr && (
              <>
                <h3>Route changes to {rep.mtr.target.target}</h3>
                {rep.mtr.route_changes.length === 0 ? (
                  <p className="faint">No route changes were recorded in this period.</p>
                ) : (
                  <Table label="Route changes">
                    <thead>
                      <tr>
                        <th>When</th>
                        <th className="num">Hop</th>
                        <th>Before</th>
                        <th>After</th>
                        <th>Reason</th>
                      </tr>
                    </thead>
                    <tbody>
                      {rep.mtr.route_changes.map((c, k) => (
                        <tr key={k}>
                          <td className="nowrap">{c.ts ? dateTime(c.ts) : (c.at ?? DASH)}</td>
                          <td className="num">{c.ttl}</td>
                          <td className="mono small">{c.before || DASH}</td>
                          <td className="mono small">{c.after || DASH}</td>
                          <td className="small">{c.reason}</td>
                        </tr>
                      ))}
                    </tbody>
                  </Table>
                )}
                <p>
                  <a href={`#/mtr/${rep.mtr.target.id}`}>Open the live hop view</a>
                </p>
              </>
            )}
            <h3>Evidence timeline</h3>
            {rep.routing_evidence && <p>Public routing · {rep.routing_evidence.prefix} · {rep.routing_evidence.collector} · {rep.routing_evidence.status} · {dateTime(rep.routing_evidence.from_ms)} to {dateTime(rep.routing_evidence.to_ms)}</p>}
            {rep.timeline.length ? <Table label="Evidence timeline"><thead><tr><th>Time</th><th>Source</th><th>Subject</th><th>Observation</th></tr></thead><tbody>
              {rep.timeline.map((e,i)=><tr key={i}><td>{dateTime(e.at_ms)}</td><td>{e.source}</td><td>{e.subject}</td><td>{e.observation}</td></tr>)}
            </tbody></Table> : <p>No matching observations in the selected sources and interval.</p>}
            <h3>Limitations</h3>
            <ul className="small muted">
              {rep.limitations.map((l) => (
                <li key={l}>{l}</li>
              ))}
            </ul>
          </div>
        )}
      </Async>
    </Card>
  );
}

export function ReportsPage({ path }: { path: string }) {
  const qs = query(path);
  const monitorId = Number(qs.get("monitor") || 0);
  const mtrId = Number(qs.get("mtr") || 0);
  const mons = useGet<Monitor[]>("/api/v1/monitors");
  const mtrs = useGet<MTRListItem[]>("/api/v1/mtr");
  const set = (m: number, t: number) => navigate(m ? `/reports?monitor=${m}${t ? `&mtr=${t}` : ""}` : "/reports");
  return (
    <>
      <PageHead title="Reports" sub="Availability from measured checks only, and evidence you can hand to a provider. Nothing here is estimated." />
      <div className="stack">
        <SLAReportCard />
        <Card title="Provider evidence">
          <div className="form two">
            <Field label="Monitor">
              <select aria-label="Report monitor" value={monitorId || ""} onChange={(e) => set(Number(e.target.value), mtrId)}>
                <option value="">Choose a monitor</option>
                {(mons.data ?? []).map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.name}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Path (optional)" help="Adds the route changes recorded for an MTR target.">
              <select value={mtrId || ""} onChange={(e) => set(monitorId, Number(e.target.value))} disabled={!monitorId}>
                <option value="">None</option>
                {(mtrs.data ?? []).map((t) => (
                  <option key={t.target.id} value={t.target.id}>
                    {t.target.name}
                  </option>
                ))}
              </select>
            </Field>
          </div>
        </Card>
        {monitorId > 0 && <ISPReportView key={monitorId} monitorId={monitorId} mtrId={mtrId} />}
      </div>
    </>
  );
}
