import { useState, type FormEvent } from "react";
import { Async, Card, Empty, Field, Modal, PageHead, Pill } from "../components/ui";
import { ConfigBackupsCard } from "../components/ConfigBackupsCard";
import { Table } from "../components/Table";
import { del, post, put } from "../lib/api";
import { useGet } from "../lib/hooks";
import { navigate } from "../lib/router";
import { useSession } from "../lib/session";

const devices = "/api/v1/snmp/devices";
interface Sample {
  ip_addresses?: string[];
  index: number;
  name?: string;
  description?: string;
  observed_ms: number;
  admin_status: number | null;
  oper_status: number | null;
  speed_bps: string | null;
  in_bps: number | null;
  out_bps: number | null;
  in_utilization_pct: number | null;
  out_utilization_pct: number | null;
  in_octets: { value: string; width: number } | null;
  out_octets: { value: string; width: number } | null;
  in_errors: number | null;
  out_errors: number | null;
  in_discards: number | null;
  out_discards: number | null;
}
interface DeviceHealth {
  observed_ms: number;
  cpu_pct: number | null;
  processor_count: number;
  ram_pools: { index: number; name: string; used_bytes: string; total_bytes: string }[] | null;
  chassis: { index: number; manufacturer: string; model: string }[] | null;
  sensors: { index: number; name: string; status: number; value: number | null; unit?: string }[] | null;
}
interface SiteOption { id: number; name: string }
interface Device {
  id: number;
  site_id?: number | null;
  name: string;
  address: string;
  port: number;
  version: string;
  state: string;
  attempted_ms: number;
  measured_ms: number;
  interval_seconds: number;
  snapshot?: {
    agent_enterprise?: string;
    system_name?: string;
    system_description?: string;
    system_object_id?: string;
    uptime_ticks: number | null;
    interfaces: Sample[];
    health?: DeviceHealth;
  };
}
const stamp = (t: number) => (t ? new Date(t).toLocaleString() : "No observation");
const protocol = (v: string) => (v === "3" ? "v3 authPriv" : "v2c");
const ifLabel = (r: Sample) => r.name || r.description || "Interface " + r.index;
function rate(v: number | null) {
  if (v === null) return "—";
  if (v >= 1e9) return (v / 1e9).toFixed(2) + " Gbit/s";
  if (v >= 1e6) return (v / 1e6).toFixed(2) + " Mbit/s";
  if (v >= 1e3) return (v / 1e3).toFixed(2) + " kbit/s";
  return v.toFixed(1) + " bit/s";
}
const stateLabels: Record<string, string> = {
  available: "Responding",
  pending: "Awaiting poll",
  poll_failed: "Poll failed",
  policy_denied: "Outside scope",
  credential_error: "Credential unavailable",
  inventory_limit: "Interface limit exceeded",
};
function PollState({ state }: { state: string }) {
  return (
    <Pill status={state === "available" ? "up" : state === "pending" ? "pending" : "warning"}>{stateLabels[state] ?? state}</Pill>
  );
}
function CredentialForm({ device, close, saved }: { device?: Device; close: () => void; saved: (id: number) => void }) {
  const sitesQ = useGet<SiteOption[]>("/api/v1/sites");
  const [version, setVersion] = useState(device?.version ?? "3");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const field = (name: string) => String(form.get(name) ?? "");
    const credential =
      version === "3"
        ? {
            version,
            username: field("username"),
            auth_password: field("auth_password"),
            privacy_password: field("privacy_password"),
          }
        : { version, community: field("community") };
    setBusy(true);
    setError("");
    try {
      if (device) {
        await put(devices + "/" + device.id + "/credential", credential);
        saved(device.id);
      } else {
        const siteVal = field("site_id");
        const result = await post<{ id: number }>(devices, {
          name: field("name"),
          address: field("address"),
          site_id: siteVal ? Number(siteVal) : undefined,
          port: Number(field("port")),
          interval_seconds: Number(field("interval")),
          timeout_seconds: Number(field("timeout")),
          retries: Number(field("retries")),
          walk_mode: field("walk_mode"),
          credential,
        });
        saved(result.id);
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal title={device ? "Rotate SNMP credential" : "Enroll SNMP device"} onClose={close}>
      <form onSubmit={submit} className="form-grid" autoComplete="off">
        {!device && (
          <>
            <Field label="Device name">
              <input name="name" maxLength={128} required />
            </Field>
            <Field label="Management IP" help="Enter an IP address in the configured target scope.">
              <input name="address" required />
            </Field>
            <Field label="UDP port">
              <input type="number" name="port" defaultValue={161} min={1} max={65535} required />
            </Field>
            <Field label="Interval (seconds)">
              <input type="number" name="interval" defaultValue={60} min={15} max={86400} required />
            </Field>
            <Field label="Timeout (seconds)">
              <input type="number" name="timeout" defaultValue={2} min={1} max={10} required />
            </Field>
            <Field label="Retries">
              <input type="number" name="retries" defaultValue={0} min={0} max={2} required />
            </Field>
            <Field label="Table walk">
              <select name="walk_mode">
                <option value="bulk">GETBULK</option>
                <option value="next">GETNEXT</option>
              </select>
            </Field>
            <Field label="Site (optional)">
              <select name="site_id" defaultValue="">
                <option value="">Unassigned</option>
                {(sitesQ.data ?? []).map((s) => (
                  <option key={s.id} value={s.id}>{s.name}</option>
                ))}
              </select>
            </Field>
          </>
        )}
        <Field label="SNMP version">
          <select value={version} onChange={(e) => setVersion(e.target.value)}>
            <option value="3">v3 authPriv · SHA-256 / AES-128</option>
            <option value="2c">v2c · legacy</option>
          </select>
        </Field>
        {version === "3" ? (
          <>
            <Field label="USM username">
              <input name="username" maxLength={32} required />
            </Field>
            <Field label="Authentication passphrase">
              <input name="auth_password" type="password" autoComplete="new-password" minLength={8} maxLength={255} required />
            </Field>
            <Field label="Privacy passphrase">
              <input name="privacy_password" type="password" autoComplete="new-password" minLength={8} maxLength={255} required />
            </Field>
          </>
        ) : (
          <Field label="Read-only community" help="SNMPv2c sends the community and measurements in cleartext." full>
            <input name="community" type="password" autoComplete="new-password" maxLength={255} required />
          </Field>
        )}
        {error && (
          <p role="alert" className="full">
            {error}
          </p>
        )}
        <div className="actions full">
          <button className="btn primary" disabled={busy}>
            {device ? "Rotate credential" : "Enroll device"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
export function SNMPDevices() {
  const q = useGet<Device[]>(devices + "?limit=128", 5000);
  const admin = useSession().can("snmp:manage");
  const [open, setOpen] = useState(false);
  const [filter, setFilter] = useState("");
  return (
    <>
      <PageHead
        title="SNMP devices"
        sub="Read-only observations from enrolled management addresses."
        actions={
          admin && (
            <button className="btn primary" onClick={() => setOpen(true)}>
              Enroll device
            </button>
          )
        }
      />
      <Card
        title="Device inventory"
        right={
          <input
            type="search"
            aria-label="Filter devices"
            placeholder="Filter devices"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
        }
      >
        <Async q={q}>
          {(items) => {
            const rows = items
              .filter((d) => (d.name + " " + d.address).toLowerCase().includes(filter.trim().toLowerCase()))
              .sort((a, b) => a.name.localeCompare(b.name));
            return rows.length ? (
              <Table label="SNMP device inventory">
                <thead>
                  <tr>
                    <th>Device</th>
                    <th>Management IP</th>
                    <th>Protocol</th>
                    <th>Poll status</th>
                    <th>Last observation</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((d) => (
                    <tr key={d.id}>
                      <td>
                        <a href={"#/snmp/" + d.id}>{d.name}</a>
                      </td>
                      <td>{d.address}</td>
                      <td>{protocol(d.version)}</td>
                      <td>
                        <PollState state={d.state} />
                      </td>
                      <td>{stamp(d.measured_ms)}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            ) : (
              <Empty title={items.length ? "No matching devices" : "No SNMP devices enrolled"}>
                {items.length
                  ? "Try a device name or management address."
                  : "An administrator can enroll a device within the tenant’s target scope."}
              </Empty>
            );
          }}
        </Async>
      </Card>
      {open && (
        <CredentialForm
          close={() => setOpen(false)}
          saved={(id) => {
            setOpen(false);
            navigate("/snmp/" + id);
          }}
        />
      )}
    </>
  );
}

const oper = ["—", "Up", "Down", "Testing", "Unknown", "Dormant", "Not present", "Lower layer down"];
const adminStates = ["—", "Up", "Down", "Testing"];
function HealthCard({ health }: { health?: DeviceHealth }) {
  if (!health)
    return (
      <Card title="Device health">
        <Empty title="No host or sensor observations">These values depend on the device MIB view.</Empty>
      </Card>
    );
  return (
    <Card title="Device health">
      {health.cpu_pct !== null && (
        <p>
          CPU · {health.cpu_pct.toFixed(1)}% across {health.processor_count} processors · one-minute agent average
        </p>
      )}
      {health.ram_pools?.map((r) => (
        <p key={r.index}>
          {r.name || "RAM pool " + r.index} · {((Number(r.used_bytes) / Number(r.total_bytes)) * 100).toFixed(1)}% used ·{" "}
          {(Number(r.used_bytes) / 1048576).toLocaleString(undefined, { maximumFractionDigits: 1 })} of{" "}
          {(Number(r.total_bytes) / 1048576).toLocaleString(undefined, { maximumFractionDigits: 1 })} MiB
        </p>
      ))}
      {health.chassis?.map((c) => (
        <p key={c.index}>
          Chassis {c.index} · {[c.manufacturer, c.model].filter(Boolean).join(" ")}
        </p>
      ))}
      {!!health.sensors?.length && (
        <Table label="Hardware sensors">
          <thead>
            <tr>
              <th>Sensor</th>
              <th>Reading</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {health.sensors.map((s) => (
              <tr key={s.index}>
                <td>{s.name || "Sensor " + s.index}</td>
                <td>{s.value === null ? "—" : s.value.toLocaleString() + " " + (s.unit ?? "")}</td>
                <td>{["", "OK", "Unavailable", "Nonoperational"][s.status]}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </Card>
  );
}
interface ForecastResult {
  status: "ok" | "insufficient_data";
  samples: number;
  span_hours: number;
  coverage_pct: number;
  last_pct: number | null;
  slope_per_day: number | null;
  seasonality: "weekly" | "none";
  days_to_80: number | null;
  days_to_100: number | null;
  summary: string;
}
interface CapacityEntry {
  device_id: number;
  device_name: string;
  metric_kind: string;
  resource: string;
  forecast: ForecastResult;
}
function CapacityForecastCard({ deviceId }: { deviceId: number }) {
  const q = useGet<{ items: CapacityEntry[] }>(devices + "/" + deviceId + "/forecast", 60000);
  return (
    <Card title="Capacity forecast" flush>
      <Async q={q}>
        {(data) =>
          data.items.length ? (
            <Table label="Device capacity forecast">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Resource</th>
                  <th className="num">Last</th>
                  <th className="num">Trend / day</th>
                  <th>Seasonality</th>
                  <th className="num">80% (days)</th>
                  <th className="num">100% (days)</th>
                  <th>Forecast</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((e) => (
                  <tr key={e.metric_kind + ":" + e.resource}>
                    <td>{e.metric_kind}</td>
                    <td className="mono">{e.resource}</td>
                    <td className="num mono">{e.forecast.last_pct === null ? "—" : e.forecast.last_pct.toFixed(1) + "%"}</td>
                    <td className="num mono">{e.forecast.slope_per_day === null ? "—" : (e.forecast.slope_per_day >= 0 ? "+" : "") + e.forecast.slope_per_day.toFixed(2) + "%"}</td>
                    <td>{e.forecast.seasonality}</td>
                    <td className="num mono">{e.forecast.days_to_80 === null ? "—" : e.forecast.days_to_80}</td>
                    <td className="num mono">{e.forecast.days_to_100 === null ? "—" : e.forecast.days_to_100}</td>
                    <td>{e.forecast.status === "insufficient_data" ? <span className="pill paused">not enough data</span> : e.forecast.summary}</td>
                  </tr>
                ))}
              </tbody>
            </Table>
          ) : (
            <Empty title="No forecast data yet">
              Collect at least 24 hours of measured samples to project capacity trends.
            </Empty>
          )
        }
      </Async>
    </Card>
  );
}
export function SNMPDevice({ id }: { id: number }) {
  const q = useGet<Device>(devices + "/" + id, 5000);
  const sitesQ = useGet<SiteOption[]>("/api/v1/sites");
  const admin = useSession().can("snmp:manage");
  const [filter, setFilter] = useState("");
  const [rotate, setRotate] = useState(false);
  const [remove, setRemove] = useState(false);
  const [error, setError] = useState("");
  async function removeDevice() {
    try {
      await del(devices + "/" + id);
      navigate("/snmp");
    } catch (e) {
      setError((e as Error).message);
    }
  }
  return (
    <Async q={q}>
      {(d) => (
        <>
          <a href="#/snmp">SNMP devices</a>
          <PageHead
            title={d.name}
            sub={d.address + " · UDP " + d.port + " · " + protocol(d.version) + " · every " + d.interval_seconds + " s"}
            actions={
              admin && (
                <>
                  <button className="btn" onClick={() => setRotate(true)}>
                    Rotate credential
                  </button>
                  <button className="btn" onClick={() => setRemove(true)}>
                    Remove device
                  </button>
                </>
              )
            }
          />
          <Card title="Last poll" right={<PollState state={d.state} />}>
            <p>
              Last attempt {stamp(d.attempted_ms)} · Last successful observation {stamp(d.measured_ms)}
            </p>
            {d.snapshot && (
              <p>
                {[d.snapshot.system_name, d.snapshot.system_description, d.snapshot.agent_enterprise, d.snapshot.system_object_id].filter(Boolean).join(" · ")}
              </p>
            )}
            {admin && (
              <div className="row" style={{ marginTop: 8 }}>
                <Field label="Site (topology grouping)">
                  <select
                    value={d.site_id ?? ""}
                    onChange={async (e) => {
                      const val = e.target.value;
                      await put(devices + "/" + id + "/site", { site_id: val ? Number(val) : null });
                      q.reload();
                    }}
                  >
                    <option value="">Unassigned</option>
                    {(sitesQ.data ?? []).map((s) => (
                      <option key={s.id} value={s.id}>{s.name}</option>
                    ))}
                  </select>
                </Field>
              </div>
            )}
          </Card>
          {d.snapshot && <HealthCard health={d.snapshot.health} />}
          <CapacityForecastCard deviceId={id} />
          <ConfigBackupsCard deviceId={id} />
          <Card
            title="Interfaces"
            right={
              <input
                aria-label="Filter interfaces"
                type="search"
                placeholder="Filter interfaces"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
              />
            }
          >
            {d.snapshot?.interfaces.length ? (
              <Table label="Interface observations">
                <thead>
                  <tr>
                    <th>Interface</th>
                    <th>Admin / oper</th>
                    <th>Speed</th>
                    <th>Inbound</th>
                    <th>Outbound</th>
                  </tr>
                </thead>
                <tbody>
                  {d.snapshot.interfaces
                    .filter((r) => ifLabel(r).toLowerCase().includes(filter.toLowerCase()))
                    .map((r) => (
                      <tr key={r.index}>
                        <td>
                          <a href={"#/snmp/" + id + "/interfaces/" + r.index}>{ifLabel(r)}</a>
                          {r.ip_addresses?.length ? <div className="sub">{r.ip_addresses.join(", ")}</div> : null}
                        </td>
                        <td>
                          {adminStates[r.admin_status ?? 0] ?? "—"} / {oper[r.oper_status ?? 0] ?? "—"}
                        </td>
                        <td>{rate(r.speed_bps === null ? null : Number(r.speed_bps))}</td>
                        <td>{rate(r.in_bps)}</td>
                        <td>{rate(r.out_bps)}</td>
                      </tr>
                    ))}
                </tbody>
              </Table>
            ) : (
              <Empty title="No interface observations">
                {d.measured_ms
                  ? "The agent returned no readable interface indices."
                  : "A successful device poll will populate this inventory."}
              </Empty>
            )}
          </Card>
          {rotate && (
            <CredentialForm
              device={d}
              close={() => setRotate(false)}
              saved={() => {
                setRotate(false);
                q.reload();
              }}
            />
          )}
          {remove && (
            <Modal title="Remove device and its history?" onClose={() => setRemove(false)}>
              <p>{d.name} will stop polling and its stored interface samples will be deleted.</p>
              {error && <p role="alert">{error}</p>}
              <button className="btn" onClick={() => setRemove(false)}>
                Cancel
              </button>{" "}
              <button className="btn" onClick={() => void removeDevice()}>
                Confirm removal
              </button>
            </Modal>
          )}
        </>
      )}
    </Async>
  );
}
function TrafficChart({ rows }: { rows: Sample[] }) {
  const values = rows.flatMap((r) => [r.in_bps, r.out_bps]).filter((v): v is number => v !== null);
  if (!values.length) return <Empty title="No calculated rates yet">Two compatible counter readings are required.</Empty>;
  const first = rows[rows.length - 1].observed_ms,
    last = rows[0].observed_ms;
  const max = Math.max(...values, 1);
  const x = (t: number) => 50 + (710 * (t - first)) / Math.max(1, last - first);
  const y = (v: number) => 116 - (100 * v) / max;
  return (
    <figure className="snmp-chart">
      <svg className="chart" viewBox="0 0 800 135" role="img" aria-label="Inbound and outbound bit rates by observation time">
        <line className="grid-line" x1="50" y1="116" x2="760" y2="116" />
        <line className="grid-line" x1="50" y1="16" x2="760" y2="16" />
        {rows.map((r) => (
          <g key={r.observed_ms}>
            {r.in_bps !== null && <circle cx={x(r.observed_ms)} cy={y(r.in_bps)} r="3.5" fill="currentColor" />}
            {r.out_bps !== null && (
              <rect x={x(r.observed_ms) - 2} y={y(r.out_bps) - 2} width="4" height="4" fill="var(--accent,currentColor)" />
            )}
          </g>
        ))}
      </svg>
      <figcaption>
        ● Inbound · ■ Outbound · vertical scale 0 to {rate(max)} · {stamp(first)} – {stamp(last)}
      </figcaption>
    </figure>
  );
}
interface Hour {
  bucket_ms: number;
  name: string;
  description: string;
  samples: number;
  in_count: number;
  out_count: number;
  in_mean_bps: number | null;
  out_mean_bps: number | null;
  in_peak_bps: number | null;
  out_peak_bps: number | null;
}
function HourlyRates({ id, index }: { id: number; index: number }) {
  const [date, setDate] = useState("");
  const end = date ? Date.parse(date + "T00:00:00Z") + 86400000 : 0;
  const q = useGet<Hour[]>(
    devices + "/" + id + "/interfaces/" + index + "/hourly" + (end ? "?end_ms=" + end : ""),
    date ? 0 : 15000,
  );
  return (
    <Card
      title="Hourly traffic"
      right={
        <Field label="Day (UTC)">
          <input type="date" value={date} max={new Date().toISOString().slice(0, 10)} onChange={(e) => setDate(e.target.value)} />
        </Field>
      }
    >
      <Async q={q}>
        {(hours) =>
          hours.length ? (
            <Table label="Hourly interface rates">
              <thead>
                <tr>
                  <th>Hour (UTC)</th>
                  <th>Interface</th>
                  <th>Polls</th>
                  <th>Rate samples in / out</th>
                  <th>Mean in / out</th>
                  <th>Peak in / out</th>
                </tr>
              </thead>
              <tbody>
                {hours.map((h) => (
                  <tr key={JSON.stringify([h.bucket_ms, h.name, h.description])}>
                    <td>{new Date(h.bucket_ms).toISOString().slice(0, 16).replace("T", " ")}</td>
                    <td>{h.name || h.description || index}</td>
                    <td>{h.samples}</td>
                    <td>
                      {h.in_count} / {h.out_count}
                    </td>
                    <td>
                      {rate(h.in_mean_bps)} / {rate(h.out_mean_bps)}
                    </td>
                    <td>
                      {rate(h.in_peak_bps)} / {rate(h.out_peak_bps)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </Table>
          ) : (
            <Empty title="No measurements in this period" />
          )
        }
      </Async>
    </Card>
  );
}
export function SNMPInterface({ id, index }: { id: number; index: number }) {
  const [before, setBefore] = useState<number[]>([]);
  const cursor = before[before.length - 1];
  const q = useGet<Sample[]>(
    devices + "/" + id + "/interfaces/" + index + "/samples?limit=51" + (cursor ? "&before_ms=" + cursor : ""),
    cursor ? 0 : 5000,
  );
  return (
    <>
      <a href={"#/snmp/" + id}>Device inventory</a>
      <PageHead title="Interface analytics" sub={"Interface index " + index} />
      <Async q={q}>
        {(all) => {
          const rows = all.slice(0, 50);
          if (!rows.length) return <Empty title="No samples for this interface" />;
          return (
            <>
              <Card title={ifLabel(rows[0]) + " traffic"}>
                <TrafficChart rows={rows} />
              </Card>
              <Card title="Interface samples">
                <Table label="Interface sample history">
                  <thead>
                    <tr>
                      <th>Observed locally</th>
                      <th>Inbound / outbound</th>
                      <th>Utilization in / out</th>
                      <th>Octets in / out</th>
                      <th>Errors in / out</th>
                      <th>Discards in / out</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((r) => (
                      <tr key={r.observed_ms}>
                        <td>{stamp(r.observed_ms)}</td>
                        <td>
                          {rate(r.in_bps)} / {rate(r.out_bps)}
                        </td>
                        <td>
                          {r.in_utilization_pct?.toFixed(2) ?? "—"} / {r.out_utilization_pct?.toFixed(2) ?? "—"} %
                        </td>
                        <td>
                          {r.in_octets?.value ?? "—"} / {r.out_octets?.value ?? "—"}
                        </td>
                        <td>
                          {r.in_errors ?? "—"} / {r.out_errors ?? "—"}
                        </td>
                        <td>
                          {r.in_discards ?? "—"} / {r.out_discards ?? "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
                <div className="actions">
                  <button className="btn" disabled={!before.length} onClick={() => setBefore(before.slice(0, -1))}>
                    Newer
                  </button>
                  <button
                    className="btn"
                    disabled={all.length <= 50}
                    onClick={() => setBefore([...before, rows[rows.length - 1].observed_ms])}
                  >
                    Older
                  </button>
                </div>
              </Card>
            </>
          );
        }}
      </Async>
      <HourlyRates id={id} index={index} />
    </>
  );
}
