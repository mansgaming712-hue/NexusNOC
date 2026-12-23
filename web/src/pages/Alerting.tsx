import { Table } from "../components/Table";
import { useMemo, useState, type FormEvent } from "react";
import { ApiError, del, post, put } from "../lib/api";
import { useGet } from "../lib/hooks";
import { useSession } from "../lib/session";
import { dateTime } from "../lib/format";
import type { Channel, Delivery, EscalationPolicy, Maintenance, Monitor, Rule } from "../lib/types";
import { Async, Card, Empty, Field, Modal, PageHead, Pill } from "../components/ui";
import { Icon } from "../components/Icons";

const METRICS: { value: string; label: string; unit: string; def: { op: string; threshold: number } }[] = [
  { value: "down", label: "Check failing", unit: "1 when the check fails", def: { op: ">=", threshold: 1 } },
  { value: "loss_pct", label: "Loss %", unit: "% over the window", def: { op: ">", threshold: 5 } },
  { value: "latency_avg_ms", label: "Average latency", unit: "ms over the window", def: { op: ">", threshold: 200 } },
  { value: "latency_p95_ms", label: "p95 latency", unit: "ms over the window", def: { op: ">", threshold: 300 } },
  { value: "jitter_ms", label: "Jitter", unit: "ms over the window", def: { op: ">", threshold: 30 } },
  { value: "cert_days_left", label: "Certificate days left", unit: "days", def: { op: "<", threshold: 21 } },
  { value: "anomaly_z", label: "Latency anomaly (z-score)", unit: "standard deviations from the learned baseline", def: { op: ">", threshold: 4 } },
  { value:"bgp_unexpected_origin",label:"Unexpected observed origin",unit:"1 when an exact-prefix observation includes an origin outside the configured ASN",def:{op:">=",threshold:1}},
  { value:"bgp_origin_count",label:"Observed origin count",unit:"Distinct origin ASNs for the exact prefix",def:{op:">=",threshold:2}},
  { value:"bgp_visible_peers",label:"Collector peer visibility",unit:"Peers reporting the exact prefix",def:{op:"<",threshold:2}},
  { value:"bgp_rpki_invalid",label:"Invalid RPKI observation",unit:"1 for invalid, 0 for valid; unknown states are unavailable",def:{op:">=",threshold:1}},
  { value:"bgp_withdrawals",label:"Collector withdrawals",unit:"Withdrawal observations in the last hour",def:{op:">=",threshold:5}},
  { value:"bgp_path_changes",label:"Observed path changes",unit:"Same-peer changes within the update window",def:{op:">=",threshold:5}},
  { value:"bgp_more_specifics",label:"More-specific announcements",unit:"Distinct more-specific prefixes announced during the window",def:{op:">=",threshold:1}},
  { value: "snmp_poll_failed", label: "SNMP poll failed", unit: "1 for a failed poll, 0 for a successful poll", def: { op: ">=", threshold: 1 } },
  { value: "snmp_interface_down", label: "SNMP interface down", unit: "1 if an administratively up interface reports down or lower-layer-down", def: { op: ">=", threshold: 1 } },
  { value: "snmp_util_pct", label: "SNMP interface utilization", unit: "Highest observed inbound or outbound utilization (%)", def: { op: ">=", threshold: 85 } },
  { value: "snmp_errors_per_second", label: "SNMP interface errors", unit: "Highest observed input and output errors per second on one interface", def: { op: ">=", threshold: 1 } },
  { value: "snmp_discards_per_second", label: "SNMP interface discards", unit: "Highest observed input and output discards per second on one interface", def: { op: ">=", threshold: 1 } },
  { value: "snmp_cpu_pct", label: "SNMP CPU load", unit: "Mean agent-reported one-minute CPU load (%)", def: { op: ">=", threshold: 85 } },
  { value: "snmp_memory_pct", label: "SNMP RAM utilization", unit: "Highest observed RAM pool utilization (%)", def: { op: ">=", threshold: 90 } },
  { value: "snmp_temperature_c", label: "SNMP temperature", unit: "Highest operational Celsius sensor reading", def: { op: ">=", threshold: 80 } },
];

function useNames() {
  const mons = useGet<Monitor[]>("/api/v1/monitors");
  const chans = useGet<Channel[]>("/api/v1/channels");
  const escs = useGet<EscalationPolicy[]>("/api/v1/escalations");
  return {
    mons: mons.data ?? [],
    chans: chans.data ?? [],
    escs: escs.data ?? [],
    mon: (id: number | null) => (id === null ? "All monitors" : (mons.data?.find((m) => m.id === id)?.name ?? `#${id}`)),
    chan: (id: number) => chans.data?.find((c) => c.id === id)?.name ?? `#${id}`,
  };
}

function RuleForm({ rule, onClose, onSaved }: { rule?: Rule; onClose: () => void; onSaved: () => void }) {
  const n = useNames();
  const [f, setF] = useState({
    name: rule?.name ?? "",
    monitor_id: rule?.monitor_id ? String(rule.monitor_id) : "",
    metric: rule?.metric ?? "down",
    op: rule?.op ?? ">=",
    threshold: String(rule?.threshold ?? 1),
    window: String(rule?.window ?? 5),
    for_count: String(rule?.for_count ?? 2),
    severity: rule?.severity ?? "critical",
    cooldown_s: String(rule?.cooldown_s ?? 300),
    channel_ids: rule?.channel_ids ?? ([] as number[]),
    escalation_policy_id: rule?.escalation_policy_id ? String(rule.escalation_policy_id) : "",
    enabled: rule?.enabled ?? true,
  });
  const [err, setErr] = useState("");
  const metric = METRICS.find((m) => m.value === f.metric);
  async function save(e: FormEvent) {
    e.preventDefault();
    setErr("");
    const body = { ...f, monitor_id: f.monitor_id ? Number(f.monitor_id) : null, escalation_policy_id: f.escalation_policy_id ? Number(f.escalation_policy_id) : null, threshold: Number(f.threshold), window: Number(f.window), for_count: Number(f.for_count), cooldown_s: Number(f.cooldown_s) };
    try {
      if (rule) await put(`/api/v1/rules/${rule.id}`, body);
      else await post("/api/v1/rules", body);
      onSaved();
    } catch (e2) {
      setErr((e2 as ApiError).message);
    }
  }
  return (
    <Modal
      title={rule ? "Edit alert rule" : "New alert rule"}
      onClose={onClose}
      wide
      footer={
        <>
          <button className="btn ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" form="rule-form">
            Save rule
          </button>
        </>
      }
    >
      <form id="rule-form" className="form two" onSubmit={save}>
        {err && <div className="err field full">{err}</div>}
        <Field label="Name" full>
          <input required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="API latency high" />
        </Field>
        <Field label="Monitor">
          <select disabled={/^(snmp|bgp)_/.test(f.metric)} value={f.monitor_id} onChange={(e) => setF({ ...f, monitor_id: e.target.value })}>
            <option value="">{f.metric.startsWith("bgp_") ? "Scheduled routing watches" : f.metric.startsWith("snmp_") ? "Enrolled SNMP devices" : "All monitors"}</option>
            {n.mons.map((m) => (
              <option key={m.id} value={m.id}>
                {m.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Metric" help={metric?.unit}>
          <select value={f.metric} onChange={(e) => {
            const m = METRICS.find((x) => x.value === e.target.value)!;
            setF({ ...f, metric: m.value, ...(/^(snmp|bgp)_/.test(m.value) ? {window:"1",monitor_id:""} : {}), op: m.def.op, threshold: String(m.def.threshold) });
          }}>
            {METRICS.map((m) => (
              <option key={m.value} value={m.value}>
                {m.label}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Condition">
          <div className="row" style={{ flexWrap: "nowrap" }}>
            <select value={f.op} onChange={(e) => setF({ ...f, op: e.target.value })} style={{ width: 80 }} aria-label="Operator">
              {[">", ">=", "<", "<="].map((o) => (
                <option key={o}>{o}</option>
              ))}
            </select>
            <input inputMode="decimal" value={f.threshold} onChange={(e) => setF({ ...f, threshold: e.target.value })} aria-label="Threshold" />
          </div>
        </Field>
        <Field label="Severity">
          <select value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })}>
            <option value="critical">Critical</option>
            <option value="warning">Warning</option>
            <option value="info">Info</option>
          </select>
        </Field>
        <Field label="Window (checks)" help="How many recent results the metric is computed over.">
          <input disabled={/^(snmp|bgp)_/.test(f.metric)} inputMode="numeric" value={f.window} onChange={(e) => setF({ ...f, window: e.target.value })} />
        </Field>
        <Field label="Sustained for (evaluations)" help="Fires only after this many breaches in a row, and recovers the same way.">
          <input inputMode="numeric" value={f.for_count} onChange={(e) => setF({ ...f, for_count: e.target.value })} />
        </Field>
        <Field label="Cooldown (seconds)" help="Minimum time between notifications for this incident.">
          <input inputMode="numeric" value={f.cooldown_s} onChange={(e) => setF({ ...f, cooldown_s: e.target.value })} />
        </Field>
        <Field label="Escalation policy" help="Optional delayed escalation when unacknowledged.">
          <select value={f.escalation_policy_id} onChange={(e) => setF({ ...f, escalation_policy_id: e.target.value })}>
            <option value="">None</option>
            {n.escs.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Notify" full help={n.chans.length === 0 ? "No channels yet. Incidents still open; add a channel to be notified." : undefined}>
          <div className="row">
            {n.chans.map((c) => (
              <label key={c.id} className="check">
                <input
                  type="checkbox"
                  checked={f.channel_ids.includes(c.id)}
                  onChange={(e) => setF({ ...f, channel_ids: e.target.checked ? [...f.channel_ids, c.id] : f.channel_ids.filter((x) => x !== c.id) })}
                />
                {c.name}
              </label>
            ))}
          </div>
        </Field>
        <label className="check field">
          <input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} /> Enabled
        </label>
      </form>
    </Modal>
  );
}

export function RulesPage() {
  const s = useSession();
  const q = useGet<Rule[]>("/api/v1/rules");
  const n = useNames();
  const [edit, setEdit] = useState<Rule | "new" | null>(null);
  const write = s.can("alerts:write");
  return (
    <>
      <PageHead
        title="Alert rules"
        sub="Rules turn measurements into incidents. Maintenance windows and failing parents suppress them."
        actions={
          write && (
            <button className="btn primary" onClick={() => setEdit("new")}>
              <Icon name="plus" /> New rule
            </button>
          )
        }
      />
      <Card flush>
        <Async q={q}>
          {(list) =>
            list.length === 0 ? (
              <Empty title="No alert rules" action={write && <button className="btn primary" onClick={() => setEdit("new")}>Create a rule</button>}>
                Start with “Check failing ≥ 1, sustained for 2” on all monitors.
              </Empty>
            ) : (
              <Table label="Alert rules">
                <thead>
                  <tr>
                    <th>Rule</th>
                    <th>Scope</th>
                    <th>Condition</th>
                    <th>Severity</th>
                    <th>Notify</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {list.map((r) => (
                    <tr key={r.id}>
                      <td className="name">
                        {r.name} {!r.enabled && <span className="badge">disabled</span>}
                      </td>
                      <td>{r.metric.startsWith("bgp_") ? "Scheduled routing watches" : r.metric.startsWith("snmp_") ? "Enrolled SNMP devices" : n.mon(r.monitor_id)}</td>
                      <td className="mono small">
                        {METRICS.find((m) => m.value === r.metric)?.label ?? r.metric} {r.op} {r.threshold}
                        <div className="sub">
                          window {r.window} · for {r.for_count} · cooldown {r.cooldown_s}s
                        </div>
                      </td>
                      <td>
                        <Pill status={r.severity} />
                      </td>
                      <td className="small">{r.channel_ids?.length ? r.channel_ids.map(n.chan).join(", ") : <span className="faint">incident only</span>}</td>
                      <td className="nowrap">
                        {write && (
                          <>
                            <button className="btn sm" onClick={() => setEdit(r)}>
                              Edit
                            </button>{" "}
                            <button
                              className="btn sm danger"
                              onClick={async () => {
                                if (window.confirm(`Delete rule "${r.name}"?`)) {
                                  await del(`/api/v1/rules/${r.id}`);
                                  q.reload();
                                }
                              }}
                            >
                              Delete
                            </button>
                          </>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )
          }
        </Async>
      </Card>
      {edit && (
        <RuleForm
          rule={edit === "new" ? undefined : edit}
          onClose={() => setEdit(null)}
          onSaved={() => {
            setEdit(null);
            q.reload();
          }}
        />
      )}
    </>
  );
}

const CHANNEL_KINDS = [
  { value: "webhook", label: "Webhook (signed JSON)" },
  { value: "slack", label: "Slack incoming webhook" },
  { value: "discord", label: "Discord webhook" },
  { value: "teams", label: "Microsoft Teams webhook" },
  { value: "telegram", label: "Telegram bot" },
  { value: "email", label: "Email (SMTP)" },
];

function ChannelForm({ channel, onClose, onSaved }: { channel?: Channel; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(channel?.name ?? "");
  const [kind, setKind] = useState(channel?.kind ?? "webhook");
  const [cfg, setCfg] = useState<Record<string, string>>({});
  const [enabled, setEnabled] = useState(channel?.enabled ?? true);
  const [err, setErr] = useState("");
  const f = (k: string, label: string, opts: { type?: string; help?: string; placeholder?: string } = {}) => (
    <Field label={label} help={opts.help}>
      <input type={opts.type ?? "text"} value={cfg[k] ?? ""} placeholder={opts.placeholder} autoComplete="off" onChange={(e) => setCfg({ ...cfg, [k]: e.target.value })} />
    </Field>
  );
  async function save(e: FormEvent) {
    e.preventDefault();
    setErr("");
    const config: Record<string, unknown> = { ...cfg };
    if (config.smtp_port) config.smtp_port = Number(config.smtp_port);
    try {
      if (channel) await put(`/api/v1/channels/${channel.id}`, { name, kind, config, enabled });
      else await post("/api/v1/channels", { name, kind, config, enabled });
      onSaved();
    } catch (e2) {
      setErr((e2 as ApiError).message);
    }
  }
  return (
    <Modal
      title={channel ? `Edit ${channel.name}` : "New notification channel"}
      onClose={onClose}
      wide
      footer={
        <>
          <button className="btn ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" form="chan-form">
            Save channel
          </button>
        </>
      }
    >
      <form id="chan-form" className="form two" onSubmit={save}>
        {err && <div className="err field full">{err}</div>}
        {channel && <div className="note field full">Credentials are stored encrypted and never shown again. Enter the full configuration to change it.</div>}
        <Field label="Name">
          <input required value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Type">
          <select value={kind} onChange={(e) => setKind(e.target.value)} disabled={!!channel}>
            {CHANNEL_KINDS.map((k) => (
              <option key={k.value} value={k.value}>
                {k.label}
              </option>
            ))}
          </select>
        </Field>
        {kind === "webhook" && (
          <>
            {f("url", "URL", { placeholder: "https://hooks.example.com/noctower" })}
            {f("secret", "Signing secret", { type: "password", help: "Requests carry X-NocTower-Signature: sha256=HMAC(timestamp.body)." })}
          </>
        )}
        {(kind === "slack" || kind === "discord" || kind === "teams") && f("url", "Webhook URL", { type: "password", help: "HTTPS only. Stored encrypted." })}
        {kind === "telegram" && (
          <>
            {f("bot_token", "Bot token", { type: "password" })}
            {f("chat_id", "Chat ID")}
          </>
        )}
        {kind === "email" && (
          <>
            {f("smtp_host", "SMTP host")}
            {f("smtp_port", "SMTP port", { placeholder: "587", help: "587 uses STARTTLS, 465 implicit TLS." })}
            {f("username", "Username")}
            {f("password", "Password", { type: "password" })}
            {f("from", "From address")}
            {f("to", "To address")}
          </>
        )}
        <label className="check field">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Enabled
        </label>
      </form>
    </Modal>
  );
}

export function ChannelsPage() {
  const s = useSession();
  const q = useGet<Channel[]>("/api/v1/channels");
  const dq = useGet<Delivery[]>("/api/v1/deliveries?limit=50", 10000);
  const [edit, setEdit] = useState<Channel | "new" | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const names = useMemo(() => new Map((q.data ?? []).map((c) => [c.id, c.name])), [q.data]);
  const write = s.can("alerts:write");
  return (
    <>
      <PageHead
        title="Notification channels"
        sub="Where incident notifications go. Secrets are encrypted at rest and write-only."
        actions={
          write && (
            <button className="btn primary" onClick={() => setEdit("new")}>
              <Icon name="plus" /> New channel
            </button>
          )
        }
      />
      {msg && (
        <div className={msg.ok ? "ok-note" : "err"} style={{ marginBottom: 12 }} role="status">
          {msg.text}
        </div>
      )}
      <div className="stack">
        <Card flush>
          <Async q={q}>
            {(list) =>
              list.length === 0 ? (
                <Empty title="No channels" action={write && <button className="btn primary" onClick={() => setEdit("new")}>Add a channel</button>}>
                  Add a webhook, Slack, Discord, Teams, Telegram or email channel, then pick it in an alert rule.
                </Empty>
              ) : (
                <Table label="Notification channels">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Type</th>
                      <th>Destination</th>
                      <th>State</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((c) => (
                      <tr key={c.id}>
                        <td className="name">{c.name}</td>
                        <td>{CHANNEL_KINDS.find((k) => k.value === c.kind)?.label ?? c.kind}</td>
                        <td className="mono small">{c.summary || "—"}</td>
                        <td>{c.enabled ? <Pill status="up">Enabled</Pill> : <Pill status="paused">Disabled</Pill>}</td>
                        <td className="nowrap">
                          {write && (
                            <>
                              <button
                                className="btn sm"
                                onClick={async () => {
                                  setMsg(null);
                                  try {
                                    const d = await post<Delivery>(`/api/v1/channels/${c.id}/test`);
                                    setMsg({ ok: d.status === "sent", text: d.status === "sent" ? `Test sent to ${c.name}.` : `Test to ${c.name} ${d.status}: ${d.error}` });
                                    dq.reload();
                                  } catch (e) {
                                    setMsg({ ok: false, text: (e as ApiError).message });
                                  }
                                }}
                              >
                                Send test
                              </button>{" "}
                              <button className="btn sm" onClick={() => setEdit(c)}>
                                Edit
                              </button>{" "}
                              <button
                                className="btn sm danger"
                                onClick={async () => {
                                  if (window.confirm(`Delete channel "${c.name}"?`)) {
                                    await del(`/api/v1/channels/${c.id}`);
                                    q.reload();
                                  }
                                }}
                              >
                                Delete
                              </button>
                            </>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )
            }
          </Async>
        </Card>
        <Card title="Recent deliveries" flush>
          <Async q={dq}>
            {(list) =>
              list.length === 0 ? (
                <Empty title="Nothing sent yet" />
              ) : (
                <Table label="Delivery history">
                  <thead>
                    <tr>
                      <th>When</th>
                      <th>Channel</th>
                      <th>Event</th>
                      <th>Result</th>
                      <th className="num">Attempts</th>
                      <th>Error</th>
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((d) => (
                      <tr key={d.id}>
                        <td className="nowrap faint">{dateTime(d.ts)}</td>
                        <td>{names.get(d.channel_id) ?? `#${d.channel_id}`}</td>
                        <td>{d.event}</td>
                        <td>
                          <Pill status={d.status === "sent" ? "up" : d.status === "skipped" ? "paused" : "down"}>{d.status}</Pill>
                        </td>
                        <td className="num">{d.attempts}</td>
                        <td className="small">{d.error || "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )
            }
          </Async>
        </Card>
      </div>
      {edit && (
        <ChannelForm
          channel={edit === "new" ? undefined : edit}
          onClose={() => setEdit(null)}
          onSaved={() => {
            setEdit(null);
            q.reload();
          }}
        />
      )}
    </>
  );
}

function localInput(ts: number) {
  const d = new Date(ts - new Date().getTimezoneOffset() * 60000);
  return d.toISOString().slice(0, 16);
}

export function MaintenancePage() {
  const s = useSession();
  const q = useGet<Maintenance[]>("/api/v1/maintenance");
  const n = useNames();
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ name: "", starts: localInput(Date.now()), ends: localInput(Date.now() + 3600e3), monitor_ids: [] as number[] });
  const [err, setErr] = useState("");
  const now = Date.now();
  const write = s.can("alerts:write");
  async function save(e: FormEvent) {
    e.preventDefault();
    setErr("");
    try {
      await post("/api/v1/maintenance", { name: f.name, starts_at: new Date(f.starts).getTime(), ends_at: new Date(f.ends).getTime(), monitor_ids: f.monitor_ids });
      setOpen(false);
      q.reload();
    } catch (e2) {
      setErr((e2 as ApiError).message);
    }
  }
  return (
    <>
      <PageHead
        title="Maintenance windows"
        sub="Alerts for the chosen monitors are suppressed during a window. Measurements continue."
        actions={
          write && (
            <button className="btn primary" onClick={() => setOpen(true)}>
              <Icon name="plus" /> Schedule
            </button>
          )
        }
      />
      <Card flush>
        <Async q={q}>
          {(list) =>
            list.length === 0 ? (
              <Empty title="No maintenance windows" />
            ) : (
              <Table label="Maintenance windows">
                <thead>
                  <tr>
                    <th>State</th>
                    <th>Name</th>
                    <th>Starts</th>
                    <th>Ends</th>
                    <th>Monitors</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {list.map((m) => (
                    <tr key={m.id}>
                      <td>{m.starts_at <= now && now < m.ends_at ? <Pill status="degraded">Active</Pill> : m.ends_at <= now ? <Pill status="resolved">Ended</Pill> : <Pill status="pending">Scheduled</Pill>}</td>
                      <td className="name">{m.name}</td>
                      <td className="nowrap">{dateTime(m.starts_at)}</td>
                      <td className="nowrap">{dateTime(m.ends_at)}</td>
                      <td className="small">{m.monitor_ids?.length ? m.monitor_ids.map((id) => n.mon(id)).join(", ") : "All monitors"}</td>
                      <td>
                        {write && (
                          <button
                            className="btn sm danger"
                            onClick={async () => {
                              await del(`/api/v1/maintenance/${m.id}`);
                              q.reload();
                            }}
                          >
                            Delete
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )
          }
        </Async>
      </Card>
      {open && (
        <Modal
          title="Schedule maintenance"
          onClose={() => setOpen(false)}
          footer={
            <>
              <button className="btn ghost" onClick={() => setOpen(false)}>
                Cancel
              </button>
              <button className="btn primary" form="maint-form">
                Schedule
              </button>
            </>
          }
        >
          <form id="maint-form" className="form two" onSubmit={save}>
            {err && <div className="err field full">{err}</div>}
            <Field label="Name" full>
              <input required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="Core switch firmware upgrade" />
            </Field>
            <Field label="Starts">
              <input type="datetime-local" value={f.starts} onChange={(e) => setF({ ...f, starts: e.target.value })} />
            </Field>
            <Field label="Ends">
              <input type="datetime-local" value={f.ends} onChange={(e) => setF({ ...f, ends: e.target.value })} />
            </Field>
            <Field label="Monitors" help="None selected means all monitors." full>
              <div className="row">
                {n.mons.map((m) => (
                  <label key={m.id} className="check">
                    <input type="checkbox" checked={f.monitor_ids.includes(m.id)} onChange={(e) => setF({ ...f, monitor_ids: e.target.checked ? [...f.monitor_ids, m.id] : f.monitor_ids.filter((x) => x !== m.id) })} />
                    {m.name}
                  </label>
                ))}
              </div>
            </Field>
          </form>
        </Modal>
      )}
    </>
  );
}
