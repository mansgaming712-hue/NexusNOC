import { Table } from "../components/Table";
import { useMemo, useState, type FormEvent } from "react";
import { ApiError, del, post, put } from "../lib/api";
import { useGet } from "../lib/hooks";
import { useSession } from "../lib/session";
import { dateTime } from "../lib/format";
import type { TicketDelivery, TicketIntegration, TicketLink, TicketSettings } from "../lib/types";
import { Async, Card, Empty, Field, Modal, PageHead, Pill } from "../components/ui";
import { Icon } from "../components/Icons";

const KINDS = [
  { value: "jira", label: "Jira" },
  { value: "servicenow", label: "ServiceNow" },
] as const;

const SEVERITIES = ["critical", "warning", "info"] as const;

const JIRA_DEFAULTS: TicketSettings = {
  base_url: "",
  auth: "cloud",
  username: "",
  project_key: "",
  issue_type: "Task",
  resolve_transition: "Done",
  priority: { critical: "Highest", warning: "High", info: "Medium" },
  min_severity: "warning",
};

const SNOW_DEFAULTS: TicketSettings = {
  base_url: "",
  auth: "basic",
  username: "",
  assignment_group: "",
  close_code: "Solved (Permanently)",
  resolved_state: "6",
  priority: { critical: "1", warning: "2", info: "3" },
  min_severity: "warning",
};

// Only the fields that belong to a kind are sent, so the server never sees
// a Jira setting on a ServiceNow integration or the other way round.
function settingsFor(kind: string, s: TicketSettings): TicketSettings {
  const common = { base_url: s.base_url.trim(), auth: s.auth, min_severity: s.min_severity, skip_comments: !!s.skip_comments, priority: s.priority };
  if (kind === "jira") {
    return { ...common, username: s.auth === "cloud" ? s.username?.trim() : "", project_key: s.project_key?.trim().toUpperCase(), issue_type: s.issue_type?.trim(), resolve_transition: s.resolve_transition?.trim() };
  }
  return { ...common, username: s.auth === "basic" ? s.username?.trim() : "", assignment_group: s.assignment_group?.trim(), close_code: s.close_code?.trim(), resolved_state: s.resolved_state?.trim() };
}

function IntegrationForm({ integration, onClose, onSaved }: { integration?: TicketIntegration; onClose: () => void; onSaved: () => void }) {
  const s = useSession();
  const superAdmin = s.me.user.role === "super_admin";
  const [name, setName] = useState(integration?.name ?? "");
  const [kind, setKind] = useState<string>(integration?.kind ?? "jira");
  const [enabled, setEnabled] = useState(integration?.enabled ?? true);
  const [useEnv, setUseEnv] = useState(integration?.use_env ?? false);
  const [set, setSet] = useState<TicketSettings>(integration ? { ...integration.settings, priority: { ...integration.settings.priority } } : JIRA_DEFAULTS);
  const [secret, setSecret] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const jira = kind === "jira";
  const needsPassword = !jira && set.auth === "basic";
  const upd = (patch: Partial<TicketSettings>) => setSet({ ...set, ...patch });
  const text = (k: keyof TicketSettings, label: string, opts: { help?: string; placeholder?: string; required?: boolean; maxLength?: number } = {}) => (
    <Field label={label} help={opts.help}>
      <input
        value={(set[k] as string | undefined) ?? ""}
        placeholder={opts.placeholder}
        required={opts.required}
        maxLength={opts.maxLength ?? 120}
        autoComplete="off"
        onChange={(e) => upd({ [k]: e.target.value } as Partial<TicketSettings>)}
      />
    </Field>
  );

  async function save(e: FormEvent) {
    e.preventDefault();
    setErr("");
    setBusy(true);
    const body: Record<string, unknown> = { name, kind, enabled, settings: settingsFor(kind, set) };
    if (useEnv) body.use_env = true;
    else {
      if (integration?.use_env) body.use_env = false;
      if (secret) body.credentials = needsPassword ? { password: secret } : { token: secret };
    }
    try {
      if (integration) await put(`/api/v1/ticket-integrations/${integration.id}`, body);
      else await post("/api/v1/ticket-integrations", body);
      onSaved();
    } catch (e2) {
      setErr((e2 as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title={integration ? `Edit ${integration.name}` : "New ticket integration"}
      onClose={onClose}
      wide
      footer={
        <>
          <button className="btn ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" form="ticket-form" disabled={busy}>
            Save integration
          </button>
        </>
      }
    >
      <form id="ticket-form" className="form two" onSubmit={save}>
        {err && <div className="err field full">{err}</div>}
        {integration && !integration.use_env && (
          <div className="note field full">The stored secret is encrypted and never shown. Leave it empty to keep it; it must be entered again when the base URL or authentication changes.</div>
        )}
        <Field label="Name">
          <input required maxLength={120} value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Type">
          <select
            value={kind}
            disabled={!!integration}
            onChange={(e) => {
              setKind(e.target.value);
              setSet(e.target.value === "jira" ? JIRA_DEFAULTS : SNOW_DEFAULTS);
            }}
          >
            {KINDS.map((k) => (
              <option key={k.value} value={k.value}>
                {k.label}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Base URL" full help={jira ? "Your Jira site, such as https://acme.atlassian.net or https://jira.example.com/jira." : "Your instance, such as https://acme.service-now.com."}>
          <input required type="url" maxLength={500} value={set.base_url} placeholder={jira ? "https://acme.atlassian.net" : "https://acme.service-now.com"} onChange={(e) => upd({ base_url: e.target.value })} />
        </Field>
        <Field label="Authentication">
          <select value={set.auth} onChange={(e) => upd({ auth: e.target.value })}>
            {jira ? (
              <>
                <option value="cloud">Jira Cloud: email and API token</option>
                <option value="datacenter">Jira Server / Data Center: personal access token</option>
              </>
            ) : (
              <>
                <option value="basic">Basic: user name and password</option>
                <option value="oauth">OAuth access token</option>
              </>
            )}
          </select>
        </Field>
        {superAdmin && (
          <label className="check field">
            <input type="checkbox" checked={useEnv} onChange={(e) => setUseEnv(e.target.checked)} /> Use the server's credentials
          </label>
        )}
        {!useEnv && (jira ? set.auth === "cloud" : set.auth === "basic") && text("username", jira ? "Account email" : "User name", { required: true, maxLength: 254 })}
        {!useEnv && (
          <Field label={needsPassword ? "Password" : jira && set.auth === "cloud" ? "API token" : jira ? "Personal access token" : "Access token"} help={integration?.credentials_configured ? "Stored. Leave empty to keep it." : "Stored encrypted. Never shown again."}>
            <input type="password" autoComplete="new-password" value={secret} required={!integration} maxLength={4096} onChange={(e) => setSecret(e.target.value)} />
          </Field>
        )}
        {useEnv && <div className="note field full">The server's NEXUSNOC_{jira ? "JIRA" : "SERVICENOW"}_* credentials are used. They only work with the base URL configured next to them.</div>}
        {jira ? (
          <>
            {text("project_key", "Project key", { required: true, placeholder: "OPS", maxLength: 20 })}
            {text("issue_type", "Issue type", { required: true, placeholder: "Task", maxLength: 60 })}
            {text("resolve_transition", "Resolve transition", { help: "Transition name or id used when the incident resolves. Empty only adds a comment.", maxLength: 60 })}
          </>
        ) : (
          <>
            {text("assignment_group", "Assignment group", { help: "Group sys_id or exact name. Optional.", maxLength: 100 })}
            {text("close_code", "Close code", { required: true, maxLength: 80 })}
            {text("resolved_state", "Resolved state", { required: true, help: "Numeric incident state; 6 is Resolved.", maxLength: 3 })}
          </>
        )}
        <Field label="Open tickets from">
          <select value={set.min_severity} onChange={(e) => upd({ min_severity: e.target.value })}>
            <option value="critical">Critical incidents</option>
            <option value="warning">Warning and critical incidents</option>
            <option value="info">All incidents</option>
          </select>
        </Field>
        {SEVERITIES.map((sev) => (
          <Field key={sev} label={jira ? `Priority for ${sev}` : `Impact and urgency for ${sev}`}>
            {jira ? (
              <input maxLength={60} value={set.priority?.[sev] ?? ""} placeholder="Project default" onChange={(e) => upd({ priority: { ...set.priority, [sev]: e.target.value } })} />
            ) : (
              <select value={set.priority?.[sev] ?? ""} onChange={(e) => upd({ priority: { ...set.priority, [sev]: e.target.value } })}>
                <option value="">Instance default</option>
                <option value="1">1 - High</option>
                <option value="2">2 - Medium</option>
                <option value="3">3 - Low</option>
              </select>
            )}
          </Field>
        ))}
        <label className="check field">
          <input type="checkbox" checked={!set.skip_comments} onChange={(e) => upd({ skip_comments: !e.target.checked })} /> Copy acknowledgements, assignments and notes as comments
        </label>
        <label className="check field">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Enabled
        </label>
      </form>
    </Modal>
  );
}

const ACTION_LABEL: Record<string, string> = { create: "Create ticket", comment: "Comment", resolve: "Resolve ticket", test: "Connection test" };

export function TicketIntegrationsPage() {
  const s = useSession();
  const q = useGet<TicketIntegration[]>("/api/v1/ticket-integrations");
  const dq = useGet<TicketDelivery[]>("/api/v1/ticket-deliveries?limit=50", 10000);
  const [edit, setEdit] = useState<TicketIntegration | "new" | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [testing, setTesting] = useState(0);
  const names = useMemo(() => new Map((q.data ?? []).map((g) => [g.id, g.name])), [q.data]);
  const write = s.can("alerts:write");
  const superAdmin = s.me.user.role === "super_admin";

  async function test(g: TicketIntegration) {
    setMsg(null);
    setTesting(g.id);
    try {
      const d = await post<TicketDelivery>(`/api/v1/ticket-integrations/${g.id}/test`);
      setMsg({ ok: d.status === "sent", text: d.status === "sent" ? `${g.name} is reachable and the credentials work.` : `Test of ${g.name} failed: ${d.error}` });
      dq.reload();
    } catch (e) {
      setMsg({ ok: false, text: (e as ApiError).message });
    } finally {
      setTesting(0);
    }
  }

  return (
    <>
      <PageHead
        title="Ticket integrations"
        sub="Open, update and resolve Jira or ServiceNow tickets for incidents. Credentials are encrypted at rest and write-only."
        actions={
          write && (
            <button className="btn primary" onClick={() => setEdit("new")}>
              <Icon name="plus" /> New integration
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
                <Empty title="No ticket integrations" action={write && <button className="btn primary" onClick={() => setEdit("new")}>Add an integration</button>}>
                  Connect Jira or ServiceNow so incidents open tickets automatically.
                </Empty>
              ) : (
                <Table label="Ticket integrations">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Type</th>
                      <th>Destination</th>
                      <th>Credentials</th>
                      <th>State</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((g) => {
                      const locked = g.use_env && !superAdmin;
                      return (
                        <tr key={g.id}>
                          <td className="name">{g.name}</td>
                          <td>{KINDS.find((k) => k.value === g.kind)?.label ?? g.kind}</td>
                          <td className="mono small">
                            {g.settings.base_url}
                            {g.kind === "jira" && g.settings.project_key ? ` · ${g.settings.project_key}` : ""}
                          </td>
                          <td>{g.use_env ? "Server" : g.credentials_configured ? "Stored" : <Pill status="down">Missing</Pill>}</td>
                          <td>{g.enabled ? <Pill status="up">Enabled</Pill> : <Pill status="paused">Disabled</Pill>}</td>
                          <td className="nowrap">
                            {write && (
                              <>
                                <button className="btn sm" disabled={testing !== 0} onClick={() => void test(g)}>
                                  {testing === g.id ? "Testing…" : "Test connection"}
                                </button>{" "}
                                {!locked && (
                                  <>
                                    <button className="btn sm" onClick={() => setEdit(g)}>
                                      Edit
                                    </button>{" "}
                                    <button
                                      className="btn sm danger"
                                      onClick={async () => {
                                        if (window.confirm(`Delete integration "${g.name}"? Links to its tickets are removed; the tickets stay in ${g.kind === "jira" ? "Jira" : "ServiceNow"}.`)) {
                                          try {
                                            await del(`/api/v1/ticket-integrations/${g.id}`);
                                            q.reload();
                                          } catch (e) {
                                            setMsg({ ok: false, text: (e as ApiError).message });
                                          }
                                        }
                                      }}
                                    >
                                      Delete
                                    </button>
                                  </>
                                )}
                              </>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </Table>
              )
            }
          </Async>
        </Card>
        <Card title="Recent ticket activity" flush>
          <Async q={dq}>
            {(list) =>
              list.length === 0 ? (
                <Empty title="Nothing sent yet" />
              ) : (
                <Table label="Ticket activity">
                  <thead>
                    <tr>
                      <th>When</th>
                      <th>Integration</th>
                      <th>Action</th>
                      <th>Incident</th>
                      <th>Ticket</th>
                      <th>Result</th>
                      <th className="num">Attempts</th>
                      <th>Error</th>
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((d) => (
                      <tr key={d.id}>
                        <td className="nowrap faint">{dateTime(d.ts)}</td>
                        <td>{names.get(d.integration_id) ?? `#${d.integration_id}`}</td>
                        <td>{ACTION_LABEL[d.action] ?? d.action}</td>
                        <td>{d.incident_id ? <a href={`#/incidents/${d.incident_id}`}>#{d.incident_id}</a> : "—"}</td>
                        <td className="mono">{d.external_key || "—"}</td>
                        <td>
                          <Pill status={d.status === "sent" ? "up" : d.status === "skipped" ? "paused" : "down"}>{d.status.replace(/_/g, " ")}</Pill>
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
        <IntegrationForm
          integration={edit === "new" ? undefined : edit}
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

const LINK_STATE: Record<string, string> = { pending: "paused", open: "up", resolved: "up", failed: "down" };

// safeHref keeps only http(s) links, so a ticket URL can never run script.
function safeHref(u: string): string | undefined {
  try {
    const p = new URL(u);
    return p.protocol === "https:" || p.protocol === "http:" ? p.href : undefined;
  } catch {
    return undefined;
  }
}

/** The incident's external tickets, shown on the incident page. */
export function IncidentTickets({ incidentId, resolved }: { incidentId: number; resolved: boolean }) {
  const s = useSession();
  const q = useGet<TicketLink[]>(`/api/v1/incidents/${incidentId}/tickets`, 10000);
  const gq = useGet<TicketIntegration[]>("/api/v1/ticket-integrations");
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");
  const enabled = (gq.data ?? []).filter((g) => g.enabled);
  if (!q.data?.length && !enabled.length) return null;
  const write = s.can("incidents:write") && !resolved && enabled.length > 0;

  async function request() {
    setErr("");
    setNote("");
    try {
      await post(`/api/v1/incidents/${incidentId}/tickets`, {});
      setNote("Queued. The ticket appears here once the ticket system answers.");
      window.setTimeout(q.reload, 2000);
    } catch (e) {
      setErr((e as ApiError).message);
    }
  }

  return (
    <Card
      title="Tickets"
      right={
        write && (
          <button className="btn sm" onClick={() => void request()}>
            Create ticket
          </button>
        )
      }
    >
      {err && (
        <div className="err" role="alert">
          {err}
        </div>
      )}
      {note && <div className="faint small">{note}</div>}
      {!q.data?.length ? (
        <div className="faint">No ticket yet.</div>
      ) : (
        <Table label="Incident tickets">
          <tbody>
            {q.data.map((l) => {
              const href = safeHref(l.url);
              return (
                <tr key={l.id}>
                  <td>{l.integration_name || `#${l.integration_id}`}</td>
                  <td className="mono">
                    {l.external_key ? (
                      href ? (
                        <a href={href} target="_blank" rel="noopener noreferrer">
                          {l.external_key}
                        </a>
                      ) : (
                        l.external_key
                      )
                    ) : (
                      "—"
                    )}
                  </td>
                  <td>
                    <Pill status={LINK_STATE[l.state] ?? "paused"}>{l.state}</Pill>
                    {l.last_error && <div className="small faint">{l.last_error}</div>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </Table>
      )}
    </Card>
  );
}
