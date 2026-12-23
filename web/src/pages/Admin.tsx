import { Table } from "../components/Table";
import { useState, type FormEvent } from "react";
import { ApiError, del, post, put } from "../lib/api";
import { useGet } from "../lib/hooks";
import { useSession } from "../lib/session";
import { dateTime, ago, DASH } from "../lib/format";
import type { Agent, Site, Tenant, User } from "../lib/types";
import { Async, DownloadLink, Card, Empty, Field, Modal, PageHead, Pill } from "../components/ui";
import { Icon } from "../components/Icons";

const ROLE_LABEL: Record<string, string> = {
  super_admin: "Super admin",
  tenant_admin: "Tenant admin",
  operator: "Operator",
  auditor: "Auditor",
  viewer: "Viewer",
  msp_admin: "MSP admin",
  msp_operator: "MSP operator",
};

function errText(e: unknown) {
  return e instanceof ApiError ? e.message : String(e);
}

/* ---------- Sites ---------- */

export function SitesPage() {
  const s = useSession();
  const q = useGet<Site[]>("/api/v1/sites");
  const [f, setF] = useState({ name: "", location: "" });
  const [err, setErr] = useState("");
  const write = s.can("monitors:write");
  async function add(e: FormEvent) {
    e.preventDefault();
    setErr("");
    try {
      await post("/api/v1/sites", f);
      setF({ name: "", location: "" });
      q.reload();
    } catch (e2) {
      setErr(errText(e2));
    }
  }
  return (
    <>
      <PageHead title="Sites" sub="Group monitors by place: an office, a data centre, a branch." />
      <div className="grid main-side">
        <Card flush>
          <Async q={q}>
            {(list) =>
              list.length === 0 ? (
                <Empty title="No sites yet">Sites are optional. Assign one to a monitor in its settings.</Empty>
              ) : (
                <Table label="Sites">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Location</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((x) => (
                      <tr key={x.id}>
                        <td className="name">{x.name}</td>
                        <td>{x.location || DASH}</td>
                        <td>
                          {write && (
                            <button
                              className="btn sm danger"
                              onClick={async () => {
                                if (!window.confirm(`Delete site "${x.name}"? Its monitors stay, without a site.`)) return;
                                try {
                                  await del(`/api/v1/sites/${x.id}`);
                                  q.reload();
                                } catch (e) {
                                  setErr(errText(e));
                                }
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
        {write && (
          <Card title="Add a site">
            <form className="form" onSubmit={add}>
              {err && <div className="err">{err}</div>}
              <Field label="Name">
                <input required maxLength={80} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="Jakarta HQ" />
              </Field>
              <Field label="Location">
                <input maxLength={120} value={f.location} onChange={(e) => setF({ ...f, location: e.target.value })} placeholder="Floor 3, rack B" />
              </Field>
              <button className="btn primary">Add site</button>
            </form>
          </Card>
        )}
      </div>
    </>
  );
}

/* ---------- Users ---------- */

interface RolesInfo {
  roles: { role: string; permissions: string[] }[];
  token_scopes: string[];
}

export function UsersPage() {
  const s = useSession();
  const q = useGet<User[]>("/api/v1/users");
  const roles = useGet<RolesInfo>("/api/v1/roles");
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ email: "", name: "", role: "viewer", password: "" });
  const [err, setErr] = useState("");
  // MSP roles exist only in an MSP tenant, and a super admin never sits in a customer tenant; the server enforces both.
  const assignable = (roles.data?.roles ?? [])
    .map((r) => r.role)
    .filter((r) => r !== "super_admin" || (s.me.user.role === "super_admin" && s.me.tenant.parent_tenant_id === null))
    .filter((r) => !r.startsWith("msp_") || s.me.tenant.msp);
  async function add(e: FormEvent) {
    e.preventDefault();
    setErr("");
    try {
      await post("/api/v1/users", f);
      setOpen(false);
      setF({ email: "", name: "", role: "viewer", password: "" });
      q.reload();
    } catch (e2) {
      setErr(errText(e2));
    }
  }
  async function update(u: User, body: { role?: string; disabled?: boolean }) {
    setErr("");
    try {
      await put(`/api/v1/users/${u.id}`, { role: body.role ?? u.role, disabled: body.disabled ?? u.disabled });
      q.reload();
    } catch (e) {
      setErr(errText(e));
    }
  }
  return (
    <>
      <PageHead
        title="Users"
        sub={`People in ${s.me.tenant.name}. Roles are enforced by the server on every request.`}
        actions={
          <button className="btn primary" onClick={() => setOpen(true)}>
            <Icon name="plus" /> Add user
          </button>
        }
      />
      {err && !open && (
        <div className="err" role="alert" style={{ marginBottom: 12 }}>
          {err}
        </div>
      )}
      <div className="stack">
        <Card flush>
          <Async q={q}>
            {(list) => (
              <Table label="Tenant users">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Role</th>
                    <th>MFA</th>
                    <th>Last sign-in</th>
                    <th>State</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {list.map((u) => {
                    const self = u.id === s.me.user.id;
                    return (
                      <tr key={u.id}>
                        <td className="name">
                          {u.name} {self && <span className="badge">you</span>}{" "}
                          {u.auth_source && u.auth_source !== "local" && <span className="badge">{u.auth_source === "saml" ? "SAML" : "LDAP"}</span>}
                          <div className="sub">{u.email}</div>
                        </td>
                        <td>
                          {self ? (
                            ROLE_LABEL[u.role] ?? u.role
                          ) : (
                            <select aria-label={`Role for ${u.name}`} value={u.role} onChange={(e) => void update(u, { role: e.target.value })}>
                              {assignable.map((r) => (
                                <option key={r} value={r}>
                                  {ROLE_LABEL[r] ?? r}
                                </option>
                              ))}
                            </select>
                          )}
                        </td>
                        <td>{u.mfa_enabled ? <Pill status="up">On</Pill> : <span className="faint">Off</span>}</td>
                        <td className="nowrap faint">{u.last_login ? ago(u.last_login) : "never"}</td>
                        <td>
                          {u.disabled ? (
                            <Pill status="paused">Disabled</Pill>
                          ) : u.locked_until > Date.now() ? (
                            <Pill status="degraded">Locked</Pill>
                          ) : (
                            <Pill status="up">Active</Pill>
                          )}
                        </td>
                        <td>
                          {!self && (
                            <button className={`btn sm ${u.disabled ? "" : "danger"}`} onClick={() => void update(u, { disabled: !u.disabled })}>
                              {u.disabled ? "Enable" : "Disable"}
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </Table>
            )}
          </Async>
        </Card>
        <Card title="Roles">
          <Async q={roles}>
            {(info) => (
              <Table label="Role permissions">
                <tbody>
                  {info.roles.map((r) => (
                    <tr key={r.role}>
                      <td className="name nowrap">{ROLE_LABEL[r.role] ?? r.role}</td>
                      <td className="mono small">{r.permissions.join(" · ")}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </Async>
        </Card>
      </div>
      {open && (
        <Modal
          title="Add user"
          onClose={() => setOpen(false)}
          footer={
            <>
              <button className="btn ghost" onClick={() => setOpen(false)}>
                Cancel
              </button>
              <button className="btn primary" form="user-form">
                Add user
              </button>
            </>
          }
        >
          <form id="user-form" className="form" onSubmit={add}>
            {err && <div className="err">{err}</div>}
            <Field label="Name">
              <input required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />
            </Field>
            <Field label="Email">
              <input required type="email" autoComplete="off" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} />
            </Field>
            <Field label="Role">
              <select value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>
                {assignable.map((r) => (
                  <option key={r} value={r}>
                    {ROLE_LABEL[r] ?? r}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Initial password" help="At least 12 characters. Share it privately; they can change it under Account.">
              <input required type="password" autoComplete="new-password" minLength={12} value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} />
            </Field>
          </form>
        </Modal>
      )}
    </>
  );
}

/* ---------- API tokens ---------- */

interface Token {
  id: number;
  name: string;
  prefix: string;
  scopes: string[];
  expires_at: number;
  created_at: number;
  last_used: number;
  revoked: boolean;
}

export function TokensPage() {
  const q = useGet<Token[]>("/api/v1/tokens");
  const roles = useGet<RolesInfo>("/api/v1/roles");
  const [f, setF] = useState({ name: "", scopes: ["read"], expires_in_days: "90" });
  const [created, setCreated] = useState<string | null>(null);
  const [err, setErr] = useState("");
  async function add(e: FormEvent) {
    e.preventDefault();
    setErr("");
    try {
      const r = await post<{ token: string }>("/api/v1/tokens", { name: f.name, scopes: f.scopes, expires_in_days: Number(f.expires_in_days) });
      setCreated(r.token);
      setF({ name: "", scopes: ["read"], expires_in_days: "90" });
      q.reload();
    } catch (e2) {
      setErr(errText(e2));
    }
  }
  return (
    <>
      <PageHead title="API tokens" sub="For scripts and integrations. A token never does more than your role allows, and only its hash is stored." />
      {created && (
        <Card title="Copy your new token now">
          <div className="secret-box">{created}</div>
          <p className="small muted">It is not shown again. Use it as: Authorization: Bearer &lt;token&gt;</p>
          <button className="btn sm" onClick={() => setCreated(null)}>
            I have saved it
          </button>
        </Card>
      )}
      <div className="grid main-side" style={{ marginTop: created ? 16 : 0 }}>
        <Card flush>
          <Async q={q}>
            {(list) =>
              list.length === 0 ? (
                <Empty title="No tokens" />
              ) : (
                <Table label="API tokens">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Scopes</th>
                      <th>Expires</th>
                      <th>Last used</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((t) => (
                      <tr key={t.id}>
                        <td className="name">
                          {t.name}
                          <div className="sub mono">{t.prefix}…</div>
                        </td>
                        <td className="mono small">{t.scopes.join(", ")}</td>
                        <td className="nowrap">{t.expires_at ? dateTime(t.expires_at) : "never"}</td>
                        <td className="nowrap faint">{t.last_used ? ago(t.last_used) : "never"}</td>
                        <td>
                          {t.revoked || (t.expires_at && t.expires_at < Date.now()) ? (
                            <Pill status="paused">{t.revoked ? "Revoked" : "Expired"}</Pill>
                          ) : (
                            <button
                              className="btn sm danger"
                              onClick={async () => {
                                if (!window.confirm(`Revoke "${t.name}"? Anything using it stops working.`)) return;
                                await del(`/api/v1/tokens/${t.id}`);
                                q.reload();
                              }}
                            >
                              Revoke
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
        <Card title="Create a token">
          <form className="form" onSubmit={add}>
            {err && <div className="err">{err}</div>}
            <Field label="Name">
              <input required maxLength={80} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="Grafana import" />
            </Field>
            <Field label="Scopes">
              <div className="stack" style={{ gap: 4 }}>
                {(roles.data?.token_scopes ?? ["read"]).map((sc) => (
                  <label key={sc} className="check">
                    <input type="checkbox" checked={f.scopes.includes(sc)} onChange={(e) => setF({ ...f, scopes: e.target.checked ? [...f.scopes, sc] : f.scopes.filter((x) => x !== sc) })} />
                    <span className="mono">{sc}</span>
                  </label>
                ))}
              </div>
            </Field>
            <Field label="Expires after (days)" help="0 means it never expires. Maximum 365.">
              <input inputMode="numeric" value={f.expires_in_days} onChange={(e) => setF({ ...f, expires_in_days: e.target.value })} />
            </Field>
            <button className="btn primary" disabled={f.scopes.length === 0}>
              Create token
            </button>
          </form>
        </Card>
      </div>
    </>
  );
}

/* ---------- Probe agents ---------- */

function agentState(a: Agent): { status: string; label: string } {
  if (a.revoked) return { status: "paused", label: "Revoked" };
  if (!a.enrolled_at) return a.enroll_expires < Date.now() ? { status: "paused", label: "Token expired" } : { status: "pending", label: "Waiting to enrol" };
  return Date.now() - a.last_seen > 3 * 60_000 ? { status: "stale", label: "Not reporting" } : { status: "up", label: "Connected" };
}

export function AgentsPage() {
  const q = useGet<Agent[]>("/api/v1/agents");
  const sites = useGet<Site[]>("/api/v1/sites");
  const [f, setF] = useState({ name: "", site_id: "" });
  const [created, setCreated] = useState<string | null>(null);
  const [err, setErr] = useState("");
  async function add(e: FormEvent) {
    e.preventDefault();
    setErr("");
    try {
      const r = await post<{ enroll_token: string }>("/api/v1/agents", { name: f.name, site_id: f.site_id ? Number(f.site_id) : null });
      setCreated(r.enroll_token);
      setF({ name: "", site_id: "" });
      q.reload();
    } catch (e2) {
      setErr(errText(e2));
    }
  }
  const origin = window.location.origin;
  return (
    <>
      <PageHead title="Probe agents" sub="Run checks from other networks. An agent connects out to this server over HTTPS; nothing connects in to it." />
      {created && (
        <Card title="Start the agent with this enrolment token">
          <div className="secret-box">{created}</div>
          <p className="small muted">It works once and expires in 24 hours. On the remote machine run:</p>
          <pre className="secret-box small">{`NOCTOWER_AGENT_SERVER=${origin} NOCTOWER_AGENT_TOKEN=${created} noctower agent`}</pre>
          <button className="btn sm" onClick={() => setCreated(null)}>
            I have saved it
          </button>
        </Card>
      )}
      <div className="grid main-side" style={{ marginTop: created ? 16 : 0 }}>
        <Card flush>
          <Async q={q}>
            {(list) =>
              list.length === 0 ? (
                <Empty title="No agents" />
              ) : (
                <Table label="Probe agents">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>State</th>
                      <th>Last seen</th>
                      <th>Version</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((a) => {
                      const st = agentState(a);
                      return (
                        <tr key={a.id}>
                          <td className="name">
                            {a.name}
                            <div className="sub">{sites.data?.find((x) => x.id === a.site_id)?.name ?? DASH}</div>
                          </td>
                          <td>
                            <Pill status={st.status}>{st.label}</Pill>
                          </td>
                          <td className="nowrap faint">{a.last_seen ? ago(a.last_seen) : "never"}</td>
                          <td className="mono small">{a.version || DASH}</td>
                          <td>
                            {!a.revoked && (
                              <button
                                className="btn sm danger"
                                onClick={async () => {
                                  if (!window.confirm(`Revoke "${a.name}"? It stops at once and its checks show as stale.`)) return;
                                  await del(`/api/v1/agents/${a.id}`);
                                  q.reload();
                                }}
                              >
                                Revoke
                              </button>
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
        <Card title="Add an agent">
          <form className="form" onSubmit={add}>
            {err && <div className="err">{err}</div>}
            <Field label="Name">
              <input required maxLength={80} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="Surabaya branch" />
            </Field>
            <Field label="Site">
              <select value={f.site_id} onChange={(e) => setF({ ...f, site_id: e.target.value })}>
                <option value="">No site</option>
                {sites.data?.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
              </select>
            </Field>
            <button className="btn primary">Create enrolment token</button>
          </form>
          <p className="small muted">Then choose the agent under "Run from" when you create a monitor.</p>
        </Card>
      </div>
    </>
  );
}

/* ---------- Audit ---------- */

interface AuditEntry {
  id: number;
  ts: number;
  actor: string;
  action: string;
  target: string;
  ip: string;
  outcome: string;
}

export function AuditPage() {
  const [action, setAction] = useState("");
  const [applied, setApplied] = useState("");
  const qs = applied ? `&action=${encodeURIComponent(applied)}` : "";
  const q = useGet<AuditEntry[]>(`/api/v1/audit?limit=300${qs}`);
  return (
    <>
      <PageHead
        title="Audit log"
        sub="Sign-ins, configuration changes and reports, with who did them and from where."
        actions={
          <DownloadLink className="btn" href={`/api/v1/audit?format=csv&limit=1000${qs}`} name="audit.csv">
            <Icon name="download" /> CSV
          </DownloadLink>
        }
      />
      <form
        className="row"
        style={{ marginBottom: 12 }}
        onSubmit={(e) => {
          e.preventDefault();
          setApplied(action.trim());
        }}
      >
        <input value={action} onChange={(e) => setAction(e.target.value)} placeholder="Filter by action, e.g. auth.login" aria-label="Action filter" style={{ width: 280 }} />
        <button className="btn">Filter</button>
      </form>
      <Card flush>
        <Async q={q}>
          {(list) =>
            list.length === 0 ? (
              <Empty title="No entries" />
            ) : (
              <Table label="Audit entries">
                <thead>
                  <tr>
                    <th>When</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Target</th>
                    <th>Source</th>
                    <th>Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((a) => (
                    <tr key={a.id}>
                      <td className="nowrap faint">{dateTime(a.ts)}</td>
                      <td>{a.actor || DASH}</td>
                      <td className="mono small">{a.action}</td>
                      <td className="mono small">{a.target || DASH}</td>
                      <td className="mono small">{a.ip || DASH}</td>
                      <td>
                        <Pill status={a.outcome === "ok" ? "up" : "down"}>{a.outcome}</Pill>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )
          }
        </Async>
      </Card>
    </>
  );
}

/* ---------- Tenants ---------- */

export function TenantsPage() {
  const s = useSession();
  // Opened by address without the right (the nav hides it): explain instead of showing a failed load.
  if (!s.can("tenants:manage"))
    return (
      <>
        <PageHead title="Tenants" />
        <Empty title="Tenants are managed by a super admin">Only a super admin can see and create tenants.</Empty>
      </>
    );
  return <TenantsWorkspace />;
}

function TenantsWorkspace() {
  const q = useGet<Tenant[]>("/api/v1/tenants");
  const [name, setName] = useState("");
  const [kind, setKind] = useState("plain"); // "plain", "msp" or the id of the MSP for a customer
  const [err, setErr] = useState("");
  const byID = new Map((q.data ?? []).map((t) => [t.id, t]));
  const msps = (q.data ?? []).filter((t) => t.msp);
  return (
    <>
      <PageHead
        title="Tenants"
        sub="Each tenant's monitors, incidents, users and tokens are isolated from the others. An MSP tenant's staff can work in its own customer tenants, and in no other."
      />
      <div className="grid main-side">
        <Card flush>
          <Async q={q}>
            {(list) => (
              <Table label="Tenants">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Type</th>
                    <th>Slug</th>
                    <th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((t) => (
                    <tr key={t.id}>
                      <td className="name">{t.name}</td>
                      <td className="nowrap">
                        {t.msp ? (
                          <Pill status="info">MSP</Pill>
                        ) : t.parent_tenant_id !== null ? (
                          <span>Customer of {byID.get(t.parent_tenant_id)?.name ?? "#" + t.parent_tenant_id}</span>
                        ) : (
                          <span className="faint">Standalone</span>
                        )}
                      </td>
                      <td className="mono small">{t.slug}</td>
                      <td className="nowrap faint">{dateTime(t.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </Async>
        </Card>
        <Card title="Create a tenant">
          <form
            className="form"
            onSubmit={async (e) => {
              e.preventDefault();
              setErr("");
              const body: Record<string, unknown> = { name };
              if (kind === "msp") body.msp = true;
              else if (kind !== "plain") body.parent_tenant_id = Number(kind);
              try {
                await post("/api/v1/tenants", body);
                setName("");
                setKind("plain");
                q.reload();
              } catch (e2) {
                setErr(errText(e2));
              }
            }}
          >
            {err && <div className="err">{err}</div>}
            <Field label="Name" help="Then add its first admin under Users while working in that tenant.">
              <input required maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
            </Field>
            <Field label="Type" help="A customer tenant starts with its MSP's monitoring target scope.">
              <select value={kind} onChange={(e) => setKind(e.target.value)}>
                <option value="plain">Standalone tenant</option>
                <option value="msp">MSP (managed service provider)</option>
                {msps.map((m) => (
                  <option key={m.id} value={String(m.id)}>
                    Customer of {m.name}
                  </option>
                ))}
              </select>
            </Field>
            <button className="btn primary">Create tenant</button>
          </form>
        </Card>
      </div>
    </>
  );
}

/* ---------- System ---------- */

interface SystemInfo {
  version: string;
  commit: string;
  go: string;
  uptime_s: number;
  demo: boolean;
  capabilities: Record<string, boolean>;
  crypto: Record<string, string | boolean>;
  // Instance-wide counters; only sent to callers with settings:manage.
  scheduler?: Record<string, number>;
  notifications?: Record<string, number>;
  live?: Record<string, number>;
  retention: { raw_days: number; aggregate_days: number };
}

function KV({ obj }: { obj: Record<string, number | boolean | string> }) {
  return (
    <Table label="Platform metrics">
      <tbody>
        {Object.entries(obj).map(([k, v]) => (
          <tr key={k}>
            <td className="faint">{k.replace(/_/g, " ")}</td>
            <td className="num mono">{typeof v === "boolean" ? (v ? "yes" : "no") : typeof v === "number" ? (Number.isInteger(v) ? v : v.toFixed(2)) : v}</td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}

export function SystemPage() {
  const q = useGet<SystemInfo>("/api/v1/system", 5000);
  return (
    <>
      <PageHead title="System" sub="The health of this NocTower instance itself, measured live." />
      <Async q={q}>
        {(sys) => (
          <div className="grid cols-2">
            <Card title="Instance">
              <KV
                obj={{
                  version: sys.version,
                  commit: sys.commit,
                  go: sys.go,
                  uptime: `${Math.floor(sys.uptime_s / 3600)}h ${Math.floor((sys.uptime_s % 3600) / 60)}m`,
                  demo_mode: sys.demo,
                  raw_retention_days: sys.retention.raw_days,
                  aggregate_retention_days: sys.retention.aggregate_days,
                }}
              />
            </Card>
            <Card title="Capabilities">
              <KV obj={sys.capabilities} />
              {!sys.capabilities.raw_icmp && (
                <div className="note" style={{ marginTop: 8 }}>
                  ICMP ping and MTR need the NET_RAW capability (or ping_group_range). TCP, HTTP, DNS and TLS checks work without it.
                </div>
              )}
            </Card>
            <Card title="Cryptography">
              <KV obj={sys.crypto} />
              {!sys.crypto.inbound_post_quantum && (
                <div className="note" style={{ marginTop: 8 }}>
                  Set NOCTOWER_TLS_CERT_FILE and NOCTOWER_TLS_KEY_FILE to serve the dashboard over hybrid post-quantum HTTPS, or configure your reverse proxy for X25519MLKEM768.
                </div>
              )}
            </Card>
            {sys.scheduler && (
              <Card title="Scheduler">
                <KV obj={sys.scheduler} />
              </Card>
            )}
            {(sys.notifications || sys.live) && (
              <div className="stack">
                {sys.notifications && (
                  <Card title="Notifications">
                    <KV obj={sys.notifications} />
                  </Card>
                )}
                {sys.live && (
                  <Card title="Live stream">
                    <KV obj={sys.live} />
                  </Card>
                )}
              </div>
            )}
          </div>
        )}
      </Async>
    </>
  );
}

/* ---------- API reference ---------- */

interface OpenAPIDoc {
  info: { version: string; description: string };
  paths: Record<string, Record<string, { "x-required-permission"?: string; security?: Record<string,string[]>[] }>>;
}

export function ApiPage() {
  const q = useGet<OpenAPIDoc>("/api/v1/openapi.json");
  return (
    <>
      <PageHead
        title="API"
        sub="Every endpoint the server serves, generated from its own route table."
        actions={
          <a className="btn" href="/api/v1/openapi.json" target="_blank" rel="noreferrer">
            <Icon name="external" /> openapi.json
          </a>
        }
      />
      <Async q={q}>
        {(doc) => (
          <Card flush>
            <div className="note" style={{ margin: 12 }}>
              {doc.info.description}
            </div>
            <Table label="API endpoints">
              <thead>
                <tr>
                  <th>Method</th>
                  <th>Path</th>
                  <th>Requires</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(doc.paths).flatMap(([path, ops]) =>
                  Object.entries(ops).map(([method, op]) => (
                    <tr key={method + path}>
                      <td className="mono small">{method.toUpperCase()}</td>
                      <td className="mono small">{path}</td>
                      <td className="small">{op.security && op.security.length === 0 ? <span className="faint">public</span> : (op.security?.some(s => "metricsBearer" in s) ? "scrape token" : op["x-required-permission"] ?? "signed in")}</td>
                    </tr>
                  )),
                )}
              </tbody>
            </Table>
          </Card>
        )}
      </Async>
    </>
  );
}

/* ---------- Account ---------- */

interface SessionRow {
  current: boolean;
  created_at: number;
  last_seen: number;
  expires_at: number;
  ip: string;
  user_agent: string;
}

function PasswordCard() {
  const [f, setF] = useState({ current: "", next: "", confirm: "" });
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  return (
    <Card title="Password">
      <form
        className="form"
        onSubmit={async (e) => {
          e.preventDefault();
          setMsg(null);
          if (f.next !== f.confirm) return setMsg({ ok: false, text: "The new passwords do not match." });
          try {
            await post("/api/v1/auth/password", { current: f.current, new: f.next });
            setF({ current: "", next: "", confirm: "" });
            setMsg({ ok: true, text: "Password changed. Your other sessions were signed out." });
          } catch (e2) {
            setMsg({ ok: false, text: errText(e2) });
          }
        }}
      >
        {msg && <div className={msg.ok ? "ok-note" : "err"}>{msg.text}</div>}
        <Field label="Current password">
          <input type="password" required autoComplete="current-password" value={f.current} onChange={(e) => setF({ ...f, current: e.target.value })} />
        </Field>
        <Field label="New password" help="At least 12 characters, not containing your name or email.">
          <input type="password" required minLength={12} autoComplete="new-password" value={f.next} onChange={(e) => setF({ ...f, next: e.target.value })} />
        </Field>
        <Field label="Confirm new password">
          <input type="password" required minLength={12} autoComplete="new-password" value={f.confirm} onChange={(e) => setF({ ...f, confirm: e.target.value })} />
        </Field>
        <button className="btn primary">Change password</button>
      </form>
    </Card>
  );
}

function MFACard() {
  const s = useSession();
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [code, setCode] = useState("");
  const [pw, setPw] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const [err, setErr] = useState("");
  const enabled = s.me.user.mfa_enabled;
  if (s.me.auth_source === "saml" && s.me.password_login === false && !enabled)
    return (
      <Card title="Two-factor authentication">
        <p className="muted">You sign in through your organization&apos;s identity provider, which handles two-factor authentication. NocTower does not ask for its own code on these sign-ins.</p>
      </Card>
    );
  return (
    <Card title="Two-factor authentication">
      {err && (
        <div className="err" style={{ marginBottom: 8 }}>
          {err}
        </div>
      )}
      {codes ? (
        <div className="stack">
          <div className="ok-note">Two-factor sign-in is on. Save these recovery codes; each works once and they are not shown again.</div>
          <div className="secret-box">{codes.join("  ")}</div>
          <button className="btn sm" onClick={() => { setCodes(null); void s.refresh(); }}>
            I have saved them
          </button>
        </div>
      ) : enabled ? (
        <form
          className="form"
          onSubmit={async (e) => {
            e.preventDefault();
            setErr("");
            try {
              await post("/api/v1/auth/mfa/disable", { password: pw, code });
              setPw("");
              setCode("");
              void s.refresh();
            } catch (e2) {
              setErr(errText(e2));
            }
          }}
        >
          <p className="small muted">On. You are asked for a code from your authenticator app at sign-in.</p>
          {s.me.password_login !== false && (
            <Field label="Password">
              <input type="password" required autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} />
            </Field>
          )}
          <Field label="Code or recovery code">
            <input required autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} />
          </Field>
          <button className="btn danger">Turn off two-factor</button>
        </form>
      ) : setup ? (
        <form
          className="form"
          onSubmit={async (e) => {
            e.preventDefault();
            setErr("");
            try {
              const r = await post<{ recovery_codes: string[] }>("/api/v1/auth/mfa/enable", { code: code.trim() });
              setCodes(r.recovery_codes);
              setSetup(null);
              setCode("");
            } catch (e2) {
              setErr(errText(e2));
            }
          }}
        >
          <p className="small muted">Add this key to an authenticator app (time-based, 6 digits, 30 seconds), then enter the code it shows.</p>
          <div className="secret-box">{setup.secret}</div>
          <p className="small faint mono" style={{ wordBreak: "break-all" }}>
            {setup.uri}
          </p>
          <Field label="Code">
            <input required inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={code} onChange={(e) => setCode(e.target.value)} />
          </Field>
          <button className="btn primary">Turn on</button>
        </form>
      ) : (
        <div className="stack">
          <p className="small muted">Off. Turn it on to require a code from an authenticator app at sign-in.</p>
          <button
            className="btn primary"
            onClick={async () => {
              setErr("");
              try {
                setSetup(await post<{ secret: string; uri: string }>("/api/v1/auth/mfa/setup"));
              } catch (e) {
                setErr(errText(e));
              }
            }}
          >
            Set up two-factor
          </button>
        </div>
      )}
    </Card>
  );
}

function SessionsCard() {
  const q = useGet<SessionRow[]>("/api/v1/auth/sessions");
  return (
    <Card
      title="Signed-in sessions"
      right={
        <button
          className="btn sm"
          onClick={async () => {
            await del("/api/v1/auth/sessions");
            q.reload();
          }}
        >
          Sign out other sessions
        </button>
      }
      flush
    >
      <Async q={q}>
        {(list) => (
          <Table label="Signed-in sessions">
            <thead>
              <tr>
                <th>Device</th>
                <th>Address</th>
                <th>Last active</th>
                <th>Expires</th>
              </tr>
            </thead>
            <tbody>
              {list.map((x, k) => (
                <tr key={k}>
                  <td className="small">
                    {x.user_agent || "unknown"} {x.current && <span className="badge">this one</span>}
                  </td>
                  <td className="mono small">{x.ip || DASH}</td>
                  <td className="nowrap faint">{ago(x.last_seen)}</td>
                  <td className="nowrap faint">{dateTime(x.expires_at)}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Async>
    </Card>
  );
}

export function AccountPage() {
  const s = useSession();
  return (
    <>
      <PageHead title="Account" sub={`${s.me.user.name} · ${s.me.user.email} · ${ROLE_LABEL[s.me.user.role] ?? s.me.user.role} in ${s.me.tenant.name}`} />
      <div className="grid cols-2">
        {s.me.password_login === false ? (
          <Card title="Password">
            <p className="muted">
              This account signs in through your organization&apos;s single sign-on ({s.me.auth_source === "ldap" ? "LDAP directory" : "SAML identity provider"}), so it has no NocTower password. Change your password
              with your identity provider.
            </p>
          </Card>
        ) : (
          <PasswordCard />
        )}
        <MFACard />
      </div>
      <div style={{ marginTop: 16 }}>
        <SessionsCard />
      </div>
    </>
  );
}
