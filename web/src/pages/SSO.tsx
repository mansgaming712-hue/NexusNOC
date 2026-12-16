import { useEffect, useState, type FormEvent } from "react";
import { ApiError, del, post, put } from "../lib/api";
import { useGet } from "../lib/hooks";
import { useSession } from "../lib/session";
import { dateTime } from "../lib/format";
import type { SSOConfig, SSOGroupRole } from "../lib/types";
import { ssoBody } from "../lib/sso";
import { Async, Card, Field, PageHead } from "../components/ui";
import { Icon } from "../components/Icons";

const ROLE_LABEL: Record<string, string> = {
  super_admin: "Super admin",
  tenant_admin: "Tenant admin",
  operator: "Operator",
  auditor: "Auditor",
  viewer: "Viewer",
};

function errText(e: unknown) {
  return e instanceof ApiError ? e.message : String(e);
}

interface Form {
  saml: {
    enabled: boolean;
    idp_metadata_xml: string;
    idp_entity_id: string;
    idp_sso_url: string;
    idp_certs: string;
    email_attr: string;
    name_attr: string;
    groups_attr: string;
  };
  ldap: {
    enabled: boolean;
    url: string;
    start_tls: boolean;
    allow_plaintext: boolean;
    ca_cert: string;
    bind_dn: string;
    bind_password: string;
    base_dn: string;
    user_filter: string;
    email_attr: string;
    name_attr: string;
    group_attr: string;
  };
  group_roles: SSOGroupRole[];
  default_role: string;
  jit: boolean;
  sso_required: boolean;
  domains: string;
}

function toForm(c: SSOConfig): Form {
  return {
    saml: {
      enabled: c.saml.enabled,
      idp_metadata_xml: "",
      idp_entity_id: c.saml.idp_entity_id,
      idp_sso_url: c.saml.idp_sso_url,
      idp_certs: c.saml.idp_certs,
      email_attr: c.saml.email_attr,
      name_attr: c.saml.name_attr,
      groups_attr: c.saml.groups_attr,
    },
    ldap: {
      enabled: c.ldap.enabled,
      url: c.ldap.url,
      start_tls: c.ldap.start_tls,
      allow_plaintext: c.ldap.allow_plaintext,
      ca_cert: c.ldap.ca_cert,
      bind_dn: c.ldap.bind_dn,
      bind_password: "",
      base_dn: c.ldap.base_dn,
      user_filter: c.ldap.user_filter,
      email_attr: c.ldap.email_attr,
      name_attr: c.ldap.name_attr,
      group_attr: c.ldap.group_attr,
    },
    group_roles: c.group_roles.map((m) => ({ ...m })),
    default_role: c.default_role,
    jit: c.jit,
    sso_required: c.sso_required,
    domains: c.domains.join(", "),
  };
}

function Copyable({ label, value }: { label: string; value: string }) {
  return (
    <Field label={label}>
      <input readOnly className="mono" value={value} onFocus={(e) => e.currentTarget.select()} />
    </Field>
  );
}

export function SSOPage() {
  const s = useSession();
  const q = useGet<SSOConfig>("/api/v1/sso");
  const [f, setF] = useState<Form | null>(null);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  const [test, setTest] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    if (q.data) setF(toForm(q.data));
  }, [q.data]);

  const setSAML = (k: keyof Form["saml"], v: string | boolean) => f && setF({ ...f, saml: { ...f.saml, [k]: v } });
  const setLDAP = (k: keyof Form["ldap"], v: string | boolean) => f && setF({ ...f, ldap: { ...f.ldap, [k]: v } });

  async function save(e: FormEvent) {
    e.preventDefault();
    if (!f || !q.data) return;
    setErr("");
    setMsg("");
    if (f.sso_required && !window.confirm("Require single sign-on? Everyone in this organization except super admins will no longer be able to sign in with a NexusNOC password.")) return;
    setBusy(true);
    try {
      await put<SSOConfig>("/api/v1/sso", ssoBody(f, q.data.can_edit_domains));
      setMsg("Single sign-on settings saved.");
      q.reload();
    } catch (e2) {
      setErr(errText(e2));
    } finally {
      setBusy(false);
    }
  }

  async function testLDAP() {
    if (!f) return;
    setTest(null);
    try {
      await post("/api/v1/sso/ldap/test", f.ldap);
      setTest({ ok: true, text: "Connected and signed in as the service account." });
    } catch (e) {
      setTest({ ok: false, text: errText(e) });
    }
  }

  async function remove() {
    if (!window.confirm("Remove the single sign-on configuration? People who sign in only through it will not be able to sign in until it is set up again.")) return;
    setErr("");
    setMsg("");
    try {
      await del("/api/v1/sso");
      setMsg("Single sign-on configuration removed.");
      q.reload();
    } catch (e) {
      setErr(errText(e));
    }
  }

  return (
    <>
      <PageHead
        title="Single sign-on"
        sub={`How people in ${s.me.tenant.name} sign in with your SAML identity provider or LDAP / Active Directory directory.`}
        actions={
          q.data?.configured && (
            <button className="btn danger" onClick={() => void remove()}>
              Remove configuration
            </button>
          )
        }
      />
      <Async q={q}>
        {(c) =>
          !f ? null : (
            <form className="stack" onSubmit={save} noValidate>
              {err && (
                <div className="err" role="alert">
                  {err}
                </div>
              )}
              {msg && (
                <div className="ok-note" role="status">
                  {msg}
                </div>
              )}
              <div className="note">
                People choose <b>Sign in with SSO</b> on the sign-in page and enter their work email
                {c.domains.length > 0 ? ` (${c.domains.join(", ")})` : ""} or the organization ID <span className="mono">{s.me.tenant.slug}</span>.
                {c.updated_at > 0 && ` Last changed ${dateTime(c.updated_at)}.`}
              </div>

              <Card title="SAML 2.0 identity provider">
                <div className="form">
                  <label className="check field">
                    <input type="checkbox" checked={f.saml.enabled} onChange={(e) => setSAML("enabled", e.target.checked)} /> Enable SAML sign-in
                  </label>
                  {!c.public_url_configured ? (
                    <div className="note">
                      SAML needs the server&apos;s public address. Set <span className="mono">NEXUSNOC_PUBLIC_URL</span> and restart NexusNOC.
                    </div>
                  ) : c.saml.sp_entity_id ? (
                    <>
                      <p className="small muted">Register NexusNOC with your identity provider using these values, or give it the metadata URL.</p>
                      <Copyable label="Entity ID and metadata URL" value={c.saml.sp_entity_id} />
                      <Copyable label="Assertion consumer service (HTTP-POST)" value={c.saml.sp_acs_url} />
                      {c.saml.sp_entity_id && (
                        <a className="btn sm" href={c.saml.sp_entity_id} download="nexusnoc-sp-metadata.xml">
                          <Icon name="download" /> Download metadata
                        </a>
                      )}
                    </>
                  ) : (
                    <p className="small muted">Save once to create NexusNOC&apos;s signing key; its metadata URL then appears here.</p>
                  )}
                  <Field label="Identity provider metadata (XML)" help="Paste the metadata document to fill in the three fields below. It is read once and not stored.">
                    <textarea rows={4} className="mono" value={f.saml.idp_metadata_xml} onChange={(e) => setSAML("idp_metadata_xml", e.target.value)} />
                  </Field>
                  <Field label="IdP entity ID">
                    <input maxLength={1024} value={f.saml.idp_entity_id} onChange={(e) => setSAML("idp_entity_id", e.target.value)} placeholder="https://idp.example.com/saml" />
                  </Field>
                  <Field label="IdP sign-on URL (HTTP-Redirect)" help="Must use https.">
                    <input type="url" maxLength={2048} value={f.saml.idp_sso_url} onChange={(e) => setSAML("idp_sso_url", e.target.value)} placeholder="https://idp.example.com/sso" />
                  </Field>
                  <Field label="IdP signing certificates (PEM)" help="Responses or assertions must be signed by one of these. Add the next certificate here before the IdP rotates.">
                    <textarea rows={5} className="mono" value={f.saml.idp_certs} onChange={(e) => setSAML("idp_certs", e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" />
                  </Field>
                  <div className="grid cols-3">
                    <Field label="Email attribute" help="Empty tries common names, then the NameID.">
                      <input maxLength={256} value={f.saml.email_attr} onChange={(e) => setSAML("email_attr", e.target.value)} placeholder="email" />
                    </Field>
                    <Field label="Name attribute">
                      <input maxLength={256} value={f.saml.name_attr} onChange={(e) => setSAML("name_attr", e.target.value)} placeholder="displayName" />
                    </Field>
                    <Field label="Groups attribute">
                      <input maxLength={256} value={f.saml.groups_attr} onChange={(e) => setSAML("groups_attr", e.target.value)} placeholder="groups" />
                    </Field>
                  </div>
                </div>
              </Card>

              <Card title="LDAP / Active Directory">
                <div className="form">
                  <label className="check field">
                    <input type="checkbox" checked={f.ldap.enabled} onChange={(e) => setLDAP("enabled", e.target.checked)} /> Enable directory sign-in
                  </label>
                  <div className="grid cols-2">
                    <Field label="Directory URL" help="ldaps://host:636, or ldap://host:389 with StartTLS.">
                      <input maxLength={1024} value={f.ldap.url} onChange={(e) => setLDAP("url", e.target.value)} placeholder="ldaps://dc1.example.com:636" />
                    </Field>
                    <div className="stack">
                      <label className="check field">
                        <input type="checkbox" checked={f.ldap.start_tls} onChange={(e) => setLDAP("start_tls", e.target.checked)} /> Use StartTLS on ldap://
                      </label>
                      {c.ldap_plaintext_allowed && (
                        <label className="check field">
                          <input type="checkbox" checked={f.ldap.allow_plaintext} onChange={(e) => setLDAP("allow_plaintext", e.target.checked)} /> Allow plain LDAP without TLS
                          (passwords cross the network in clear text)
                        </label>
                      )}
                    </div>
                  </div>
                  <Field label="CA certificate (PEM, optional)" help="Trust only this CA for the directory's certificate. Empty uses the system roots.">
                    <textarea rows={3} className="mono" value={f.ldap.ca_cert} onChange={(e) => setLDAP("ca_cert", e.target.value)} />
                  </Field>
                  <div className="grid cols-2">
                    <Field label="Service account DN">
                      <input maxLength={1024} value={f.ldap.bind_dn} onChange={(e) => setLDAP("bind_dn", e.target.value)} placeholder="CN=nexusnoc-svc,OU=Service,DC=example,DC=com" />
                    </Field>
                    <Field label="Service account password" help={c.ldap.bind_password_configured ? "Stored. Leave empty to keep it; enter it again if you change the URL, TLS settings or DN." : undefined}>
                      <input
                        type="password"
                        autoComplete="new-password"
                        maxLength={1024}
                        value={f.ldap.bind_password}
                        onChange={(e) => setLDAP("bind_password", e.target.value)}
                        placeholder={c.ldap.bind_password_configured ? "••••••••" : ""}
                      />
                    </Field>
                    <Field label="Search base DN">
                      <input maxLength={1024} value={f.ldap.base_dn} onChange={(e) => setLDAP("base_dn", e.target.value)} placeholder="DC=example,DC=com" />
                    </Field>
                    <Field label="User filter" help="{username} is replaced by the escaped username.">
                      <input
                        maxLength={1024}
                        className="mono"
                        value={f.ldap.user_filter}
                        onChange={(e) => setLDAP("user_filter", e.target.value)}
                        placeholder="(&(objectClass=user)(sAMAccountName={username}))"
                      />
                    </Field>
                  </div>
                  <div className="grid cols-3">
                    <Field label="Email attribute">
                      <input maxLength={128} value={f.ldap.email_attr} onChange={(e) => setLDAP("email_attr", e.target.value)} placeholder="mail" />
                    </Field>
                    <Field label="Name attribute">
                      <input maxLength={128} value={f.ldap.name_attr} onChange={(e) => setLDAP("name_attr", e.target.value)} placeholder="displayName" />
                    </Field>
                    <Field label="Group attribute">
                      <input maxLength={128} value={f.ldap.group_attr} onChange={(e) => setLDAP("group_attr", e.target.value)} placeholder="memberOf" />
                    </Field>
                  </div>
                  <div className="row">
                    <button type="button" className="btn" onClick={() => void testLDAP()}>
                      Test connection
                    </button>
                    {test && (
                      <span className={test.ok ? "ok-note" : "err"} role="status">
                        {test.text}
                      </span>
                    )}
                  </div>
                </div>
              </Card>

              <Card title="Access">
                <div className="form">
                  <p className="small muted">
                    A person gets the highest role any of their groups maps to, or the default role. Groups match by name, ignoring case, or by the common name of a
                    distinguished name. You can map groups up to your own role ({ROLE_LABEL[s.me.user.role] ?? s.me.user.role}).
                  </p>
                  {f.group_roles.map((m, i) => (
                    <div className="row" key={i}>
                      <input
                        aria-label={`Group ${i + 1}`}
                        maxLength={512}
                        value={m.group}
                        placeholder="NOC Engineers"
                        onChange={(e) => setF({ ...f, group_roles: f.group_roles.map((x, j) => (j === i ? { ...x, group: e.target.value } : x)) })}
                      />
                      <select
                        aria-label={`Role for group ${i + 1}`}
                        value={m.role}
                        onChange={(e) => setF({ ...f, group_roles: f.group_roles.map((x, j) => (j === i ? { ...x, role: e.target.value } : x)) })}
                      >
                        {[...new Set([m.role, ...c.assignable_roles])].map((r) => (
                          <option key={r} value={r}>
                            {ROLE_LABEL[r] ?? r}
                          </option>
                        ))}
                      </select>
                      <button type="button" className="btn sm ghost" aria-label={`Remove group ${i + 1}`} onClick={() => setF({ ...f, group_roles: f.group_roles.filter((_, j) => j !== i) })}>
                        Remove
                      </button>
                    </div>
                  ))}
                  <div>
                    <button type="button" className="btn sm" onClick={() => setF({ ...f, group_roles: [...f.group_roles, { group: "", role: "viewer" }] })}>
                      <Icon name="plus" /> Add group mapping
                    </button>
                  </div>
                  <div className="grid cols-2">
                    <Field label="Default role" help="For people none of whose groups is mapped.">
                      <select value={f.default_role} onChange={(e) => setF({ ...f, default_role: e.target.value })}>
                        <option value="">None: refuse them</option>
                        {[...new Set([...(f.default_role ? [f.default_role] : []), ...c.assignable_roles])].map((r) => (
                          <option key={r} value={r}>
                            {ROLE_LABEL[r] ?? r}
                          </option>
                        ))}
                      </select>
                    </Field>
                    <Field
                      label="Email domains"
                      help={c.can_edit_domains ? "Comma-separated. Sign-ins with other domains are refused, and these route Sign in with SSO here." : "Only a super admin can change the domains."}
                    >
                      <input disabled={!c.can_edit_domains} value={f.domains} onChange={(e) => setF({ ...f, domains: e.target.value })} placeholder="example.com" />
                    </Field>
                  </div>
                  <label className="check field">
                    <input type="checkbox" checked={f.jit} onChange={(e) => setF({ ...f, jit: e.target.checked })} /> Create accounts on first sign-in (just-in-time)
                  </label>
                  <label className="check field">
                    <input type="checkbox" checked={f.sso_required} onChange={(e) => setF({ ...f, sso_required: e.target.checked })} /> Require single sign-on: turn off password sign-in
                    for everyone here except super admins
                  </label>
                </div>
              </Card>
              <div className="row">
                <button className="btn primary" disabled={busy}>
                  {busy ? "Saving…" : "Save settings"}
                </button>
              </div>
            </form>
          )
        }
      </Async>
    </>
  );
}
