import { useState, type FormEvent } from "react";
import { ApiError, post, setCSRF } from "../lib/api";
import { Wordmark } from "../components/Brand";
import { Field } from "../components/ui";
import { LangSwitch } from "../components/LangSwitch";
import { t } from "../lib/i18n";
import { currentPath, query } from "../lib/router";

function Side() {
  return (
    <aside className="auth-side">
      <div className="row auth-brand">
        <Wordmark />
        <LangSwitch />
      </div>
      <div className="lead">{t("See the path, not just the ping.")}</div>
      <ul>
        <li>{t("Continuous MTR with per-hop loss, ECMP and route-change history.")}</li>
        <li>{t("ICMP, TCP, HTTP, TLS, DNS and NTP checks with real percentiles and jitter.")}</li>
        <li>{t("Alerts with hysteresis, dependencies and maintenance windows, so one outage is one incident.")}</li>
        <li>{t("Evidence reports for your ISP that say what was measured and what was not.")}</li>
      </ul>
      <div className="small" style={{ marginTop: "auto", color: "#6f7b86" }}>
        {t("Open source, Apache-2.0. Self-hosted: your measurements stay on your server.")}
      </div>
    </aside>
  );
}

/** The message for a reason code the server puts in #/login?sso_error=. */
export function ssoErrorText(code: string): string {
  switch (code) {
    case "no_request":
    case "wrong_request":
      return t("The sign-in was started in another browser tab or took too long. Please try again.");
    case "unsigned":
    case "bad_signature":
    case "malformed":
    case "incomplete":
    case "invalid":
      return t("The identity provider's answer could not be verified, so you were not signed in.");
    case "expired":
    case "not_yet_valid":
      return t("The identity provider's answer has expired. Check that the server clocks agree, then try again.");
    case "replayed":
      return t("That sign-in answer was already used. Please start again.");
    case "wrong_audience":
    case "wrong_destination":
    case "wrong_issuer":
      return t("The identity provider's answer was meant for another service. Ask your administrator to check the SSO settings.");
    case "idp_refused":
      return t("Your identity provider refused the sign-in.");
    case "no_email":
      return t("Your identity provider did not send an email address.");
    case "email_domain":
      return t("Your email domain is not allowed for this organization.");
    case "no_role":
      return t("None of your groups gives you access to NocTower. Ask your administrator.");
    case "no_account":
      return t("You do not have a NocTower account yet. Ask your administrator.");
    case "not_configured":
      return t("Single sign-on is not set up for this organization.");
    case "rate_limited":
      return t("Too many sign-in attempts. Try again in a few minutes.");
    default:
      return t("This account cannot sign in with single sign-on.");
  }
}

type Step = "password" | "mfa" | "sso" | "ldap";

interface Discovery {
  tenant_id: number;
  saml: boolean;
  ldap: boolean;
  saml_login_url?: string;
}

export function Login({ onDone, mfaPending, demo }: { onDone: () => Promise<void>; mfaPending: boolean; demo: boolean }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [org, setOrg] = useState("");
  const [username, setUsername] = useState("");
  const [found, setFound] = useState<Discovery | null>(null);
  const [step, setStep] = useState<Step>(mfaPending ? "mfa" : "password");
  const [err, setErr] = useState(() => {
    const reason = query(currentPath()).get("sso_error");
    return reason ? ssoErrorText(reason) : "";
  });
  const [busy, setBusy] = useState(false);

  function go(next: Step) {
    setErr("");
    setPassword("");
    setStep(next);
  }

  async function finish(r: { csrf: string; mfa_required: boolean }) {
    setCSRF(r.csrf);
    setPassword("");
    if (r.mfa_required) {
      setStep("mfa");
      return;
    }
    await onDone();
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setErr("");
    setBusy(true);
    try {
      if (step === "password") {
        await finish(await post<{ csrf: string; mfa_required: boolean }>("/api/v1/auth/login", { email, password }));
      } else if (step === "mfa") {
        await post("/api/v1/auth/mfa", { code: code.trim() });
        await onDone();
      } else if (step === "sso") {
        const d = await post<Discovery>("/api/v1/sso/discover", { identifier: org.trim() });
        if (d.saml && d.saml_login_url && !d.ldap) {
          window.location.assign(d.saml_login_url);
          return;
        }
        setFound(d);
        if (d.ldap && !d.saml) go("ldap");
      } else if (step === "ldap" && found) {
        await finish(await post<{ csrf: string; mfa_required: boolean }>("/api/v1/sso/ldap/login", { tenant_id: found.tenant_id, username, password }));
      }
    } catch (e2) {
      if (e2 instanceof ApiError && e2.code === "sso_required") {
        setOrg(email.includes("@") ? email : "");
        setPassword("");
        setStep("sso");
        setErr(t("Your organization signs in with single sign-on."));
      } else {
        setErr(e2 instanceof ApiError ? e2.message : t("Sign-in failed."));
      }
    } finally {
      setBusy(false);
    }
  }

  const title = { password: t("Sign in"), mfa: t("Two-factor check"), sso: t("Sign in with SSO"), ldap: t("Sign in with your directory account") }[step];
  const sub = {
    password: t("Use your NocTower account."),
    mfa: t("Enter the 6-digit code from your authenticator app, or a recovery code."),
    sso: t("Enter your work email or your organization ID."),
    ldap: t("Use the username and password of your company directory (LDAP or Active Directory)."),
  }[step];
  const button = { password: t("Sign in"), mfa: t("Verify"), sso: t("Continue"), ldap: t("Sign in with directory") }[step];

  return (
    <div className="auth">
      <Side />
      <div className="auth-main">
        <form className="form" onSubmit={submit} noValidate>
          <div>
            <h1>{title}</h1>
            <div className="muted">{sub}</div>
          </div>
          {demo && step === "password" && (
            <div className="note">
              <b>{t("Demo mode.")}</b> {t("Sign in as")} <span className="mono">demo@noctower.local</span>. {t("The password is printed in the server log when the demo starts, or set with NOCTOWER_DEMO_PASSWORD.")}
            </div>
          )}
          {err && (
            <div className="err" role="alert">
              {err}
            </div>
          )}
          {step === "password" && (
            <>
              <Field label={t("Email")}>
                <input type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
              </Field>
              <Field label={t("Password")}>
                <input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
              </Field>
            </>
          )}
          {step === "mfa" && (
            <Field label={t("Code")}>
              <input inputMode="text" autoComplete="one-time-code" required value={code} onChange={(e) => setCode(e.target.value)} placeholder="123456" />
            </Field>
          )}
          {step === "sso" && (
            <>
              <Field label={t("Work email or organization ID")}>
                <input
                  autoComplete="username"
                  required
                  maxLength={254}
                  value={org}
                  onChange={(e) => {
                    setOrg(e.target.value);
                    setFound(null);
                  }}
                  placeholder="you@example.com"
                />
              </Field>
              {found && found.saml && found.ldap && (
                <div className="note">
                  {t("Your organization offers two ways to sign in.")}{" "}
                  <a className="btn sm" href={found.saml_login_url}>
                    {t("Continue with your identity provider")}
                  </a>{" "}
                  <button type="button" className="btn sm ghost" onClick={() => go("ldap")}>
                    {t("Use a directory password")}
                  </button>
                </div>
              )}
            </>
          )}
          {step === "ldap" && (
            <>
              <Field label={t("Directory username")}>
                <input autoComplete="username" required maxLength={256} value={username} onChange={(e) => setUsername(e.target.value)} />
              </Field>
              <Field label={t("Directory password")}>
                <input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
              </Field>
            </>
          )}
          <button className="btn primary block" disabled={busy}>
            {busy ? t("Checking…") : button}
          </button>
          {step === "password" && (
            <button type="button" className="btn block" onClick={() => go("sso")}>
              {t("Sign in with SSO")}
            </button>
          )}
          {(step === "sso" || step === "ldap") && (
            <button
              type="button"
              className="btn ghost block"
              onClick={() => {
                setFound(null);
                go("password");
              }}
            >
              {t("Use email and password instead")}
            </button>
          )}
          <a className="small" href="#/">
            {t("About NocTower")}
          </a>
        </form>
      </div>
    </div>
  );
}

export function Setup({ onDone }: { onDone: () => Promise<void> }) {
  const [f, setF] = useState({ organization: "", name: "", email: "", password: "", confirm: "" });
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value });

  async function submit(e: FormEvent) {
    e.preventDefault();
    setErr("");
    if (f.password !== f.confirm) {
      setErr(t("The two passwords do not match."));
      return;
    }
    setBusy(true);
    try {
      const r = await post<{ csrf: string }>("/api/v1/setup", { organization: f.organization, name: f.name, email: f.email, password: f.password });
      setCSRF(r.csrf);
      await onDone();
    } catch (e2) {
      setErr(e2 instanceof ApiError ? e2.message : t("Setup failed."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth">
      <Side />
      <div className="auth-main">
        <form className="form" onSubmit={submit} noValidate>
          <div>
            <h1>{t("Set up NocTower")}</h1>
            <div className="muted">{t("Create the first administrator. This page is only available until an account exists.")}</div>
          </div>
          {err && (
            <div className="err" role="alert">
              {err}
            </div>
          )}
          <Field label={t("Organization")}>
            <input required value={f.organization} onChange={set("organization")} autoComplete="organization" />
          </Field>
          <Field label={t("Your name")}>
            <input required value={f.name} onChange={set("name")} autoComplete="name" />
          </Field>
          <Field label={t("Email")}>
            <input type="email" required value={f.email} onChange={set("email")} autoComplete="username" />
          </Field>
          <Field label={t("Password")} help={t("At least 12 characters. A passphrase works well.")}>
            <input type="password" required value={f.password} onChange={set("password")} autoComplete="new-password" />
          </Field>
          <Field label={t("Confirm password")}>
            <input type="password" required value={f.confirm} onChange={set("confirm")} autoComplete="new-password" />
          </Field>
          <button className="btn primary block" disabled={busy}>
            {busy ? t("Creating…") : t("Create administrator")}
          </button>
        </form>
      </div>
    </div>
  );
}
