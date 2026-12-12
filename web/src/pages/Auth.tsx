import { useState, type FormEvent } from "react";
import { ApiError, post, setCSRF } from "../lib/api";
import { Wordmark } from "../components/Brand";
import { Field } from "../components/ui";
import { LangSwitch } from "../components/LangSwitch";
import { t } from "../lib/i18n";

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

export function Login({ onDone, mfaPending, demo }: { onDone: () => Promise<void>; mfaPending: boolean; demo: boolean }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [step, setStep] = useState<"password" | "mfa">(mfaPending ? "mfa" : "password");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setErr("");
    setBusy(true);
    try {
      if (step === "password") {
        const r = await post<{ csrf: string; mfa_required: boolean }>("/api/v1/auth/login", { email, password });
        setCSRF(r.csrf);
        setPassword("");
        if (r.mfa_required) {
          setStep("mfa");
          return;
        }
      } else {
        await post("/api/v1/auth/mfa", { code: code.trim() });
      }
      await onDone();
    } catch (e2) {
      setErr(e2 instanceof ApiError ? e2.message : t("Sign-in failed."));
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
            <h1>{step === "password" ? t("Sign in") : t("Two-factor check")}</h1>
            <div className="muted">{step === "password" ? t("Use your NexusNOC account.") : t("Enter the 6-digit code from your authenticator app, or a recovery code.")}</div>
          </div>
          {demo && step === "password" && (
            <div className="note">
              <b>{t("Demo mode.")}</b> {t("Sign in as")} <span className="mono">demo@nexusnoc.local</span>. {t("The password is printed in the server log when the demo starts, or set with NEXUSNOC_DEMO_PASSWORD.")}
            </div>
          )}
          {err && (
            <div className="err" role="alert">
              {err}
            </div>
          )}
          {step === "password" ? (
            <>
              <Field label={t("Email")}>
                <input type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
              </Field>
              <Field label={t("Password")}>
                <input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
              </Field>
            </>
          ) : (
            <Field label={t("Code")}>
              <input inputMode="text" autoComplete="one-time-code" required value={code} onChange={(e) => setCode(e.target.value)} placeholder="123456" />
            </Field>
          )}
          <button className="btn primary block" disabled={busy}>
            {busy ? t("Checking…") : step === "password" ? t("Sign in") : t("Verify")}
          </button>
          <a className="small" href="#/">
            {t("About NexusNOC")}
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
            <h1>{t("Set up NexusNOC")}</h1>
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
