import { useState } from "react";
import { ApiError, post } from "../lib/api";
import { useGet } from "../lib/hooks";
import { t } from "../lib/i18n";
import { ago } from "../lib/format";
import { useSession } from "../lib/session";
import type { MSPCustomer, MSPOverview, Tenant } from "../lib/types";
import { Async, Card, Empty, ErrorState, Field, PageHead, Pill } from "../components/ui";
import { Table } from "../components/Table";
import { enterTenant } from "../components/TenantSwitch";

function errText(e: unknown) {
  return e instanceof ApiError ? e.message : String(e);
}

/** Opens a customer tenant in this session, optionally at one of its pages. */
function OpenButton({ id, to, label }: { id: number; to?: string; label: string }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  return (
    <>
      <button
        className="btn sm"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          setErr("");
          try {
            await enterTenant(id, to);
          } catch (e) {
            setErr(errText(e));
            setBusy(false);
          }
        }}
      >
        {label}
      </button>
      {err && (
        <div className="err small" role="alert">
          {err}
        </div>
      )}
    </>
  );
}

function Totals({ ov }: { ov: MSPOverview }) {
  const x = ov.totals;
  return (
    <div className="kpis" role="list">
      <div className="kpi" role="listitem">
        <div className="label">{t("Customers")}</div>
        <div className="value">{ov.customers}</div>
        <div className="hint">{t("{n} need attention", { n: ov.attention.length })}</div>
      </div>
      <div className={"kpi" + (x.monitors.down ? " down" : "")} role="listitem">
        <div className="label">{t("Monitors down")}</div>
        <div className="value">{x.monitors.down}</div>
        <div className="hint">{t("{up} up of {total}", { up: x.monitors.up, total: x.monitors.total })}</div>
      </div>
      <div className={"kpi" + (x.devices.failed ? " warn" : "")} role="listitem">
        <div className="label">{t("SNMP devices failing")}</div>
        <div className="value">{x.devices.failed}</div>
        <div className="hint">{t("{up} up of {total}", { up: x.devices.available, total: x.devices.total })}</div>
      </div>
      <div className={"kpi" + (x.incidents.critical ? " down" : x.incidents.open ? " warn" : "")} role="listitem">
        <div className="label">{t("Open incidents")}</div>
        <div className="value">{x.incidents.open}</div>
        <div className="hint">{t("{n} critical", { n: x.incidents.critical })}</div>
      </div>
    </div>
  );
}

function CustomerTable({ list }: { list: MSPCustomer[] }) {
  if (list.length === 0)
    return <Empty title={t("No customers yet")}>{t("Create a customer tenant to start monitoring for a client.")}</Empty>;
  return (
    <Table label={t("Customers")}>
      <thead>
        <tr>
          <th>{t("Customer")}</th>
          <th>{t("Monitors")}</th>
          <th>{t("SNMP devices")}</th>
          <th>{t("Open incidents")}</th>
          <th>{t("Agents")}</th>
          <th>
            <span className="sr-only">{t("Actions")}</span>
          </th>
        </tr>
      </thead>
      <tbody>
        {list.map((c) => {
          const m = c.rollup.monitors;
          const d = c.rollup.devices;
          const i = c.rollup.incidents;
          return (
            <tr key={c.id}>
              <td className="name">
                {c.name}
                <div className="mono small faint">{c.slug}</div>
              </td>
              <td className="nowrap">
                {m.down > 0 ? <Pill status="down">{t("{n} down", { n: m.down })}</Pill> : <Pill status={m.total ? "up" : "pending"}>{t("{n} up", { n: m.up })}</Pill>}
                <div className="small faint">{t("{n} total", { n: m.total })}</div>
              </td>
              <td className="nowrap">
                {d.failed > 0 ? <Pill status="down">{t("{n} failing", { n: d.failed })}</Pill> : <span className="faint">{t("{n} total", { n: d.total })}</span>}
              </td>
              <td className="nowrap">
                {i.open > 0 ? <Pill status={i.critical ? "critical" : "warning"}>{i.open}</Pill> : <span className="faint">0</span>}
              </td>
              <td>{c.rollup.agents}</td>
              <td className="nowrap">
                <OpenButton id={c.id} label={t("Open tenant")} />
              </td>
            </tr>
          );
        })}
      </tbody>
    </Table>
  );
}

function NewCustomer({ onCreated }: { onCreated: () => void }) {
  const [name, setName] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <form
      className="form"
      onSubmit={async (e) => {
        e.preventDefault();
        setErr("");
        setBusy(true);
        try {
          await post<Tenant>("/api/v1/msp/customers", { name: name.trim() });
          setName("");
          onCreated();
        } catch (e2) {
          setErr(errText(e2));
        } finally {
          setBusy(false);
        }
      }}
    >
      {err && (
        <div className="err" role="alert">
          {err}
        </div>
      )}
      <Field label={t("Customer name")} help={t("The customer gets its own isolated tenant. Open it to add monitors and its own users.")}>
        <input required maxLength={120} value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <button className="btn primary" disabled={busy || !name.trim()}>
        {t("Create customer")}
      </button>
    </form>
  );
}

/** The MSP's customer list with roll-up health, open incidents across customers, and customer creation. */
export function MSPPage() {
  const s = useSession();
  // Opened by address without MSP rights (the nav hides it): explain instead of showing a failed load.
  if (!s.can("msp:read"))
    return (
      <>
        <PageHead title={t("Customers")} sub={t("Customer tenants you manage. Every count covers your own customers only.")} />
        <Empty title={t("Customers are for MSP staff")}>{t("Only an MSP admin or MSP operator of a managed service provider tenant can see its customers.")}</Empty>
      </>
    );
  return <MSPWorkspace />;
}

function MSPWorkspace() {
  const s = useSession();
  const customers = useGet<MSPCustomer[]>("/api/v1/msp/customers", 30000);
  const overview = useGet<MSPOverview>("/api/v1/msp/overview?limit=25", 30000);
  const reload = () => {
    customers.reload();
    overview.reload();
  };
  const head = <PageHead title={t("Customers")} sub={t("Customer tenants you manage. Every count covers your own customers only.")} />;
  const e = customers.error ?? overview.error;
  if (e?.code === "mfa_enrollment_required")
    return (
      <>
        {head}
        <Empty title={t("Turn on two-factor authentication")} action={<a className="btn primary" href="#/account">{t("Go to your account")}</a>}>
          {t("MSP staff must use two-factor authentication before they can see or open customer tenants.")}
        </Empty>
      </>
    );
  if (e?.code === "not_msp")
    return (
      <>
        {head}
        <Empty title={t("This tenant is not an MSP")}>{t("Switch back to your own tenant to manage customers.")}</Empty>
      </>
    );
  if (e && !customers.data) return <>{head}<ErrorState error={e} retry={reload} /></>;
  return (
    <>
      {head}
      <Async q={overview}>{(ov) => <Totals ov={ov} />}</Async>
      <div className="grid main-side">
        <Card title={t("Customers")} flush>
          <Async q={customers}>{(list) => <CustomerTable list={list} />}</Async>
        </Card>
        {s.can("msp:manage") && (
          <Card title={t("Add a customer")}>
            <NewCustomer onCreated={reload} />
          </Card>
        )}
      </div>
      <Card title={t("Open incidents across customers")} flush>
        <Async q={overview}>
          {(ov) =>
            ov.incidents.length === 0 ? (
              <Empty title={t("No open incidents")}>{t("None of your customers has an unresolved incident.")}</Empty>
            ) : (
              <Table label={t("Open incidents across customers")}>
                <thead>
                  <tr>
                    <th>{t("Customer")}</th>
                    <th>{t("Incident")}</th>
                    <th>{t("Severity")}</th>
                    <th>{t("Opened")}</th>
                    <th>
                      <span className="sr-only">{t("Actions")}</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {ov.incidents.map((i) => (
                    <tr key={i.id}>
                      <td className="nowrap">{i.tenant_name}</td>
                      <td className="name">{i.title}</td>
                      <td>
                        <Pill status={i.severity} />
                      </td>
                      <td className="nowrap faint">{ago(i.opened_at)}</td>
                      <td className="nowrap">
                        <OpenButton id={i.tenant_id} to={"/incidents/" + i.id} label={t("Open in tenant")} />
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
