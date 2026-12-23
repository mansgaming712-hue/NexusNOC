import { useState, type FormEvent } from "react";
import { ApiError, del, post } from "../lib/api";
import { useGet } from "../lib/hooks";
import { useSession } from "../lib/session";
import { dateTime } from "../lib/format";
import { t } from "../lib/i18n";
import { Async, Card, Empty, Field, Modal, PageHead, Pill, Seg } from "../components/ui";
import { Table } from "../components/Table";

interface DevlogRule {
  id: number;
  name: string;
  kind: "any" | "syslog" | "trap";
  max_severity: number;
  host_pattern: string;
  message_regex: string;
  alert_severity: string;
  cooldown_s: number;
  enabled: boolean;
}

interface Varbind {
  oid: string;
  type: string;
  value: string;
}

interface DeviceEvent {
  id: number;
  device_id: number;
  device_name: string;
  ts_ms: number;
  kind: "syslog" | "trap";
  severity: number;
  facility: number;
  source: string;
  message: string;
  detail: Varbind[];
}

interface DeviceEvents {
  events: DeviceEvent[];
  listening: { syslog: boolean; trap: boolean };
}

const SEVERITY = [
  "Emergency",
  "Alert",
  "Critical",
  "Error",
  "Warning",
  "Notice",
  "Info",
  "Debug",
];

function severityStatus(s: number): string {
  if (s <= 3) return "down";
  if (s === 4) return "degraded";
  return "up";
}

export function DeviceLogsPage() {
  const s = useSession();
  const write = s.can("alerts:write");
  const [kind, setKind] = useState<"" | "syslog" | "trap">("");
  const [level, setLevel] = useState<"any" | "warning" | "error">("any");
  const [showRule, setShowRule] = useState(false);
  const [rName, setRName] = useState("");
  const [rKind, setRKind] = useState<"any" | "syslog" | "trap">("any");
  const [rMaxSev, setRMaxSev] = useState("4");
  const [rHost, setRHost] = useState("");
  const [rRegex, setRRegex] = useState("");
  const [rAlertSev, setRAlertSev] = useState("warning");
  const [rErr, setRErr] = useState("");
  const max = level === "error" ? 3 : level === "warning" ? 4 : -1;
  const q = useGet<DeviceEvents>(
    `/api/v1/device-events?limit=200&max_severity=${max}${kind ? `&kind=${kind}` : ""}`,
  );
  const rulesQ = useGet<DevlogRule[]>("/api/v1/devlog-rules");

  async function saveRule(e: FormEvent) {
    e.preventDefault();
    setRErr("");
    try {
      await post("/api/v1/devlog-rules", {
        name: rName,
        kind: rKind,
        max_severity: Number(rMaxSev),
        host_pattern: rHost,
        message_regex: rRegex,
        alert_severity: rAlertSev,
        cooldown_s: 300,
      });
      setShowRule(false);
      setRName("");
      setRHost("");
      setRRegex("");
      rulesQ.reload();
    } catch (e2) {
      setRErr((e2 as ApiError).message);
    }
  }
  return (
    <>
      <PageHead
        title={t("Logs and traps")}
        sub={t(
          "Syslog messages and SNMP traps from your enrolled SNMP devices.",
        )}
      />
      <div
        className="row"
        style={{ marginBottom: 12, gap: 12, flexWrap: "wrap" }}
      >
        <Seg
          label={t("Type")}
          value={kind}
          onChange={setKind}
          options={[
            { value: "", label: t("All") },
            { value: "syslog", label: "Syslog" },
            { value: "trap", label: t("Traps") },
          ]}
        />
        <Seg
          label={t("Severity")}
          value={level}
          onChange={setLevel}
          options={[
            { value: "any", label: t("Any severity") },
            { value: "warning", label: t("Warning and worse") },
            { value: "error", label: t("Error and worse") },
          ]}
        />
      </div>
      <Async q={q}>
        {(d) => (
          <>
            {!d.listening.syslog && !d.listening.trap && (
              <p className="faint" style={{ marginBottom: 12 }}>
                {t(
                  "The syslog and trap listeners are off. An administrator turns them on with NOCTOWER_SYSLOG_ADDR and NOCTOWER_TRAP_ADDR.",
                )}
              </p>
            )}
            <Card flush>
              {d.events.length === 0 ? (
                <Empty title={t("No messages yet")}>
                  {t(
                    "Only enrolled SNMP devices are heard. Traps accept SNMPv2c communities and SNMPv3 authPriv credentials.",
                  )}
                </Empty>
              ) : (
                <Table label={t("Logs and traps")}>
                  <thead>
                    <tr>
                      <th>{t("When")}</th>
                      <th>{t("Device")}</th>
                      <th>{t("Type")}</th>
                      <th>{t("Severity")}</th>
                      <th>{t("Message")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.events.map((e) => (
                      <tr key={e.id}>
                        <td className="nowrap faint">{dateTime(e.ts_ms)}</td>
                        <td>
                          <a href={`#/snmp/${e.device_id}`}>{e.device_name}</a>
                          <div className="mono small faint">{e.source}</div>
                        </td>
                        <td>{e.kind === "trap" ? t("Trap") : "Syslog"}</td>
                        <td>
                          <Pill status={severityStatus(e.severity)}>
                            {t(SEVERITY[e.severity] ?? "Notice")}
                          </Pill>
                        </td>
                        <td
                          className="mono small"
                          style={{ wordBreak: "break-word" }}
                        >
                          {e.message}
                          {e.detail.length > 0 && (
                            <details>
                              <summary className="faint">
                                {t("{n} variables", { n: e.detail.length })}
                              </summary>
                              {e.detail.map((v, i) => (
                                <div key={i}>
                                  {v.oid} = {v.value}
                                </div>
                              ))}
                            </details>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )}
            </Card>
          </>
        )}
      </Async>
      <Card
        title="Syslog & trap alert rules"
        flush
        right={
          write && (
            <button className="btn sm primary" onClick={() => setShowRule(true)}>
              New rule
            </button>
          )
        }
      >
        <Async q={rulesQ}>
          {(rules) =>
            rules.length === 0 ? (
              <Empty title="No syslog or trap alert rules">
                Create a rule to turn matching syslog messages or SNMP traps into correlated incidents.
              </Empty>
            ) : (
              <Table label="Syslog and trap alert rules">
                <thead>
                  <tr>
                    <th>Rule</th>
                    <th>Type</th>
                    <th>Max severity</th>
                    <th>Host / Regex</th>
                    <th>Alert severity</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {rules.map((r) => (
                    <tr key={r.id}>
                      <td className="name">{r.name}</td>
                      <td>{r.kind}</td>
                      <td>{SEVERITY[r.max_severity] ?? r.max_severity}</td>
                      <td className="mono small">
                        {r.host_pattern || "*"} {r.message_regex ? `· /${r.message_regex}/` : ""}
                      </td>
                      <td>
                        <Pill status={r.alert_severity === "critical" ? "down" : r.alert_severity === "warning" ? "degraded" : "up"}>
                          {r.alert_severity}
                        </Pill>
                      </td>
                      <td>
                        {write && (
                          <button
                            className="btn sm danger"
                            onClick={async () => {
                              await del(`/api/v1/devlog-rules/${r.id}`);
                              rulesQ.reload();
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
      {showRule && (
        <Modal
          title="New syslog / trap alert rule"
          onClose={() => setShowRule(false)}
          footer={
            <>
              <button className="btn ghost" onClick={() => setShowRule(false)}>
                Cancel
              </button>
              <button className="btn primary" form="dlr-form">
                Save rule
              </button>
            </>
          }
        >
          <form id="dlr-form" className="form two" onSubmit={saveRule}>
            {rErr && <div className="err field full">{rErr}</div>}
            <Field label="Name" full>
              <input required value={rName} onChange={(e) => setRName(e.target.value)} placeholder="BGP neighbor down" />
            </Field>
            <Field label="Type">
              <select value={rKind} onChange={(e) => setRKind(e.target.value as "any" | "syslog" | "trap")}>
                <option value="any">Any</option>
                <option value="syslog">Syslog</option>
                <option value="trap">Trap</option>
              </select>
            </Field>
            <Field label="Max severity">
              <select value={rMaxSev} onChange={(e) => setRMaxSev(e.target.value)}>
                {SEVERITY.map((lbl, i) => (
                  <option key={i} value={i}>
                    {i} - {lbl}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Host contains">
              <input value={rHost} onChange={(e) => setRHost(e.target.value)} placeholder="core" />
            </Field>
            <Field label="Message regex">
              <input value={rRegex} onChange={(e) => setRRegex(e.target.value)} placeholder="BGP.*down" />
            </Field>
            <Field label="Alert severity">
              <select value={rAlertSev} onChange={(e) => setRAlertSev(e.target.value)}>
                <option value="critical">Critical</option>
                <option value="warning">Warning</option>
                <option value="info">Info</option>
              </select>
            </Field>
          </form>
        </Modal>
      )}
    </>
  );
}
