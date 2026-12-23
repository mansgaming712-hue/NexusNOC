import { useState } from "react";
import { useGet } from "../lib/hooks";
import { dateTime } from "../lib/format";
import { t } from "../lib/i18n";
import { Async, Card, Empty, PageHead, Pill, Seg } from "../components/ui";
import { Table } from "../components/Table";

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
  const [kind, setKind] = useState<"" | "syslog" | "trap">("");
  const [level, setLevel] = useState<"any" | "warning" | "error">("any");
  const max = level === "error" ? 3 : level === "warning" ? 4 : -1;
  const q = useGet<DeviceEvents>(
    `/api/v1/device-events?limit=200&max_severity=${max}${kind ? `&kind=${kind}` : ""}`,
  );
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
                    "Only enrolled SNMP devices are heard. Traps must use the device's SNMP v2c community.",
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
    </>
  );
}
