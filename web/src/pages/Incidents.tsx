import { Table } from "../components/Table";
import { useMemo, useState } from "react";
import { ApiError, post } from "../lib/api";
import { useGet, useNow } from "../lib/hooks";
import { navigate } from "../lib/router";
import { useSession } from "../lib/session";
import { dateTime, duration } from "../lib/format";
import type { Incident, IncidentEvent, Monitor, User } from "../lib/types";
import { Async, Card, Empty, PageHead, Pill, Seg } from "../components/ui";
import { IncidentTickets } from "./Tickets";

type Filter = "active" | "open" | "acknowledged" | "resolved" | "all";

export function IncidentsPage() {
  const [f, setF] = useState<Filter>("active");
  const q = useGet<Incident[]>(`/api/v1/incidents?limit=500${f === "all" ? "" : `&status=${f}`}`, 8000);
  const mons = useGet<Monitor[]>("/api/v1/monitors");
  const names = useMemo(() => new Map((mons.data ?? []).map((m) => [m.id, m.name])), [mons.data]);
  const now = useNow(5000);
  return (
    <>
      <PageHead
        title="Incidents"
        sub="One incident per rule and monitor. Repeated alerts update it instead of opening new ones."
        actions={
          <Seg
            label="Status"
            value={f}
            onChange={setF}
            options={[
              { value: "active", label: "Active" },
              { value: "open", label: "Open" },
              { value: "acknowledged", label: "Acknowledged" },
              { value: "resolved", label: "Resolved" },
              { value: "all", label: "All" },
            ]}
          />
        }
      />
      <Card flush>
        <Async q={q}>
          {(list) =>
            list.length === 0 ? (
              <Empty title={f === "active" ? "No active incidents" : "No incidents"}>Incidents open when an alert rule fires and resolve on their own when it recovers.</Empty>
            ) : (
              <Table label="Incidents">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Title</th>
                    <th>Monitor</th>
                    <th>Opened</th>
                    <th className="num">Duration</th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((i) => (
                    <tr key={i.id} className="click" onClick={() => navigate(`/incidents/${i.id}`)}>
                      <td>
                        <Pill status={i.severity} />
                      </td>
                      <td>
                        <Pill status={i.status} />
                      </td>
                      <td className="name">
                        <a href={`#/incidents/${i.id}`} onClick={(e) => e.stopPropagation()} style={{ color: "var(--text)" }}>
                          {i.title}
                        </a>
                      </td>
                      <td>{i.monitor_id ? (names.get(i.monitor_id) ?? `#${i.monitor_id}`) : "—"}</td>
                      <td className="nowrap faint">{dateTime(i.opened_at)}</td>
                      <td className="num">{duration(i.opened_at, i.resolved_at || now)}</td>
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

export function IncidentDetail({ id }: { id: number }) {
  const s = useSession();
  const q = useGet<{ incident: Incident; events: IncidentEvent[] }>(`/api/v1/incidents/${id}`, 5000);
  const users = useGet<User[]>(s.can("users:manage") ? "/api/v1/users" : null);
  const [note, setNote] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const now = useNow(5000);
  const write = s.can("incidents:write");

  async function act(path: string, body?: unknown) {
    setErr("");
    setBusy(true);
    try {
      await post(`/api/v1/incidents/${id}/${path}`, body ?? {});
      q.reload();
    } catch (e) {
      setErr((e as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Async q={q} rows={6}>
      {({ incident: i, events }) => (
        <>
          <PageHead
            title={i.title}
            sub={
              <span className="row">
                <Pill status={i.severity} />
                <Pill status={i.status} />
                <span className="faint">
                  opened {dateTime(i.opened_at)} · {i.resolved_at ? `lasted ${duration(i.opened_at, i.resolved_at)}` : `open for ${duration(i.opened_at, now)}`}
                </span>
                {i.snmp_device_id && <a href={"#/snmp/"+i.snmp_device_id}>View SNMP device</a>}
                {i.monitor_id && <a href={`#/monitors/${i.monitor_id}`}>View monitor</a>}
              </span>
            }
            actions={
              write &&
              i.status !== "resolved" && (
                <>
                  {i.status === "open" && (
                    <button className="btn" disabled={busy} onClick={() => act("ack")}>
                      Acknowledge
                    </button>
                  )}
                  <button className="btn" disabled={busy} onClick={() => act("assign", { user_id: s.me.user.id })}>
                    Assign to me
                  </button>
                  <button className="btn primary" disabled={busy} onClick={() => act("resolve")}>
                    Resolve
                  </button>
                </>
              )
            }
          />
          {err && (
            <div className="err" role="alert" style={{ marginBottom: 12 }}>
              {err}
            </div>
          )}
          <div className="grid main-side">
            <Card title="Timeline">
              {events.length === 0 ? (
                <div className="faint">No events.</div>
              ) : (
                <ol className="timeline">
                  {[...events].reverse().map((e) => (
                    <li key={e.id}>
                      <div className="row">
                        <b>{e.kind.replace(/_/g, " ")}</b>
                        <span className="faint small">
                          {dateTime(e.ts)} · {e.actor || "system"}
                        </span>
                      </div>
                      {e.message && <div className="muted">{e.message}</div>}
                    </li>
                  ))}
                </ol>
              )}
              {write && (
                <form
                  className="row"
                  style={{ marginTop: 8 }}
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (!note.trim()) return;
                    void act("note", { message: note.trim() }).then(() => setNote(""));
                  }}
                >
                  <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Add a note for the timeline" aria-label="Note" style={{ flex: 1 }} maxLength={2000} />
                  <button className="btn" disabled={busy || !note.trim()}>
                    Add note
                  </button>
                </form>
              )}
            </Card>
            <div className="stack">
              <Card title="Details">
                <Table label="Incident timeline">
                  <tbody>
                    <tr>
                      <td className="faint">Last value</td>
                      <td className="mono">{i.last_value ?? "—"}</td>
                    </tr>
                    <tr>
                      <td className="faint">Acknowledged</td>
                      <td>{i.acked_at ? dateTime(i.acked_at) : "—"}</td>
                    </tr>
                    <tr>
                      <td className="faint">Assigned to</td>
                      <td>{i.assigned_to ? (users.data?.find((u) => u.id === i.assigned_to)?.name ?? (i.assigned_to === s.me.user.id ? s.me.user.name : `user #${i.assigned_to}`)) : "—"}</td>
                    </tr>
                    <tr>
                      <td className="faint">Resolved</td>
                      <td>{i.resolved_at ? dateTime(i.resolved_at) : "—"}</td>
                    </tr>
                    <tr>
                      <td className="faint">Fingerprint</td>
                      <td className="mono">{i.fingerprint}</td>
                    </tr>
                  </tbody>
                </Table>
              </Card>
              <IncidentTickets incidentId={i.id} resolved={i.status === "resolved"} />
              {write && users.data && i.status !== "resolved" && (
                <Card title="Assign">
                  <select
                    aria-label="Assign to"
                    value={i.assigned_to || ""}
                    onChange={(e) => e.target.value && void act("assign", { user_id: Number(e.target.value) })}
                  >
                    <option value="">Choose a person</option>
                    {users.data
                      .filter((u) => !u.disabled)
                      .map((u) => (
                        <option key={u.id} value={u.id}>
                          {u.name} ({u.email})
                        </option>
                      ))}
                  </select>
                </Card>
              )}
            </div>
          </div>
        </>
      )}
    </Async>
  );
}
