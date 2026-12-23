import { useState, type FormEvent } from "react";
import { ApiError, del, post, put } from "../lib/api";
import { useGet } from "../lib/hooks";
import { useSession } from "../lib/session";
import { dateTime } from "../lib/format";
import type { Channel, EscalationPolicy, OnCallSchedule } from "../lib/types";
import { Async, Card, Empty, Field, Modal, PageHead, Pill } from "../components/ui";
import { Table } from "../components/Table";
import { Icon } from "../components/Icons";

export function EscalationsPage() {
  const s = useSession();
  const write = s.can("alerts:write");
  const schedQ = useGet<OnCallSchedule[]>("/api/v1/oncall/schedules");
  const polQ = useGet<EscalationPolicy[]>("/api/v1/escalations");
  const chanQ = useGet<Channel[]>("/api/v1/channels");
  const chans = chanQ.data ?? [];
  const scheds = schedQ.data ?? [];

  const [schedModal, setSchedModal] = useState<OnCallSchedule | "new" | null>(null);
  const [polModal, setPolModal] = useState<EscalationPolicy | "new" | null>(null);
  const [ovSched, setOvSched] = useState<OnCallSchedule | null>(null);

  return (
    <>
      <PageHead
        title="Escalations & on-call"
        sub="Optional rotations, overrides, and delayed escalation steps for unacknowledged incidents."
        actions={
          write && (
            <div className="row">
              <button className="btn" onClick={() => setSchedModal("new")}>
                <Icon name="plus" /> New schedule
              </button>
              <button className="btn primary" onClick={() => setPolModal("new")}>
                <Icon name="plus" /> New policy
              </button>
            </div>
          )
        }
      />

      <Card title="On-call schedules" flush>
        <Async q={schedQ}>
          {(list) =>
            list.length === 0 ? (
              <Empty title="No on-call schedules">Create a rotation to route escalations to whoever is currently on call.</Empty>
            ) : (
              <Table label="On-call schedules">
                <thead>
                  <tr>
                    <th>Schedule</th>
                    <th>Rotation</th>
                    <th>Members</th>
                    <th>Currently on call</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {list.map((sc) => (
                    <tr key={sc.id}>
                      <td className="name">{sc.name}</td>
                      <td className="small">
                        {sc.rotation_kind} ({sc.rotation_hours}h) · {sc.timezone}
                      </td>
                      <td>{sc.members.length}</td>
                      <td>
                        {sc.current_oncall ? (
                          <span className="row">
                            <span>{sc.current_oncall.label}</span>
                            {sc.current_oncall.override && <Pill status="degraded">Override</Pill>}
                          </span>
                        ) : (
                          <span className="faint">Unassigned</span>
                        )}
                      </td>
                      <td className="nowrap">
                        {write && (
                          <div className="row">
                            <button className="btn sm ghost" onClick={() => setOvSched(sc)}>
                              Override
                            </button>
                            <button className="btn sm ghost" onClick={() => setSchedModal(sc)}>
                              Edit
                            </button>
                            <button
                              className="btn sm danger"
                              onClick={async () => {
                                await del(`/api/v1/oncall/schedules/${sc.id}`);
                                schedQ.reload();
                              }}
                            >
                              Delete
                            </button>
                          </div>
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

      <Card title="Escalation policies" flush>
        <Async q={polQ}>
          {(list) =>
            list.length === 0 ? (
              <Empty title="No escalation policies">Attach an escalation policy to any alert rule to notify the next step if an incident stays open.</Empty>
            ) : (
              <Table label="Escalation policies">
                <thead>
                  <tr>
                    <th>Policy</th>
                    <th>Steps</th>
                    <th>Repeats</th>
                    <th>Status</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {list.map((p) => (
                    <tr key={p.id}>
                      <td className="name">{p.name}</td>
                      <td className="small">
                        {p.steps.map((st, idx) => `${idx + 1}. +${st.delay_min}m → ${st.target_kind} #${st.target_id}`).join(" · ")}
                      </td>
                      <td>{p.repeat_count}</td>
                      <td>{p.enabled ? <Pill status="up">Enabled</Pill> : <Pill status="paused">Disabled</Pill>}</td>
                      <td className="nowrap">
                        {write && (
                          <div className="row">
                            <button className="btn sm ghost" onClick={() => setPolModal(p)}>
                              Edit
                            </button>
                            <button
                              className="btn sm danger"
                              onClick={async () => {
                                await del(`/api/v1/escalations/${p.id}`);
                                polQ.reload();
                              }}
                            >
                              Delete
                            </button>
                          </div>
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

      {schedModal && (
        <ScheduleModal
          schedule={schedModal === "new" ? undefined : schedModal}
          channels={chans}
          onClose={() => setSchedModal(null)}
          onSaved={() => {
            setSchedModal(null);
            schedQ.reload();
          }}
        />
      )}
      {ovSched && (
        <OverrideModal
          schedule={ovSched}
          channels={chans}
          onClose={() => setOvSched(null)}
          onSaved={() => {
            setOvSched(null);
            schedQ.reload();
          }}
        />
      )}
      {polModal && (
        <PolicyModal
          policy={polModal === "new" ? undefined : polModal}
          channels={chans}
          schedules={scheds}
          onClose={() => setPolModal(null)}
          onSaved={() => {
            setPolModal(null);
            polQ.reload();
          }}
        />
      )}
    </>
  );
}

function ScheduleModal({ schedule, channels, onClose, onSaved }: { schedule?: OnCallSchedule; channels: Channel[]; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(schedule?.name ?? "");
  const [timezone, setTimezone] = useState(schedule?.timezone ?? "UTC");
  const [kind, setKind] = useState(schedule?.rotation_kind ?? "weekly");
  const [hours, setHours] = useState(String(schedule?.rotation_hours ?? 168));
  const [label, setLabel] = useState(schedule?.members[0]?.label ?? "");
  const [channelId, setChannelId] = useState(schedule?.members[0]?.channel_id ? String(schedule.members[0].channel_id) : "");
  const [contact, setContact] = useState("");
  const [err, setErr] = useState("");

  async function save(e: FormEvent) {
    e.preventDefault();
    setErr("");
    const body = {
      name,
      timezone,
      rotation_kind: kind,
      rotation_hours: Number(hours),
      members: label || channelId || contact ? [{ label, channel_id: channelId ? Number(channelId) : null, contact }] : [],
    };
    try {
      if (schedule) await put(`/api/v1/oncall/schedules/${schedule.id}`, body);
      else await post("/api/v1/oncall/schedules", body);
      onSaved();
    } catch (e2) {
      setErr((e2 as ApiError).message);
    }
  }

  return (
    <Modal
      title={schedule ? "Edit on-call schedule" : "New on-call schedule"}
      onClose={onClose}
      footer={
        <>
          <button className="btn ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" form="sched-form">
            Save schedule
          </button>
        </>
      }
    >
      <form id="sched-form" className="form two" onSubmit={save}>
        {err && <div className="err field full">{err}</div>}
        <Field label="Name" full>
          <input required value={name} onChange={(e) => setName(e.target.value)} placeholder="Primary NOC" />
        </Field>
        <Field label="Timezone">
          <input value={timezone} onChange={(e) => setTimezone(e.target.value)} placeholder="UTC" />
        </Field>
        <Field label="Rotation">
          <select value={kind} onChange={(e) => { setKind(e.target.value); if (e.target.value === "daily") setHours("24"); if (e.target.value === "weekly") setHours("168"); }}>
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
            <option value="custom">Custom</option>
          </select>
        </Field>
        <Field label="Hours per shift">
          <input type="number" min={1} max={8760} value={hours} onChange={(e) => setHours(e.target.value)} />
        </Field>
        <Field label="Member label">
          <input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="On-call engineer" />
        </Field>
        <Field label="Notify channel">
          <select value={channelId} onChange={(e) => setChannelId(e.target.value)}>
            <option value="">None (event only)</option>
            {channels.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Private contact (write-only, encrypted)" full>
          <input value={contact} onChange={(e) => setContact(e.target.value)} placeholder="Optional phone/email sealed with AES-256-GCM" />
        </Field>
      </form>
    </Modal>
  );
}

function OverrideModal({ schedule, channels, onClose, onSaved }: { schedule: OnCallSchedule; channels: Channel[]; onClose: () => void; onSaved: () => void }) {
  const now = new Date();
  const later = new Date(now.getTime() + 24 * 3600 * 1000);
  const toLocal = (d: Date) => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  const [label, setLabel] = useState("");
  const [channelId, setChannelId] = useState("");
  const [start, setStart] = useState(toLocal(now));
  const [end, setEnd] = useState(toLocal(later));
  const [note, setNote] = useState("");
  const [err, setErr] = useState("");

  async function save(e: FormEvent) {
    e.preventDefault();
    setErr("");
    try {
      await post(`/api/v1/oncall/schedules/${schedule.id}/overrides`, {
        label,
        channel_id: channelId ? Number(channelId) : null,
        start_ms: new Date(start).getTime(),
        end_ms: new Date(end).getTime(),
        note,
      });
      onSaved();
    } catch (e2) {
      setErr((e2 as ApiError).message);
    }
  }

  return (
    <Modal
      title={`Override: ${schedule.name}`}
      onClose={onClose}
      footer={
        <>
          <button className="btn ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" form="ov-form">
            Add override
          </button>
        </>
      }
    >
      <form id="ov-form" className="form two" onSubmit={save}>
        {err && <div className="err field full">{err}</div>}
        <Field label="Responder" full>
          <input required value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Backup engineer" />
        </Field>
        <Field label="Starts">
          <input type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} />
        </Field>
        <Field label="Ends">
          <input type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} />
        </Field>
        <Field label="Channel">
          <select value={channelId} onChange={(e) => setChannelId(e.target.value)}>
            <option value="">None</option>
            {channels.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Note">
          <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Shift swap" />
        </Field>
      </form>
      <p className="small faint">Overrides supersede the rotation between {dateTime(new Date(start).getTime())} and {dateTime(new Date(end).getTime())}.</p>
    </Modal>
  );
}

function PolicyModal({ policy, channels, schedules, onClose, onSaved }: { policy?: EscalationPolicy; channels: Channel[]; schedules: OnCallSchedule[]; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(policy?.name ?? "");
  const [repeat, setRepeat] = useState(String(policy?.repeat_count ?? 0));
  const [delay, setDelay] = useState(String(policy?.steps[0]?.delay_min ?? 5));
  const [targetKind, setTargetKind] = useState<"channel" | "schedule" | "user">(policy?.steps[0]?.target_kind ?? "channel");
  const [targetId, setTargetId] = useState(policy?.steps[0]?.target_id ? String(policy.steps[0].target_id) : "");
  const [enabled, setEnabled] = useState(policy?.enabled ?? true);
  const [err, setErr] = useState("");

  async function save(e: FormEvent) {
    e.preventDefault();
    setErr("");
    const body = {
      name,
      repeat_count: Number(repeat),
      enabled,
      steps: [{ delay_min: Number(delay), target_kind: targetKind, target_id: Number(targetId) }],
    };
    try {
      if (policy) await put(`/api/v1/escalations/${policy.id}`, body);
      else await post("/api/v1/escalations", body);
      onSaved();
    } catch (e2) {
      setErr((e2 as ApiError).message);
    }
  }

  return (
    <Modal
      title={policy ? "Edit escalation policy" : "New escalation policy"}
      onClose={onClose}
      footer={
        <>
          <button className="btn ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" form="pol-form">
            Save policy
          </button>
        </>
      }
    >
      <form id="pol-form" className="form two" onSubmit={save}>
        {err && <div className="err field full">{err}</div>}
        <Field label="Name" full>
          <input required value={name} onChange={(e) => setName(e.target.value)} placeholder="Critical escalation" />
        </Field>
        <Field label="Delay (minutes)">
          <input type="number" min={1} max={1440} value={delay} onChange={(e) => setDelay(e.target.value)} />
        </Field>
        <Field label="Repeat count">
          <input type="number" min={0} max={5} value={repeat} onChange={(e) => setRepeat(e.target.value)} />
        </Field>
        <Field label="Target type">
          <select value={targetKind} onChange={(e) => { setTargetKind(e.target.value as "channel" | "schedule" | "user"); setTargetId(""); }}>
            <option value="channel">Notification channel</option>
            <option value="schedule">On-call schedule</option>
            <option value="user">User ID</option>
          </select>
        </Field>
        <Field label="Target">
          {targetKind === "channel" ? (
            <select required value={targetId} onChange={(e) => setTargetId(e.target.value)}>
              <option value="">Choose channel</option>
              {channels.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </select>
          ) : targetKind === "schedule" ? (
            <select required value={targetId} onChange={(e) => setTargetId(e.target.value)}>
              <option value="">Choose schedule</option>
              {schedules.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </select>
          ) : (
            <input required type="number" min={1} value={targetId} onChange={(e) => setTargetId(e.target.value)} placeholder="User ID" />
          )}
        </Field>
        <label className="check field">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Enabled
        </label>
      </form>
    </Modal>
  );
}
