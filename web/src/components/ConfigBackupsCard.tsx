import { useState, type FormEvent } from "react";
import { ApiError, get, post } from "../lib/api";
import { useGet } from "../lib/hooks";
import { useSession } from "../lib/session";
import { dateTime } from "../lib/format";
import { Card, Empty, Field, Modal, Pill } from "./ui";
import { Table } from "./Table";

interface BackupTarget {
  id: number;
  device_id: number;
  ssh_port: number;
  command: string;
  interval_hours: number;
  host_key_fp: string;
  alert_on_change: boolean;
  last_status: string;
  last_error: string;
  last_run_ms: number;
}

interface BackupSnapshot {
  id: number;
  sha256: string;
  size_bytes: number;
  changed: boolean;
  captured_ms: number;
}

interface BackupDetail {
  target: BackupTarget;
  versions: BackupSnapshot[];
}

export function ConfigBackupsCard({ deviceId }: { deviceId: number }) {
  const manage = useSession().can("snmp:manage");
  const listQ = useGet<BackupTarget[]>("/api/v1/config-backups");
  const target = (listQ.data ?? []).find((t) => t.device_id === deviceId);
  const detailQ = useGet<BackupDetail>(target ? `/api/v1/config-backups/${target.id}` : null);

  const [setupOpen, setSetupOpen] = useState(false);
  const [port, setPort] = useState("22");
  const [cmd, setCmd] = useState("show running-config");
  const [user, setUser] = useState("");
  const [pass, setPass] = useState("");
  const [err, setErr] = useState("");
  const [viewText, setViewText] = useState<{ title: string; body: string } | null>(null);
  const [pullMsg, setPullMsg] = useState("");

  async function saveSetup(e: FormEvent) {
    e.preventDefault();
    setErr("");
    try {
      await post("/api/v1/config-backups", {
        device_id: deviceId,
        ssh_port: Number(port),
        command: cmd,
        interval_hours: 24,
        credential: { username: user, password: pass },
      });
      setSetupOpen(false);
      setPass("");
      listQ.reload();
    } catch (e2) {
      setErr((e2 as ApiError).message);
    }
  }

  async function pullNow() {
    if (!target) return;
    setPullMsg("Pulling…");
    try {
      const snap = await post<BackupSnapshot>(`/api/v1/config-backups/${target.id}/pull`, {});
      setPullMsg(snap.changed ? "Pulled new version (configuration changed)." : "Pulled (no change).");
      detailQ.reload();
      listQ.reload();
    } catch (e2) {
      setPullMsg((e2 as ApiError).message);
    }
  }

  async function openVersion(id: number) {
    if (!target) return;
    const res = await get<{ content: string }>(`/api/v1/config-backups/${target.id}/versions/${id}`);
    setViewText({ title: `Config version #${id}`, body: res.content });
  }

  async function openDiff(fromId: number, toId: number) {
    if (!target) return;
    const res = await get<{ changed: boolean; unified: string }>(`/api/v1/config-backups/${target.id}/diff?from=${fromId}&to=${toId}`);
    setViewText({ title: `Diff #${fromId} → #${toId}`, body: res.changed ? res.unified : "No differences." });
  }

  return (
    <Card
      title="Configuration backups"
      right={
        manage &&
        (target ? (
          <button className="btn sm primary" onClick={() => void pullNow()}>
            Pull now
          </button>
        ) : (
          <button className="btn sm" onClick={() => setSetupOpen(true)}>
            Configure SSH backup
          </button>
        ))
      }
    >
      {pullMsg && <p className="small muted">{pullMsg}</p>}
      {!target ? (
        <Empty title="Config backup not configured">
          Optionally pull read-only running configs over SSH. Both credentials and stored backups are encrypted with AES-256-GCM.
        </Empty>
      ) : (
        <>
          <p className="small muted">
            Port {target.ssh_port} · <code>{target.command}</code> · every {target.interval_hours}h · host key:{" "}
            <code>{target.host_key_fp || "pins on first pull"}</code>
            {target.last_error && <span className="bad"> · {target.last_error}</span>}
          </p>
          {detailQ.data && detailQ.data.versions.length > 0 ? (
            <Table label="Configuration backup versions">
              <thead>
                <tr>
                  <th>Version</th>
                  <th>Captured</th>
                  <th>SHA-256</th>
                  <th>Size</th>
                  <th>Status</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {detailQ.data.versions.map((v, i, arr) => (
                  <tr key={v.id}>
                    <td>#{v.id}</td>
                    <td className="nowrap small">{dateTime(v.captured_ms)}</td>
                    <td className="mono small">{v.sha256.slice(0, 12)}</td>
                    <td className="num small">{v.size_bytes} B</td>
                    <td>{v.changed ? <Pill status="degraded">Changed</Pill> : <Pill status="up">Saved</Pill>}</td>
                    <td className="nowrap">
                      <div className="row">
                        <button className="btn sm ghost" onClick={() => void openVersion(v.id)}>
                          View
                        </button>
                        {i + 1 < arr.length && (
                          <button className="btn sm ghost" onClick={() => void openDiff(arr[i + 1].id, v.id)}>
                            Diff
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </Table>
          ) : (
            <p className="small faint">No backup snapshots captured yet.</p>
          )}
        </>
      )}
      {setupOpen && (
        <Modal
          title="Configure SSH config backup"
          onClose={() => setSetupOpen(false)}
          footer={
            <>
              <button className="btn ghost" onClick={() => setSetupOpen(false)}>
                Cancel
              </button>
              <button className="btn primary" form="cfgb-form">
                Save
              </button>
            </>
          }
        >
          <form id="cfgb-form" className="form two" onSubmit={saveSetup}>
            {err && <div className="err field full">{err}</div>}
            <Field label="SSH port">
              <input type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} />
            </Field>
            <Field label="Read-only command">
              <input required value={cmd} onChange={(e) => setCmd(e.target.value)} />
            </Field>
            <Field label="Username">
              <input required value={user} onChange={(e) => setUser(e.target.value)} />
            </Field>
            <Field label="Password (write-only)">
              <input required type="password" value={pass} onChange={(e) => setPass(e.target.value)} />
            </Field>
          </form>
        </Modal>
      )}
      {viewText && (
        <Modal title={viewText.title} wide onClose={() => setViewText(null)}>
          <pre className="mono small" style={{ maxHeight: 420, overflow: "auto", whiteSpace: "pre-wrap" }}>
            {viewText.body}
          </pre>
        </Modal>
      )}
    </Card>
  );
}
