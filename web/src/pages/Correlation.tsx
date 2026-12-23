import { Table } from "../components/Table";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { ApiError, put } from "../lib/api";
import { useGet, type Loaded } from "../lib/hooks";
import { useSession } from "../lib/session";
import { dateTime } from "../lib/format";
import type { CorrelationGraph, CorrelationSettingsView, GraphNode } from "../lib/types";
import { Async, Card, Empty, Field, PageHead, Pill } from "../components/ui";

interface Device {
  id: number;
  name: string;
  address: string;
}

const SHOWN = 300;

const NODE_PILL: Record<GraphNode["status"], [string, string]> = {
  up: ["up", "Up"],
  down: ["down", "Down"],
  suspect: ["degraded", "Suspect"],
  unknown: ["pending", "Unknown"],
};

function nodeHref(n: GraphNode) {
  return n.kind === "monitor" ? `#/monitors/${n.id}` : `#/snmp/${n.id}`;
}

function SettingsCard({ onSaved }: { onSaved: () => void }) {
  const s = useSession();
  const write = s.can("alerts:write");
  const q = useGet<CorrelationSettingsView>("/api/v1/correlation/settings");
  const devs = useGet<Device[]>("/api/v1/snmp/devices?limit=128");
  const [f, setF] = useState({ enabled: true, window_s: "120", use_topology: true, anchors: [] as string[] });
  const [err, setErr] = useState("");
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (q.data) setF({ enabled: q.data.enabled, window_s: String(q.data.window_s), use_topology: q.data.use_topology, anchors: q.data.anchor_device_ids.map(String) });
  }, [q.data]);

  async function save(e: FormEvent) {
    e.preventDefault();
    setErr("");
    setSaved(false);
    setBusy(true);
    try {
      await put("/api/v1/correlation/settings", { enabled: f.enabled, window_s: Number(f.window_s), use_topology: f.use_topology, anchor_device_ids: f.anchors.map(Number) });
      setSaved(true);
      q.reload();
      onSaved();
    } catch (e2) {
      setErr((e2 as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title="Settings">
      <Async q={q}>
        {(set) => (
          <form className="form two" onSubmit={save} aria-label="Correlation settings">
            {err && (
              <div className="err field full" role="alert">
                {err}
              </div>
            )}
            {saved && (
              <div className="ok-note field full" role="status">
                Saved. New alerts use these settings.
              </div>
            )}
            <label className="check field full">
              <input type="checkbox" disabled={!write} checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} /> Correlate alerts
            </label>
            <Field label="Correlation window (seconds)" help={`How long an alert whose upstream is failing waits for the upstream incident, and how far back a new root incident adopts alerts. ${set.limits.min_window_s} to ${set.limits.max_window_s}.`}>
              <input
                type="number"
                required
                disabled={!write}
                min={set.limits.min_window_s}
                max={set.limits.max_window_s}
                value={f.window_s}
                onChange={(e) => setF({ ...f, window_s: e.target.value })}
              />
            </Field>
            <label className="check field">
              <input type="checkbox" disabled={!write} checked={f.use_topology} onChange={(e) => setF({ ...f, use_topology: e.target.checked })} /> Use LLDP and CDP links between SNMP devices
            </label>
            <Field
              label="Core devices"
              full
              help={`Links point away from these SNMP devices, so a device further from the core depends on the one nearer to it. Without core devices, topology links are shown but not used. At most ${set.limits.max_anchors}; hold Ctrl or Cmd to choose several.`}
            >
              <select
                multiple
                disabled={!write || !f.use_topology}
                size={Math.min(6, Math.max(3, devs.data?.length ?? 0))}
                value={f.anchors}
                onChange={(e) => setF({ ...f, anchors: Array.from(e.target.selectedOptions, (o) => o.value) })}
              >
                {(devs.data ?? []).map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name} ({d.address})
                  </option>
                ))}
              </select>
            </Field>
            <div className="field full row">
              <span className="faint small">{set.stored ? `Last changed ${dateTime(set.updated_at)}` : "Using the server default (NOCTOWER_CORRELATION_WINDOW_S)."}</span>
              {write && (
                <button className="btn primary" disabled={busy} style={{ marginLeft: "auto" }}>
                  Save settings
                </button>
              )}
            </div>
          </form>
        )}
      </Async>
    </Card>
  );
}

function GraphCard({ q }: { q: Loaded<CorrelationGraph> }) {
  const [onlyFailing, setOnlyFailing] = useState(false);
  return (
    <Card
      title="Dependency graph"
      flush
      right={
        <label className="check">
          <input type="checkbox" checked={onlyFailing} onChange={(e) => setOnlyFailing(e.target.checked)} /> Only failing
        </label>
      }
    >
      <Async q={q}>
        {(g) => <GraphTable g={g} onlyFailing={onlyFailing} />}
      </Async>
    </Card>
  );
}

function GraphTable({ g, onlyFailing }: { g: CorrelationGraph; onlyFailing: boolean }) {
  const byKey = useMemo(() => new Map(g.nodes.map((n) => [n.key, n])), [g.nodes]);
  const rows = useMemo(() => {
    const linked = new Set<string>();
    for (const e of g.edges) {
      linked.add(e.child);
      linked.add(e.parent);
    }
    const rank = (n: GraphNode) => (n.status === "down" ? (n.suppressed ? 1 : 0) : n.status === "suspect" ? 2 : 3);
    return g.nodes
      .filter((n) => linked.has(n.key))
      .filter((n) => !onlyFailing || n.status === "down" || n.status === "suspect")
      .sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
  }, [g, onlyFailing]);
  const name = (k: string) => byKey.get(k)?.name ?? k;
  const source = useMemo(() => new Map(g.edges.map((e) => [e.child + ">" + e.parent, e.source])), [g.edges]);
  if (rows.length === 0)
    return (
      <Empty title={onlyFailing ? "Nothing is failing" : "No dependencies yet"}>
        {onlyFailing
          ? "Every node with dependencies is up or not measured yet."
          : "Set Depends on for a monitor, point a monitor at an enrolled SNMP device's address, or choose core devices above to build the graph."}
      </Empty>
    );
  return (
    <>
      {g.truncated && (
        <div className="err" role="alert" style={{ margin: 12 }}>
          The graph reached its size limit; some dependencies are left out.
        </div>
      )}
      <Table label="Dependency graph">
        <thead>
          <tr>
            <th>Status</th>
            <th>Node</th>
            <th>Kind</th>
            <th>Depends on</th>
            <th>Correlation</th>
          </tr>
        </thead>
        <tbody>
          {rows.slice(0, SHOWN).map((n) => (
            <tr key={n.key}>
              <td>
                <Pill status={NODE_PILL[n.status][0]}>{NODE_PILL[n.status][1]}</Pill>
              </td>
              <td className="name">
                <a href={nodeHref(n)}>{n.name}</a>
              </td>
              <td className="small">{n.kind === "monitor" ? "Monitor" : "SNMP device"}</td>
              <td className="small">
                {n.parents.length === 0
                  ? "—"
                  : n.parents.map((p, i) => (
                      <span key={p}>
                        {i > 0 && ", "}
                        {name(p)} <span className="faint">({source.get(n.key + ">" + p)})</span>
                      </span>
                    ))}
              </td>
              <td className="small">
                {n.suppressed ? `Explained by ${n.root_causes.map(name).join(", ")}` : n.status === "down" ? "Root cause" : !n.reachable ? "Upstream unreachable" : "—"}
              </td>
            </tr>
          ))}
        </tbody>
      </Table>
      {rows.length > SHOWN && <div className="faint small" style={{ padding: 12 }}>{`Showing ${SHOWN} of ${rows.length} nodes; failing nodes first.`}</div>}
    </>
  );
}

export function CorrelationPage() {
  const graph = useGet<CorrelationGraph>("/api/v1/correlation/graph", 10000);
  return (
    <>
      <PageHead
        title="Alert correlation"
        sub="When an upstream node is down on every path, the alerts below it join its incident and only the root cause notifies."
      />
      <div className="stack">
        <SettingsCard onSaved={graph.reload} />
        <GraphCard q={graph} />
      </div>
    </>
  );
}
