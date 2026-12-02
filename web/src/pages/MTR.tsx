import { Table } from "../components/Table";
import { useEffect, useState, type FormEvent } from "react";
import { ApiError, del, post } from "../lib/api";
import { useGet, useNow } from "../lib/hooks";
import { navigate, query } from "../lib/router";
import { useSession } from "../lib/session";
import { ago, dateTime, ms, pct } from "../lib/format";
import type { MTRListItem, MTRStatus, MTRTarget, RouteChange } from "../lib/types";
import { Async, Card, Empty, Field, Modal, PageHead, Pill } from "../components/ui";
import { Icon } from "../components/Icons";

function NewTarget({ onClose, onSaved }: { onClose: () => void; onSaved: (t: MTRTarget) => void }) {
  const [f, setF] = useState({ name: "", target: "", interval_s: "2", max_hops: "30", ipv6: false });
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr("");
    try {
      onSaved(await post<MTRTarget>("/api/v1/mtr", { name: f.name || f.target, target: f.target.trim(), interval_s: Number(f.interval_s), max_hops: Number(f.max_hops), ipv6: f.ipv6 }));
    } catch (e2) {
      setErr((e2 as ApiError).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal
      title="Start a continuous MTR"
      onClose={onClose}
      footer={
        <>
          <button className="btn ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" form="mtr-form" disabled={busy}>
            Start tracing
          </button>
        </>
      }
    >
      <form id="mtr-form" className="form two" onSubmit={save}>
        {err && <div className="err field full">{err}</div>}
        <Field label="Destination" help="Host name or IP address." full>
          <input required value={f.target} onChange={(e) => setF({ ...f, target: e.target.value })} placeholder="example.com" />
        </Field>
        <Field label="Name" full>
          <input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="defaults to the destination" />
        </Field>
        <Field label="Round every (seconds)" help="One probe per hop per round.">
          <input inputMode="numeric" value={f.interval_s} onChange={(e) => setF({ ...f, interval_s: e.target.value })} />
        </Field>
        <Field label="Max hops">
          <input inputMode="numeric" value={f.max_hops} onChange={(e) => setF({ ...f, max_hops: e.target.value })} />
        </Field>
        <label className="check field">
          <input type="checkbox" checked={f.ipv6} onChange={(e) => setF({ ...f, ipv6: e.target.checked })} /> IPv6
        </label>
        <div className="note field full">MTR sends ICMP echo requests with rising TTL. It needs the NET_RAW capability, which the Docker image grants.</div>
      </form>
    </Modal>
  );
}

export function MTRPage({ path }: { path: string }) {
  const s = useSession();
  const q = useGet<MTRListItem[]>("/api/v1/mtr", 4000);
  const [open, setOpen] = useState(!!query(path).get("new"));
  useEffect(() => {
    if (query(path).get("new")) setOpen(true);
  }, [path]);
  const write = s.can("monitors:write");
  return (
    <>
      <PageHead
        title="Continuous MTR"
        sub="Hop-by-hop loss and latency, traced continuously. Route changes are kept as history."
        actions={
          write && (
            <button className="btn primary" onClick={() => setOpen(true)}>
              <Icon name="plus" /> New path
            </button>
          )
        }
      />
      <Card flush>
        <Async q={q}>
          {(list) =>
            list.length === 0 ? (
              <Empty title="No paths traced yet" action={write && <button className="btn primary" onClick={() => setOpen(true)}>Trace a path</button>}>
                A continuous MTR shows where along the path loss or latency starts.
              </Empty>
            ) : (
              <Table label="MTR targets">
                <thead>
                  <tr>
                    <th>State</th>
                    <th>Name</th>
                    <th>Destination</th>
                    <th className="num">Hops</th>
                    <th className="num">Rounds</th>
                    <th className="num">End-to-end loss</th>
                    <th className="num">Route changes</th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((x) => (
                    <tr key={x.target.id} className="click" onClick={() => navigate(`/mtr/${x.target.id}`)}>
                      <td>
                        <Pill status={x.state === "error" ? "down" : x.state === "paused" ? "paused" : x.dest_ttl ? "up" : "pending"}>{x.state === "error" ? "Error" : x.state === "paused" ? "Paused" : x.state === "pending" ? "Pending" : x.dest_ttl ? "Reached" : "Tracing"}</Pill>
                      </td>
                      <td className="name">
                        <a href={`#/mtr/${x.target.id}`} onClick={(e) => e.stopPropagation()} style={{ color: "var(--text)" }}>
                          {x.target.name}
                        </a>
                        {x.error && <div className="sub" style={{ color: "var(--down)" }}>{x.error}</div>}
                      </td>
                      <td className="mono">{x.target.target}</td>
                      <td className="num">{x.dest_ttl || "—"}</td>
                      <td className="num">{x.rounds ?? "—"}</td>
                      <td className="num">{pct(x.end_to_end_loss_pct ?? null)}</td>
                      <td className="num">{x.changes ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )
          }
        </Async>
      </Card>
      {open && (
        <NewTarget
          onClose={() => {
            setOpen(false);
            if (query(path).get("new")) navigate("/mtr");
          }}
          onSaved={(t) => {
            setOpen(false);
            navigate(`/mtr/${t.id}`);
          }}
        />
      )}
    </>
  );
}

export function MTRDetail({ id }: { id: number }) {
  const s = useSession();
  const q = useGet<{ target: MTRTarget; status?: MTRStatus }>(`/api/v1/mtr/${id}`, 2000);
  const changes = useGet<RouteChange[]>(`/api/v1/mtr/${id}/changes`, 10000);
  const now = useNow(2000);
  return (
    <Async q={q} rows={8}>
      {({ target, status }) => {
        const snap = status?.snapshot;
        return (
          <>
            <PageHead
              title={target.name}
              sub={
                <span className="row">
                  <Pill status={status?.state === "error" ? "down" : snap?.dest_ttl ? "up" : "pending"}>{status?.state === "error" ? "Error" : snap?.dest_ttl ? `Reached in ${snap.dest_ttl} hops` : "Tracing"}</Pill>
                  <span className="mono">
                    {target.target}
                    {snap?.address && snap.address !== target.target ? ` (${snap.address})` : ""}
                  </span>
                  <span className="faint">
                    {snap ? `${snap.rounds} rounds · updated ${ago(snap.updated, now)}` : "waiting for the first round"} · every {target.interval_s}s
                  </span>
                </span>
              }
              actions={
                <>
                  <a className="btn" href={`#/reports?mtr=${target.id}`}>
                    ISP report
                  </a>
                  {s.can("monitors:write") && (
                    <button
                      className="btn danger"
                      onClick={async () => {
                        if (!window.confirm(`Stop tracing "${target.name}" and delete its history?`)) return;
                        await del(`/api/v1/mtr/${target.id}`);
                        navigate("/mtr");
                      }}
                    >
                      Delete
                    </button>
                  )}
                </>
              }
            />
            <div className="stack">
              {status?.error && <div className="err">{status.error}</div>}
              <Card title="Hops" right={snap && <span className="small faint">confidence: {snap.confidence}</span>} flush>
                {!snap || snap.hops.length === 0 ? (
                  <Empty title="No hops yet">The first rounds are being sent.</Empty>
                ) : (
                  <Table label="Trace hops">
                      <thead>
                        <tr>
                          <th className="num">#</th>
                          <th>Host</th>
                          <th>ASN</th>
                          <th>Loss</th>
                          <th className="num">Sent</th>
                          <th className="num">Last</th>
                          <th className="num">Avg</th>
                          <th className="num">Best</th>
                          <th className="num">Worst</th>
                          <th className="num">p95</th>
                          <th className="num">Jitter</th>
                        </tr>
                      </thead>
                      <tbody>
                        {snap.hops.map((h) => {
                          const others = Object.keys(h.addrs ?? {}).filter((a) => a !== h.primary);
                          return (
                            <tr key={h.ttl}>
                              <td className="num faint">{h.ttl}</td>
                              <td style={{ maxWidth: 340 }}>
                                {h.primary ? (
                                  <>
                                    <div className="ellipsis">{h.hostname || h.primary}</div>
                                    {h.hostname && <div className="sub mono">{h.primary}</div>}
                                  </>
                                ) : (
                                  <span className="faint">no reply</span>
                                )}
                                {others.length > 0 && <div className="sub">also {others.join(", ")} (ECMP or unstable)</div>}
                                {h.note && <div className="sub">{h.note}</div>}
                              </td>
                              <td className="small">{h.asn ? <span title={h.as_owner}>{h.asn}</span> : <span className="faint">—</span>}</td>
                              <td style={{ minWidth: 120 }}>
                                <div className="row" style={{ flexWrap: "nowrap" }}>
                                  <div className="hop-bar" style={{ flex: 1 }}>
                                    <i style={{ width: `${h.summary.loss_pct}%` }} />
                                  </div>
                                  <span className="num small" style={{ width: 46, textAlign: "right" }}>
                                    {pct(h.summary.loss_pct)}
                                  </span>
                                </div>
                              </td>
                              <td className="num">{h.summary.sent}</td>
                              <td className="num">{ms(h.summary.last_ms)}</td>
                              <td className="num">{ms(h.summary.avg_ms)}</td>
                              <td className="num">{ms(h.summary.min_ms)}</td>
                              <td className="num">{ms(h.summary.max_ms)}</td>
                              <td className="num">{ms(h.summary.p95_ms)}</td>
                              <td className="num">{ms(h.summary.jitter_ms)}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </Table>
                )}
              </Card>
              <div className="grid cols-2">
                <Card title="Route changes" flush>
                  {(changes.data ?? []).length === 0 ? (
                    <Empty title="No route changes recorded" />
                  ) : (
                    <ul className="feed">
                      {(changes.data ?? []).slice(0, 30).map((c, i) => (
                        <li key={i}>
                          <span className="badge">hop {c.ttl}</span>
                          <span className="small mono">
                            {c.before || "none"} → {c.after || "none"}
                          </span>
                          <span className="small faint">{c.reason}</span>
                          <span className="when">{dateTime(c.ts ?? (c.at ? Date.parse(c.at) : 0))}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </Card>
                <Card title="How to read this">
                  <ul style={{ margin: 0, paddingLeft: 18 }} className="muted">
                    {(snap?.limitations ?? ["Loss that appears at one hop but not at later hops is usually ICMP rate limiting at that router, not forwarding loss."]).map((x) => (
                      <li key={x}>{x}</li>
                    ))}
                    <li>End-to-end loss is measured at the destination hop only.</li>
                  </ul>
                </Card>
              </div>
            </div>
          </>
        );
      }}
    </Async>
  );
}
