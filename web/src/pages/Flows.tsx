import { useEffect, useState, type FormEvent } from "react";
import { Async, Card, Empty, Field, Modal, PageHead, Pill, Seg } from "../components/ui";
import { Table } from "../components/Table";
import { BandwidthChart, type RatePoint } from "../components/charts";
import { del, post, put } from "../lib/api";
import { useGet } from "../lib/hooks";
import { ago, byteCount, count, pct } from "../lib/format";
import { t } from "../lib/i18n";
import { useSession } from "../lib/session";

const base = "/api/v1/flows";

interface Live {
  protocol: string;
  packets: number;
  records: number;
  dropped: number;
  last_packet_ms: number;
  templates: number;
}

interface Exporter {
  id: number;
  name: string;
  address: string;
  sampling_rate: number;
  created_ms: number;
  last_seen_ms: number;
  in_scope: boolean;
  live: Live | null;
}

interface Exporters {
  exporters: Exporter[];
  listening: boolean;
  top_n: number;
  limit: number;
}

interface TopItem {
  address?: string;
  a?: string;
  b?: string;
  protocol?: number;
  port?: number;
  bytes: number;
  packets: number;
  flows: number;
}

interface Top {
  by: By;
  total_bytes: number;
  total_packets: number;
  other_bytes: number;
  other_packets: number;
  items: TopItem[];
}

interface Bandwidth {
  from_ms: number;
  to_ms: number;
  step_ms: number;
  points: (RatePoint & { bytes: number; packets: number; pps: number })[];
}

interface Iface {
  index: number;
  name?: string;
  in_bytes: number;
  out_bytes: number;
}

type By = "src" | "dst" | "conversation" | "application";
type Range = "1h" | "6h" | "24h" | "7d";

const RANGE_MS: Record<Range, number> = { "1h": 3_600_000, "6h": 21_600_000, "24h": 86_400_000, "7d": 604_800_000 };

const PROTOCOL_NAMES: Record<number, string> = { 1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 132: "SCTP" };

function protocolName(p: number | undefined): string {
  if (p === undefined) return "—";
  return PROTOCOL_NAMES[p] ?? t("Protocol {n}", { n: p });
}

function application(i: TopItem): string {
  const name = protocolName(i.protocol);
  return i.port ? `${name}/${i.port}` : name;
}

const COLLECTOR: Record<string, string> = { netflow5: "NetFlow v5", netflow9: "NetFlow v9", ipfix: "IPFIX", sflow5: "sFlow v5" };

function ifLabel(i: Iface): string {
  return i.name ? `${i.name} (${i.index})` : t("Interface {n}", { n: i.index });
}

/** The current minute, advanced once a minute so reports roll forward. */
function useMinute(): number {
  const now = () => Math.floor(Date.now() / 60_000) * 60_000;
  const [m, setM] = useState(now);
  useEffect(() => {
    const id = window.setInterval(() => setM(now()), 30_000);
    return () => window.clearInterval(id);
  }, []);
  return m;
}

export function FlowsPage() {
  const admin = useSession().can("snmp:manage");
  const exporters = useGet<Exporters>(base + "/exporters", 30_000);
  const [range, setRange] = useState<Range>("1h");
  const [exporter, setExporter] = useState(0);
  const [iface, setIface] = useState(-1);
  const [direction, setDirection] = useState<"in" | "out">("in");
  const [by, setBy] = useState<By>("src");
  const [editing, setEditing] = useState<Exporter | "new" | null>(null);
  const [removing, setRemoving] = useState<Exporter | null>(null);

  const minute = useMinute();
  const to = minute + 60_000;
  const from = to - RANGE_MS[range];
  const span = `from_ms=${from}&to_ms=${to}`;
  const scope = exporter ? `&exporter_id=${exporter}` : "";
  const bw = useGet<Bandwidth>(`${base}/bandwidth?${span}${scope}${exporter && iface >= 0 ? `&if_index=${iface}&direction=${direction}` : ""}`);
  const top = useGet<Top>(`${base}/top?${span}${scope}&by=${by}&limit=25`);
  const ifaces = useGet<{ interfaces: Iface[] }>(exporter ? `${base}/exporters/${exporter}/interfaces?${span}` : null);

  const list = exporters.data?.exporters ?? [];
  const pickExporter = (id: number) => {
    setExporter(id);
    setIface(-1);
  };
  // Forget a selection whose exporter was removed.
  useEffect(() => {
    if (exporters.data && exporter && !exporters.data.exporters.some((e) => e.id === exporter)) pickExporter(0);
  }, [exporters.data, exporter]);

  return (
    <>
      <PageHead
        title={t("Flows")}
        sub={t("NetFlow, IPFIX and sFlow traffic from enrolled exporters, kept per minute.")}
        actions={
          admin && (
            <button className="btn primary" onClick={() => setEditing("new")}>
              {t("Enroll exporter")}
            </button>
          )
        }
      />
      {exporters.data && !exporters.data.listening && (
        <p className="faint" style={{ marginBottom: 12 }}>
          {t("The flow collector is off. An administrator turns it on with NEXUSNOC_FLOW_LISTEN.")}
        </p>
      )}
      <div className="row" style={{ marginBottom: 12, gap: 12, flexWrap: "wrap", alignItems: "center" }}>
        <Seg
          label={t("Time range")}
          value={range}
          onChange={setRange}
          options={[
            { value: "1h", label: t("1 hour") },
            { value: "6h", label: t("6 hours") },
            { value: "24h", label: t("24 hours") },
            { value: "7d", label: t("7 days") },
          ]}
        />
        <select aria-label={t("Exporter")} value={exporter} onChange={(e) => pickExporter(Number(e.target.value))}>
          <option value={0}>{t("All exporters")}</option>
          {list.map((e) => (
            <option key={e.id} value={e.id}>
              {e.name} · {e.address}
            </option>
          ))}
        </select>
        {exporter > 0 && (
          <select aria-label={t("Interface")} value={iface} onChange={(e) => setIface(Number(e.target.value))}>
            <option value={-1}>{t("All interfaces")}</option>
            {(ifaces.data?.interfaces ?? []).map((i) => (
              <option key={i.index} value={i.index}>
                {ifLabel(i)}
              </option>
            ))}
          </select>
        )}
        {exporter > 0 && iface >= 0 && (
          <Seg
            label={t("Direction")}
            value={direction}
            onChange={setDirection}
            options={[
              { value: "in", label: t("Inbound") },
              { value: "out", label: t("Outbound") },
            ]}
          />
        )}
      </div>

      <Card title={t("Bandwidth")}>
        <Async q={bw}>{(d) => <BandwidthChart points={d.points} from={d.from_ms} to={d.to_ms} stepMs={d.step_ms} />}</Async>
      </Card>

      <Card
        title={t("Top talkers")}
        right={
          <Seg
            label={t("Group by")}
            value={by}
            onChange={setBy}
            options={[
              { value: "src", label: t("Sources") },
              { value: "dst", label: t("Destinations") },
              { value: "conversation", label: t("Conversations") },
              { value: "application", label: t("Applications") },
            ]}
          />
        }
      >
        <Async q={top}>{(d) => <TopTable top={d} />}</Async>
      </Card>

      <Card title={t("Exporters")} flush>
        <Async q={exporters}>
          {(d) =>
            d.exporters.length === 0 ? (
              <Empty title={t("No exporters enrolled")}>
                {t("Only enrolled exporters are heard; packets from any other address are dropped. An administrator can enroll a router or switch inside the tenant's target scope.")}
              </Empty>
            ) : (
              <Table label={t("Flow exporters")}>
                <thead>
                  <tr>
                    <th>{t("Exporter")}</th>
                    <th>{t("Address")}</th>
                    <th>{t("Protocol")}</th>
                    <th className="num">{t("Sampling")}</th>
                    <th className="num">{t("Records")}</th>
                    <th>{t("Last flow")}</th>
                    {admin && <th />}
                  </tr>
                </thead>
                <tbody>
                  {d.exporters.map((e) => (
                    <tr key={e.id}>
                      <td>
                        {e.name}
                        {!e.in_scope && (
                          <div>
                            <Pill status="degraded">{t("Outside target scope")}</Pill>
                          </div>
                        )}
                      </td>
                      <td className="mono">{e.address}</td>
                      <td>{e.live?.protocol ? COLLECTOR[e.live.protocol] ?? e.live.protocol : "—"}</td>
                      <td className="num">{e.sampling_rate ? t("1 in {n}, set here", { n: e.sampling_rate }) : t("As reported")}</td>
                      <td className="num">
                        {count(e.live?.records ?? 0)}
                        {!!e.live?.dropped && <div className="small faint">{t("{n} packets dropped", { n: e.live.dropped })}</div>}
                      </td>
                      <td className="nowrap">{ago(Math.max(e.last_seen_ms, e.live?.last_packet_ms ?? 0) || null)}</td>
                      {admin && (
                        <td className="nowrap">
                          <button className="btn sm" onClick={() => setEditing(e)}>
                            {t("Edit")}
                          </button>{" "}
                          <button className="btn sm" onClick={() => setRemoving(e)}>
                            {t("Remove")}
                          </button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </Table>
            )
          }
        </Async>
      </Card>

      {editing && (
        <ExporterForm
          exporter={editing === "new" ? undefined : editing}
          close={() => setEditing(null)}
          saved={() => {
            setEditing(null);
            exporters.reload();
          }}
        />
      )}
      {removing && (
        <RemoveExporter
          exporter={removing}
          close={() => setRemoving(null)}
          removed={() => {
            setRemoving(null);
            exporters.reload();
            top.reload();
            bw.reload();
          }}
        />
      )}
    </>
  );
}

function TopTable({ top }: { top: Top }) {
  if (top.items.length === 0)
    return <Empty title={t("No flow records in this period")}>{t("Traffic appears here a minute or two after an enrolled exporter starts sending.")}</Empty>;
  const share = (b: number) => (top.total_bytes > 0 ? pct((b / top.total_bytes) * 100) : "—");
  return (
    <>
      <Table label={t("Top talkers")}>
        <thead>
          <tr>
            {top.by === "conversation" ? (
              <>
                <th>{t("Host A")}</th>
                <th>{t("Host B")}</th>
              </>
            ) : (
              <th>{top.by === "application" ? t("Application") : top.by === "dst" ? t("Destination") : t("Source")}</th>
            )}
            <th className="num">{t("Bytes")}</th>
            <th className="num">{t("Packets")}</th>
            <th className="num">{t("Share")}</th>
          </tr>
        </thead>
        <tbody>
          {top.items.map((i, n) => (
            <tr key={n}>
              {top.by === "conversation" ? (
                <>
                  <td className="mono">{i.a}</td>
                  <td className="mono">{i.b}</td>
                </>
              ) : (
                <td className={top.by === "application" ? undefined : "mono"}>{top.by === "application" ? application(i) : i.address}</td>
              )}
              <td className="num">{byteCount(i.bytes)}</td>
              <td className="num">{count(i.packets)}</td>
              <td className="num">{share(i.bytes)}</td>
            </tr>
          ))}
        </tbody>
      </Table>
      <p className="small faint" style={{ marginTop: 8 }}>
        {t("{total} in this period.", { total: byteCount(top.total_bytes) })}{" "}
        {top.other_bytes > 0 && t("{other} fell outside each minute's top talkers and is counted only in the totals.", { other: byteCount(top.other_bytes) })}
      </p>
    </>
  );
}

function ExporterForm({ exporter, close, saved }: { exporter?: Exporter; close: () => void; saved: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const field = (name: string) => String(form.get(name) ?? "").trim();
    const body = { name: field("name"), sampling_rate: Number(field("sampling_rate") || 0) };
    setBusy(true);
    setError("");
    try {
      if (exporter) await put(`${base}/exporters/${exporter.id}`, body);
      else await post(`${base}/exporters`, { ...body, address: field("address") });
      saved();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal title={exporter ? t("Edit exporter") : t("Enroll exporter")} onClose={close}>
      <form onSubmit={submit} className="form-grid" autoComplete="off">
        <Field label={t("Name")}>
          <input name="name" maxLength={128} required defaultValue={exporter?.name} />
        </Field>
        {!exporter && (
          <Field label={t("Source IP")} help={t("The address the exporter sends flow packets from, inside the tenant's target scope.")}>
            <input name="address" required />
          </Field>
        )}
        <Field label={t("Sampling rate")} help={t("Leave at 0 to use the rate the exporter reports. Set N when it samples 1 in N packets but does not say so.")} full>
          <input type="number" name="sampling_rate" min={0} max={16777216} defaultValue={exporter?.sampling_rate ?? 0} />
        </Field>
        {error && (
          <p role="alert" className="full">
            {error}
          </p>
        )}
        <div className="actions full">
          <button className="btn primary" disabled={busy}>
            {exporter ? t("Save") : t("Enroll exporter")}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function RemoveExporter({ exporter, close, removed }: { exporter: Exporter; close: () => void; removed: () => void }) {
  const [error, setError] = useState("");
  async function remove() {
    try {
      await del(`${base}/exporters/${exporter.id}`);
      removed();
    } catch (err) {
      setError((err as Error).message);
    }
  }
  return (
    <Modal title={t("Remove exporter and its flow history?")} onClose={close}>
      <p>{t("{name} will no longer be heard and its stored flow records will be deleted.", { name: exporter.name })}</p>
      {error && <p role="alert">{error}</p>}
      <button className="btn" onClick={close}>
        {t("Cancel")}
      </button>{" "}
      <button className="btn" onClick={() => void remove()}>
        {t("Confirm removal")}
      </button>
    </Modal>
  );
}
