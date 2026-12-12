import { t } from "./i18n";
// Builds and lays out the topology map from what enrolled SNMP devices reported.
// Every edge is one LLDP or CDP row from one device. Nothing is inferred: a
// neighbor is joined to an enrolled device only when the reported name equals
// that device's name (ignoring case), and the edge keeps the side that reported it.

export interface TopoNeighbor { local_port: number; chassis_type: number; chassis_id_hex: string; port_type: number; port_id_hex: string; system_name?: string }
export interface TopoCDP { if_index: number; device_id: string; remote_port: string; platform?: string; interface?: string; oper_status?: number; in_pct: number | null; out_pct: number | null }
export interface TopoDevice { active_incidents: number; cdp_neighbors: TopoCDP[] | null; id: number; name: string; address: string; poll_state: string; observed_ms: number; neighbors: TopoNeighbor[] | null }

export type NodeStatus = "up" | "down" | "pending" | "degraded" | "neighbor";

export interface MapNode {
  key: string;
  label: string;
  sub: string;
  /** Enrolled device id, when the node is an enrolled device. */
  deviceId?: number;
  status: NodeStatus;
  incidents: number;
  /** Enrolled devices that reported this neighbor. */
  reporters: number[];
  x: number;
  y: number;
}

export interface MapEdge {
  key: string;
  from: string;
  to: string;
  protocol: "LLDP" | "CDP";
  /** The enrolled device whose poll reported this link. */
  reporter: number;
  localPort: string;
  remotePort: string;
  /** Local interface state from IF-MIB, CDP links only. */
  oper: "up" | "down" | "unknown";
  inPct: number | null;
  outPct: number | null;
  ifIndex?: number;
}

export interface TopoMap {
  nodes: MapNode[];
  edges: MapEdge[];
  bounds: { minX: number; minY: number; maxX: number; maxY: number };
}

export function deviceStatus(d: Pick<TopoDevice, "poll_state" | "active_incidents">): NodeStatus {
  if (d.poll_state === "pending") return "pending";
  if (d.poll_state !== "available") return "down";
  return d.active_incidents > 0 ? "degraded" : "up";
}

const norm = (s: string) => s.trim().toLowerCase();

function hexLabel(hex: string): string {
  const h = hex.replace(/[^0-9a-f]/gi, "");
  if (h.length === 12) return h.match(/../g)!.join(":").toLowerCase();
  return h ? h.slice(0, 16).toLowerCase() + (h.length > 16 ? "…" : "") : "";
}

function asciiHex(hex: string): string | null {
  const h = hex.replace(/[^0-9a-f]/gi, "");
  if (!h || h.length % 2) return null;
  let out = "";
  for (let i = 0; i < h.length; i += 2) {
    const c = parseInt(h.slice(i, i + 2), 16);
    if (c < 0x20 || c > 0x7e) return null;
    out += String.fromCharCode(c);
  }
  return out;
}

/** LLDP port IDs are often printable interface names stored as hex. */
export function portLabel(type: number, hex: string): string {
  if (type !== 3) {
    const text = asciiHex(hex);
    if (text) return text;
  }
  return hexLabel(hex) || "unknown";
}

export function buildTopology(devices: TopoDevice[]): TopoMap {
  const byName = new Map<string, TopoDevice>();
  for (const d of devices) if (!byName.has(norm(d.name))) byName.set(norm(d.name), d);

  const nodes = new Map<string, MapNode>();
  const edges = new Map<string, MapEdge>();
  for (const d of devices) {
    nodes.set("d" + d.id, { key: "d" + d.id, label: d.name, sub: d.address, deviceId: d.id, status: deviceStatus(d), incidents: d.active_incidents, reporters: [], x: 0, y: 0 });
  }

  const neighborKey = (name: string, fallback: string) => {
    const enrolled = name ? byName.get(norm(name)) : undefined;
    if (enrolled) return "d" + enrolled.id;
    return "n:" + (name ? norm(name) : fallback);
  };
  const touch = (key: string, label: string, sub: string, reporter: number) => {
    const n = nodes.get(key) ?? { key, label, sub, status: "neighbor" as NodeStatus, incidents: 0, reporters: [], x: 0, y: 0 };
    if (!n.reporters.includes(reporter)) n.reporters.push(reporter);
    if (!n.sub && sub) n.sub = sub;
    nodes.set(key, n);
  };

  for (const d of devices) {
    const from = "d" + d.id;
    for (const n of d.neighbors ?? []) {
      const chassis = hexLabel(n.chassis_id_hex);
      // Key on the full identifier: the label is shortened and would merge distinct neighbors.
      const fullId = n.chassis_id_hex.replace(/[^0-9a-f]/gi, "").toLowerCase();
      const fallback = fullId ? "chassis:" + n.chassis_type + ":" + fullId : "lldp:" + d.id + ":" + n.local_port;
      const to = neighborKey(n.system_name ?? "", fallback);
      if (to === from) continue;
      touch(to, n.system_name || chassis || t("Unnamed neighbor"), n.system_name ? chassis : "", d.id);
      const remotePort = portLabel(n.port_type, n.port_id_hex);
      const key = [from, to, "LLDP", n.local_port, remotePort].join("|");
      edges.set(key, { key, from, to, protocol: "LLDP", reporter: d.id, localPort: "port " + n.local_port, remotePort, oper: "unknown", inPct: null, outPct: null });
    }
    for (const c of d.cdp_neighbors ?? []) {
      const to = neighborKey(c.device_id, c.device_id ? "cdp:" + c.device_id : "cdp:" + d.id + ":" + c.if_index);
      if (to === from) continue;
      touch(to, c.device_id || t("Unnamed neighbor"), c.platform ?? "", d.id);
      const localPort = c.interface || "ifIndex " + c.if_index;
      const key = [from, to, "CDP", localPort, c.remote_port].join("|");
      edges.set(key, {
        key, from, to, protocol: "CDP", reporter: d.id, localPort, remotePort: c.remote_port,
        oper: c.oper_status === 1 ? "up" : c.oper_status === 2 ? "down" : "unknown",
        inPct: c.in_pct, outPct: c.out_pct, ifIndex: c.if_index,
      });
    }
  }

  const list = [...nodes.values()];
  layout(list, devices.map((d) => "d" + d.id));
  const xs = list.map((n) => n.x), ys = list.map((n) => n.y);
  const bounds = list.length ? { minX: Math.min(...xs), minY: Math.min(...ys), maxX: Math.max(...xs), maxY: Math.max(...ys) } : { minX: 0, minY: 0, maxX: 0, maxY: 0 };
  return { nodes: list, edges: [...edges.values()], bounds };
}

/**
 * Deterministic radial layout: enrolled devices on an inner ring, each device's
 * own neighbors fanned outward behind it, neighbors shared by several devices
 * between them. The same input always draws the same map.
 */
function layout(nodes: MapNode[], deviceKeys: string[]) {
  const by = new Map(nodes.map((n) => [n.key, n]));
  const count = deviceKeys.length;
  const ring = count <= 1 ? 0 : Math.max(170, (count * 150) / (2 * Math.PI));
  const angle = new Map<string, number>();
  deviceKeys.forEach((k, i) => {
    const a = count <= 1 ? -Math.PI / 2 : -Math.PI / 2 + (2 * Math.PI * i) / count;
    angle.set(k, a);
    const n = by.get(k)!;
    n.x = Math.cos(a) * ring;
    n.y = Math.sin(a) * ring;
  });

  const own = new Map<string, MapNode[]>();
  for (const n of nodes) {
    if (n.deviceId !== undefined) continue;
    if (n.reporters.length === 1) {
      const k = "d" + n.reporters[0];
      own.set(k, [...(own.get(k) ?? []), n]);
    } else {
      const ps = n.reporters.map((r) => by.get("d" + r)!).filter(Boolean);
      n.x = ps.reduce((a, p) => a + p.x, 0) / ps.length;
      n.y = ps.reduce((a, p) => a + p.y, 0) / ps.length;
    }
  }
  // Shared neighbors that land on top of each other are spread on a small circle.
  const shared = nodes.filter((n) => n.deviceId === undefined && n.reporters.length > 1).sort((a, b) => a.key.localeCompare(b.key));
  shared.forEach((n, i) => {
    if (shared.length > 1) {
      const a = (2 * Math.PI * i) / shared.length;
      n.x += Math.cos(a) * 70;
      n.y += Math.sin(a) * 70;
    }
  });

  for (const [k, list] of own) {
    list.sort((a, b) => a.label.localeCompare(b.label) || a.key.localeCompare(b.key));
    const center = by.get(k)!;
    const base = angle.get(k) ?? 0;
    const full = count <= 1;
    const span = full ? 2 * Math.PI : Math.min(Math.PI * 0.9, Math.max(Math.PI / 3, list.length * 0.32));
    const radius = Math.max(150, (list.length * 64) / (full ? 2 * Math.PI : span));
    list.forEach((n, i) => {
      const a = full ? base + (2 * Math.PI * i) / list.length : base - span / 2 + (list.length === 1 ? span / 2 : (span * i) / (list.length - 1));
      n.x = center.x + Math.cos(a) * radius;
      n.y = center.y + Math.sin(a) * radius;
    });
  }
}
