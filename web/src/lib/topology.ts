import { t } from "./i18n";
// Builds and lays out the topology map from what enrolled SNMP devices reported.
// Every edge is one LLDP or CDP row from one device. Nothing is inferred: a
// neighbor is joined to an enrolled device only when the reported name equals
// that device's name (ignoring case), and the edge keeps the side that reported it.

export interface TopoNeighbor {
  local_port: number;
  chassis_type: number;
  chassis_id_hex: string;
  port_type: number;
  port_id_hex: string;
  system_name?: string;
  interface?: string;
  oper_status?: number;
  in_pct?: number | null;
  out_pct?: number | null;
  if_index?: number;
}
export interface TopoCDP {
  if_index: number;
  device_id: string;
  remote_port: string;
  platform?: string;
  interface?: string;
  oper_status?: number;
  in_pct: number | null;
  out_pct: number | null;
}
export interface TopoDevice {
  active_incidents: number;
  cdp_neighbors: TopoCDP[] | null;
  id: number;
  site_id?: number | null;
  site_name?: string;
  name: string;
  address: string;
  poll_state: string;
  observed_ms: number;
  neighbors: TopoNeighbor[] | null;
}

export type NodeStatus = "up" | "down" | "pending" | "degraded" | "neighbor";
export type UtilLevel = "low" | "med" | "high" | "down" | "unknown";

export interface MapNode {
  key: string;
  label: string;
  sub: string;
  /** Enrolled device id, when the node is an enrolled device. */
  deviceId?: number;
  siteKey: string;
  siteName: string;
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
  oper: "up" | "down" | "unknown";
  inPct: number | null;
  outPct: number | null;
  utilLevel: UtilLevel;
  ifIndex?: number;
}

export interface SiteBox {
  key: string;
  name: string;
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface TopoMap {
  nodes: MapNode[];
  edges: MapEdge[];
  sites: SiteBox[];
  bounds: { minX: number; minY: number; maxX: number; maxY: number };
}

export interface BuildOptions {
  groupBySite?: boolean;
  prevPositions?: ReadonlyMap<string, { x: number; y: number }>;
}

export function deviceStatus(d: Pick<TopoDevice, "poll_state" | "active_incidents">): NodeStatus {
  if (d.poll_state === "pending") return "pending";
  if (d.poll_state !== "available") return "down";
  return d.active_incidents > 0 ? "degraded" : "up";
}

export function edgeUtilLevel(oper: "up" | "down" | "unknown", inPct: number | null, outPct: number | null): UtilLevel {
  if (oper === "down") return "down";
  const vals = [inPct, outPct].filter((v): v is number => typeof v === "number" && Number.isFinite(v));
  if (vals.length) {
    const mx = Math.max(...vals);
    if (mx >= 80) return "high";
    if (mx >= 50) return "med";
    return "low";
  }
  return oper === "up" ? "low" : "unknown";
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

function operLabel(status?: number): "up" | "down" | "unknown" {
  return status === 1 ? "up" : status === 2 ? "down" : "unknown";
}

export function buildTopology(devices: TopoDevice[], opts: BuildOptions = {}): TopoMap {
  const byName = new Map<string, TopoDevice>();
  for (const d of devices) if (!byName.has(norm(d.name))) byName.set(norm(d.name), d);

  const nodes = new Map<string, MapNode>();
  const edges = new Map<string, MapEdge>();
  const siteOfDevice = (d: TopoDevice) => ({
    siteKey: d.site_id ? "s" + d.site_id : "s:unassigned",
    siteName: d.site_name?.trim() || t("Unassigned"),
  });

  for (const d of devices) {
    const site = siteOfDevice(d);
    nodes.set("d" + d.id, {
      key: "d" + d.id,
      label: d.name,
      sub: d.address,
      deviceId: d.id,
      siteKey: site.siteKey,
      siteName: site.siteName,
      status: deviceStatus(d),
      incidents: d.active_incidents,
      reporters: [],
      x: 0,
      y: 0,
    });
  }

  const neighborKey = (name: string, fallback: string) => {
    const enrolled = name ? byName.get(norm(name)) : undefined;
    if (enrolled) return "d" + enrolled.id;
    return "n:" + (name ? norm(name) : fallback);
  };
  const touch = (key: string, label: string, sub: string, reporter: number) => {
    const repNode = nodes.get("d" + reporter);
    const n = nodes.get(key) ?? {
      key,
      label,
      sub,
      siteKey: repNode?.siteKey ?? "s:unassigned",
      siteName: repNode?.siteName ?? t("Unassigned"),
      status: "neighbor" as NodeStatus,
      incidents: 0,
      reporters: [],
      x: 0,
      y: 0,
    };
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
      const localPort = n.interface || "port " + n.local_port;
      const oper = operLabel(n.oper_status);
      const inPct = n.in_pct ?? null;
      const outPct = n.out_pct ?? null;
      const key = [from, to, "LLDP", n.local_port, remotePort].join("|");
      edges.set(key, {
        key,
        from,
        to,
        protocol: "LLDP",
        reporter: d.id,
        localPort,
        remotePort,
        oper,
        inPct,
        outPct,
        utilLevel: edgeUtilLevel(oper, inPct, outPct),
        ifIndex: n.if_index,
      });
    }
    for (const c of d.cdp_neighbors ?? []) {
      const to = neighborKey(c.device_id, c.device_id ? "cdp:" + c.device_id : "cdp:" + d.id + ":" + c.if_index);
      if (to === from) continue;
      touch(to, c.device_id || t("Unnamed neighbor"), c.platform ?? "", d.id);
      const localPort = c.interface || "ifIndex " + c.if_index;
      const oper = operLabel(c.oper_status);
      const key = [from, to, "CDP", localPort, c.remote_port].join("|");
      edges.set(key, {
        key,
        from,
        to,
        protocol: "CDP",
        reporter: d.id,
        localPort,
        remotePort: c.remote_port,
        oper,
        inPct: c.in_pct,
        outPct: c.out_pct,
        utilLevel: edgeUtilLevel(oper, c.in_pct, c.out_pct),
        ifIndex: c.if_index,
      });
    }
  }

  const list = [...nodes.values()];
  const sortedDeviceKeys = devices
    .slice()
    .sort((a, b) => {
      const sa = a.site_name?.trim() || "";
      const sb = b.site_name?.trim() || "";
      return sa.localeCompare(sb) || ("d" + a.id).localeCompare("d" + b.id);
    })
    .map((d) => "d" + d.id);

  if (opts.groupBySite) {
    layoutBySite(list, sortedDeviceKeys);
  } else {
    layout(list, sortedDeviceKeys);
  }

  // Keep existing node positions stable across refreshes; only new nodes take their computed spot.
  if (opts.prevPositions && opts.prevPositions.size > 0) {
    for (const n of list) {
      const prev = opts.prevPositions.get(n.key);
      if (prev) {
        n.x = prev.x;
        n.y = prev.y;
      }
    }
  }

  const sites = opts.groupBySite ? computeSiteBoxes(list) : [];
  const xs = list.map((n) => n.x),
    ys = list.map((n) => n.y);
  for (const s of sites) {
    xs.push(s.x, s.x + s.w);
    ys.push(s.y, s.y + s.h);
  }
  const bounds = xs.length
    ? { minX: Math.min(...xs), minY: Math.min(...ys), maxX: Math.max(...xs), maxY: Math.max(...ys) }
    : { minX: 0, minY: 0, maxX: 0, maxY: 0 };
  return { nodes: list, edges: [...edges.values()], sites, bounds };
}

function layoutBySite(nodes: MapNode[], deviceKeys: string[]) {
  const bySite = new Map<string, { name: string; deviceKeys: string[]; nodes: MapNode[] }>();
  const byKey = new Map(nodes.map((n) => [n.key, n]));
  for (const k of deviceKeys) {
    const n = byKey.get(k);
    if (!n) continue;
    const g = bySite.get(n.siteKey) ?? { name: n.siteName, deviceKeys: [], nodes: [] };
    g.deviceKeys.push(k);
    g.nodes.push(n);
    bySite.set(n.siteKey, g);
  }
  for (const n of nodes) {
    if (n.deviceId !== undefined) continue;
    const g = bySite.get(n.siteKey) ?? { name: n.siteName, deviceKeys: [], nodes: [] };
    g.nodes.push(n);
    bySite.set(n.siteKey, g);
  }
  const groups = [...bySite.entries()].sort((a, b) => a[1].name.localeCompare(b[1].name) || a[0].localeCompare(b[0]));
  const cols = Math.max(1, Math.ceil(Math.sqrt(groups.length)));
  const cellW = 540;
  const cellH = 440;
  groups.forEach(([, g], idx) => {
    layout(g.nodes, g.deviceKeys);
    const col = idx % cols;
    const row = Math.floor(idx / cols);
    const ox = col * cellW;
    const oy = row * cellH;
    for (const n of g.nodes) {
      n.x += ox;
      n.y += oy;
    }
  });
}

function computeSiteBoxes(nodes: MapNode[]): SiteBox[] {
  const groups = new Map<string, { name: string; nodes: MapNode[] }>();
  for (const n of nodes) {
    const g = groups.get(n.siteKey) ?? { name: n.siteName, nodes: [] };
    g.nodes.push(n);
    groups.set(n.siteKey, g);
  }
  const padX = 64;
  const padTop = 58;
  const padBottom = 56;
  const out: SiteBox[] = [];
  for (const [key, g] of groups) {
    if (!g.nodes.length) continue;
    const minX = Math.min(...g.nodes.map((n) => n.x));
    const maxX = Math.max(...g.nodes.map((n) => n.x));
    const minY = Math.min(...g.nodes.map((n) => n.y));
    const maxY = Math.max(...g.nodes.map((n) => n.y));
    out.push({
      key,
      name: g.name,
      x: minX - padX,
      y: minY - padTop,
      w: Math.max(200, maxX - minX + padX * 2),
      h: Math.max(150, maxY - minY + padTop + padBottom),
    });
  }
  return out.sort((a, b) => a.name.localeCompare(b.name) || a.key.localeCompare(b.key));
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
      if (by.has(k)) own.set(k, [...(own.get(k) ?? []), n]);
    } else {
      const ps = n.reporters.map((r) => by.get("d" + r)).filter((p): p is MapNode => Boolean(p));
      if (ps.length) {
        n.x = ps.reduce((a, p) => a + p.x, 0) / ps.length;
        n.y = ps.reduce((a, p) => a + p.y, 0) / ps.length;
      }
    }
  }
  // Shared neighbors that land on top of each other are spread on a small circle.
  const shared = nodes
    .filter((n) => n.deviceId === undefined && n.reporters.length > 1)
    .sort((a, b) => a.key.localeCompare(b.key));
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
      const a = full
        ? base + (2 * Math.PI * i) / list.length
        : base - span / 2 + (list.length === 1 ? span / 2 : (span * i) / (list.length - 1));
      n.x = center.x + Math.cos(a) * radius;
      n.y = center.y + Math.sin(a) * radius;
    });
  }
}

/** Serialize the live topology SVG with resolved inline styles for standalone SVG/PNG export. */
export function serializeTopologySVG(el: SVGSVGElement): string {
  const clone = el.cloneNode(true) as SVGSVGElement;
  const vb = el.viewBox.baseVal;
  const w = Math.max(480, Math.round(vb.width || el.clientWidth || 960));
  const h = Math.max(360, Math.round(vb.height || el.clientHeight || 520));
  clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  clone.setAttribute("width", String(w));
  clone.setAttribute("height", String(h));

  const cs = typeof getComputedStyle === "function" ? getComputedStyle(document.documentElement) : null;
  const v = (name: string, fallback: string) => cs?.getPropertyValue(name).trim() || fallback;
  const style = document.createElementNS("http://www.w3.org/2000/svg", "style");
  style.textContent = `
    svg { background: ${v("--surface-2", "#f6f7f9")}; font-family: system-ui, -apple-system, sans-serif; }
    .topo-edge line { stroke: ${v("--line-strong", "#9aa3b2")}; stroke-width: 1.8; fill: none; }
    .topo-edge .topo-edge-hit { stroke: transparent; stroke-width: 0; }
    .topo-edge.low line { stroke: ${v("--up", "#16803d")}; }
    .topo-edge.med line { stroke: ${v("--warn", "#b45309")}; stroke-width: 2.2; }
    .topo-edge.high line { stroke: ${v("--down", "#b91c1c")}; stroke-width: 2.6; }
    .topo-edge.down line { stroke: ${v("--down", "#b91c1c")}; stroke-dasharray: 6 4; stroke-width: 2.2; }
    .topo-site-box { fill: ${v("--surface", "#ffffff")}; fill-opacity: 0.55; stroke: ${v("--line-strong", "#9aa3b2")}; stroke-dasharray: 6 4; stroke-width: 1.4; }
    .topo-site-label { font-size: 12px; font-weight: 700; fill: ${v("--text-2", "#475569")}; }
    .topo-node .body { fill: ${v("--surface", "#ffffff")}; stroke: ${v("--idle", "#64748b")}; stroke-width: 2; }
    .topo-node.up .body { stroke: ${v("--up", "#16803d")}; }
    .topo-node.degraded .body { stroke: ${v("--warn", "#b45309")}; }
    .topo-node.down .body { stroke: ${v("--down", "#b91c1c")}; fill: ${v("--down-soft", "#fee2e2")}; }
    .topo-node.pending .body { stroke: ${v("--idle", "#64748b")}; stroke-dasharray: 4 3; }
    .topo-node.neighbor .body { stroke: ${v("--line-strong", "#9aa3b2")}; stroke-dasharray: 3 3; }
    .topo-node .halo { fill: none; stroke: ${v("--warn", "#b45309")}; stroke-opacity: 0.35; stroke-width: 4; }
    .topo-node .glyph { fill: none; stroke: ${v("--text-2", "#475569")}; stroke-width: 1.6; stroke-linecap: round; }
    .topo-node .glyph-dot { fill: ${v("--text-3", "#64748b")}; }
    .topo-label { font-size: 12px; font-weight: 600; fill: ${v("--text", "#0f172a")}; paint-order: stroke; stroke: ${v("--surface-2", "#f6f7f9")}; stroke-width: 4px; }
    .topo-sub { font-size: 10.5px; fill: ${v("--text-3", "#64748b")}; font-family: ui-monospace, monospace; paint-order: stroke; stroke: ${v("--surface-2", "#f6f7f9")}; stroke-width: 4px; }
    .topo-edge-label { font-size: 10.5px; fill: ${v("--text-2", "#475569")}; font-family: ui-monospace, monospace; paint-order: stroke; stroke: ${v("--surface-2", "#f6f7f9")}; stroke-width: 4px; }
  `;
  clone.insertBefore(style, clone.firstChild);
  clone.querySelectorAll(".topo-edge-hit").forEach((n) => n.remove());
  return new XMLSerializer().serializeToString(clone);
}
