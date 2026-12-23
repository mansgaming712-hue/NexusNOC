import { describe, expect, it } from "vitest";
import { buildTopology, deviceStatus, edgeUtilLevel, portLabel, type TopoDevice } from "./topology";

const hex = (s: string) => [...s].map((c) => c.charCodeAt(0).toString(16).padStart(2, "0")).join("");

function device(id: number, name: string, extra: Partial<TopoDevice> = {}): TopoDevice {
  return { id, name, address: "192.0.2." + id, poll_state: "available", observed_ms: 1, active_incidents: 0, neighbors: null, cdp_neighbors: null, ...extra };
}

describe("topology map", () => {
  it("maps poll state and incidents to node status", () => {
    expect(deviceStatus({ poll_state: "available", active_incidents: 0 })).toBe("up");
    expect(deviceStatus({ poll_state: "available", active_incidents: 2 })).toBe("degraded");
    expect(deviceStatus({ poll_state: "pending", active_incidents: 0 })).toBe("pending");
    expect(deviceStatus({ poll_state: "poll_failed", active_incidents: 0 })).toBe("down");
  });

  it("reads printable port IDs and formats MAC chassis IDs", () => {
    expect(portLabel(5, hex("Gi0/1"))).toBe("Gi0/1");
    expect(portLabel(3, "001122aabbcc")).toBe("00:11:22:aa:bb:cc");
    expect(portLabel(7, "")).toBe("unknown");
  });

  it("keeps one node per neighbor and joins a neighbor to the enrolled device with the same name", () => {
    const core = device(1, "core-sw", {
      neighbors: [
        { local_port: 1, chassis_type: 4, chassis_id_hex: "001122aabbcc", port_type: 5, port_id_hex: hex("ge-0/0/1"), system_name: "Edge-RTR" },
        { local_port: 2, chassis_type: 4, chassis_id_hex: "001122aabbcd", port_type: 5, port_id_hex: hex("eth0"), system_name: "ap-lobby" },
      ],
      cdp_neighbors: [{ if_index: 3, device_id: "ap-lobby", remote_port: "Gig0", interface: "Gi1/0/3", oper_status: 2, in_pct: null, out_pct: 1.5 }],
    });
    const edge = device(2, "edge-rtr", { poll_state: "poll_failed" });
    const m = buildTopology([core, edge]);
    expect(m.nodes.map((n) => n.key).sort()).toEqual(["d1", "d2", "n:ap-lobby"]);
    expect(m.edges).toHaveLength(3);
    const toEdge = m.edges.find((e) => e.to === "d2")!;
    expect(toEdge).toMatchObject({ protocol: "LLDP", reporter: 1, localPort: "port 1", remotePort: "ge-0/0/1" });
    const cdp = m.edges.find((e) => e.protocol === "CDP")!;
    expect(cdp).toMatchObject({ oper: "down", inPct: null, outPct: 1.5, ifIndex: 3 });
    expect(m.nodes.find((n) => n.key === "d2")!.status).toBe("down");
    expect(m.nodes.find((n) => n.key === "n:ap-lobby")!.reporters).toEqual([1]);
  });

  it("ignores a device reporting itself and never invents values", () => {
    const m = buildTopology([device(1, "sw", { neighbors: [{ local_port: 1, chassis_type: 4, chassis_id_hex: "00", port_type: 5, port_id_hex: "", system_name: "SW" }] })]);
    expect(m.edges).toEqual([]);
    expect(m.nodes).toHaveLength(1);
  });

  it("lays out the same input the same way without overlapping nodes", () => {
    const many = Array.from({ length: 6 }, (_, i) => ({ local_port: i, chassis_type: 4, chassis_id_hex: "0a0b0c0d0e0" + i, port_type: 5, port_id_hex: "", system_name: "leaf-" + i }));
    const input = [device(1, "spine-a", { neighbors: many }), device(2, "spine-b", { neighbors: many.slice(0, 3) })];
    const a = buildTopology(input), b = buildTopology(input);
    expect(a.nodes.map((n) => [n.key, n.x, n.y])).toEqual(b.nodes.map((n) => [n.key, n.x, n.y]));
    for (const n of a.nodes) for (const o of a.nodes) if (n !== o) expect(Math.hypot(n.x - o.x, n.y - o.y), n.key + " vs " + o.key).toBeGreaterThan(30);
    expect(a.nodes.find((n) => n.key === "n:leaf-0")!.reporters).toEqual([1, 2]);
  });
  it("keeps unnamed neighbors apart when their chassis IDs share a long prefix or are empty", () => {
    const sw = device(1, "access-sw", {
      neighbors: [
        { local_port: 1, chassis_type: 7, chassis_id_hex: hex("phone-SEP0001"), port_type: 5, port_id_hex: hex("port1"), system_name: "" },
        { local_port: 2, chassis_type: 7, chassis_id_hex: hex("phone-SEP0002"), port_type: 5, port_id_hex: hex("port1"), system_name: "" },
        { local_port: 3, chassis_type: 7, chassis_id_hex: "", port_type: 5, port_id_hex: "", system_name: "" },
        { local_port: 4, chassis_type: 7, chassis_id_hex: "", port_type: 5, port_id_hex: "", system_name: "" },
      ],
    });
    const m = buildTopology([sw]);
    expect(m.nodes.filter((n) => n.deviceId === undefined)).toHaveLength(4);
    expect(m.edges).toHaveLength(4);
    expect(m.nodes.find((n) => n.key === "lldp:1:3" || n.key === "n:lldp:1:3")!.label).toBe("Unnamed neighbor");
  });

  it("classifies live link status and utilization thresholds", () => {
    expect(edgeUtilLevel("down", 95, 95)).toBe("down");
    expect(edgeUtilLevel("up", 82, 10)).toBe("high");
    expect(edgeUtilLevel("up", 20, 65)).toBe("med");
    expect(edgeUtilLevel("up", 12, 15)).toBe("low");
    expect(edgeUtilLevel("up", null, null)).toBe("low");
    expect(edgeUtilLevel("unknown", null, null)).toBe("unknown");
  });

  it("groups devices by site and preserves positions across refreshes", () => {
    const a = device(1, "core-a", {
      site_id: 10,
      site_name: "Site Alpha",
      neighbors: [{ local_port: 1, chassis_type: 4, chassis_id_hex: "001122aabbcc", port_type: 5, port_id_hex: hex("Gi0/1"), system_name: "leaf-a", interface: "Gi1/0/1", oper_status: 1, in_pct: 88, out_pct: 20, if_index: 1 }],
    });
    const b = device(2, "core-b", { site_id: 20, site_name: "Site Beta" });
    const first = buildTopology([a, b], { groupBySite: true });
    expect(first.sites.map((s) => s.name)).toEqual(["Site Alpha", "Site Beta"]);
    const edge = first.edges[0];
    expect(edge).toMatchObject({ protocol: "LLDP", utilLevel: "high", ifIndex: 1, localPort: "Gi1/0/1" });

    // Preserve previous positions when a new device joins on refresh.
    const prev = new Map(first.nodes.map((n) => [n.key, { x: n.x, y: n.y }]));
    const c = device(3, "core-c", { site_id: 20, site_name: "Site Beta" });
    const refreshed = buildTopology([a, b, c], { groupBySite: true, prevPositions: prev });
    const d1Before = first.nodes.find((n) => n.key === "d1")!;
    const d1After = refreshed.nodes.find((n) => n.key === "d1")!;
    expect([d1After.x, d1After.y]).toEqual([d1Before.x, d1Before.y]);
  });
});
