import { useEffect, useMemo, useRef, useState } from "react";
import { navigate } from "../lib/router";
import { dateTime, pct } from "../lib/format";
import { getLang, t } from "../lib/i18n";
import { buildTopology, serializeTopologySVG, type MapEdge, type MapNode, type TopoDevice } from "../lib/topology";
import { Icon } from "./Icons";

const PAD = 120;
const MIN_K = 0.4;
const MAX_K = 3;

function statusText(n: MapNode): string {
  if (n.status === "neighbor") return t("Reported neighbor, not enrolled");
  if (n.status === "up") return t("Polling");
  if (n.status === "degraded") return t("Polling, {n} active incidents", { n: n.incidents });
  if (n.status === "pending") return t("Awaiting first poll");
  return t("Poll failing");
}

function utilText(e: MapEdge): string {
  if (e.utilLevel === "down") return t("Local interface down");
  if (e.utilLevel === "high") return t("High utilization (≥80%)");
  if (e.utilLevel === "med") return t("Elevated utilization (50–80%)");
  if (e.utilLevel === "low") return t("Normal utilization (<50%)");
  return t("Utilization unavailable");
}

function short(s: string, max = 22) {
  return s.length > max ? s.slice(0, max - 1) + "…" : s;
}

function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Interactive neighbor map: drag to pan, wheel/buttons to zoom, select a device or link, group by site, export SVG/PNG. */
export function TopologyMap({ devices }: { devices: TopoDevice[] }) {
  const lang = getLang();
  const [groupBySite, setGroupBySite] = useState(false);
  const [layoutGen, setLayoutGen] = useState(0);
  const prevPositions = useRef<Map<string, { x: number; y: number }>>(new Map());
  const lastMode = useRef<{ groupBySite: boolean; layoutGen: number }>({ groupBySite: false, layoutGen: 0 });

  // Reset cached coordinates only when explicitly asked or toggling site grouping.
  if (lastMode.current.groupBySite !== groupBySite || lastMode.current.layoutGen !== layoutGen) {
    prevPositions.current = new Map();
    lastMode.current = { groupBySite, layoutGen };
  }

  const map = useMemo(
    () => buildTopology(devices, { groupBySite, prevPositions: prevPositions.current }),
    [devices, lang, groupBySite, layoutGen],
  );
  useEffect(() => {
    const next = new Map<string, { x: number; y: number }>();
    for (const n of map.nodes) next.set(n.key, { x: n.x, y: n.y });
    prevPositions.current = next;
  }, [map]);

  const byKey = useMemo(() => new Map(map.nodes.map((n) => [n.key, n])), [map]);
  const edgeByKey = useMemo(() => new Map(map.edges.map((e) => [e.key, e])), [map]);
  const [view, setView] = useState({ x: 0, y: 0, k: 1 });
  const [selNode, setSelNode] = useState<string | null>(null);
  const [selEdge, setSelEdge] = useState<string | null>(null);
  const svg = useRef<SVGSVGElement>(null);
  const drag = useRef<{ x: number; y: number; vx: number; vy: number; moved: boolean } | null>(null);

  const { minX, minY, maxX, maxY } = map.bounds;
  const vbw = Math.max(480, maxX - minX + PAD * 2),
    vbh = Math.max(360, maxY - minY + PAD * 2);
  const cx = (minX + maxX) / 2,
    cy = (minY + maxY) / 2;
  const vb = { x: cx - vbw / 2, y: cy - vbh / 2, w: vbw, h: vbh };

  useEffect(() => {
    if (selNode && !byKey.has(selNode)) setSelNode(null);
  }, [byKey, selNode]);
  useEffect(() => {
    if (selEdge && !edgeByKey.has(selEdge)) setSelEdge(null);
  }, [edgeByKey, selEdge]);

  useEffect(() => {
    const el = svg.current;
    if (!el) return;
    const wheel = (e: WheelEvent) => {
      if (!e.ctrlKey && !e.metaKey && !e.altKey) return;
      e.preventDefault();
      setView((v) => ({ ...v, k: Math.min(MAX_K, Math.max(MIN_K, v.k * (e.deltaY < 0 ? 1.15 : 1 / 1.15))) }));
    };
    el.addEventListener("wheel", wheel, { passive: false });
    return () => el.removeEventListener("wheel", wheel);
  }, []);

  const unit = () => {
    const el = svg.current;
    return el ? Math.max(vb.w / Math.max(1, el.clientWidth), vb.h / Math.max(1, el.clientHeight)) : 1;
  };
  const reveal = (n: MapNode, target: Element) => {
    if (!target.matches(":focus-visible")) return;
    setView((v) => ({ ...v, x: -v.k * (n.x - cx), y: -v.k * (n.y - cy) }));
  };
  const zoom = (f: number) => setView((v) => ({ ...v, k: Math.min(MAX_K, Math.max(MIN_K, v.k * f)) }));

  const selected = selNode ? byKey.get(selNode) : undefined;
  const selectedEdge = selEdge ? edgeByKey.get(selEdge) : undefined;
  const links = selected ? map.edges.filter((e) => e.from === selected.key || e.to === selected.key) : [];
  const edgeActive = (e: MapEdge) => {
    if (selectedEdge) return e.key === selectedEdge.key;
    if (selected) return e.from === selected.key || e.to === selected.key;
    return true;
  };
  const nodeActive = (n: MapNode) => {
    if (selectedEdge) return n.key === selectedEdge.from || n.key === selectedEdge.to;
    if (selected) return selNode === n.key || links.some((l) => l.from === n.key || l.to === n.key);
    return true;
  };

  const downLinks = map.edges.filter((e) => e.utilLevel === "down").length;
  const highLinks = map.edges.filter((e) => e.utilLevel === "high").length;
  const neighbors = map.nodes.filter((n) => n.deviceId === undefined).length;

  function activateNode(n: MapNode) {
    setSelEdge(null);
    setSelNode((s) => (s === n.key ? null : n.key));
  }
  function activateEdge(e: MapEdge) {
    setSelNode(null);
    setSelEdge((s) => (s === e.key ? null : e.key));
  }
  function openEdgeTarget(e: MapEdge) {
    if (e.ifIndex !== undefined) navigate(`/snmp/${e.reporter}/interfaces/${e.ifIndex}`);
    else navigate(`/snmp/${e.reporter}`);
  }
  function resetLayout() {
    prevPositions.current = new Map();
    setLayoutGen((g) => g + 1);
    setView({ x: 0, y: 0, k: 1 });
  }
  function exportSVG() {
    if (!svg.current) return;
    const xml = serializeTopologySVG(svg.current);
    downloadBlob(new Blob([xml], { type: "image/svg+xml;charset=utf-8" }), "noctower-topology.svg");
  }
  function exportPNG() {
    if (!svg.current) return;
    const xml = serializeTopologySVG(svg.current);
    const w = Math.max(480, Math.round(vb.w));
    const h = Math.max(360, Math.round(vb.h));
    const img = new Image();
    const url = URL.createObjectURL(new Blob([xml], { type: "image/svg+xml;charset=utf-8" }));
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = w * 2;
      canvas.height = h * 2;
      const ctx = canvas.getContext("2d");
      if (ctx) {
        ctx.scale(2, 2);
        ctx.drawImage(img, 0, 0, w, h);
        canvas.toBlob((blob) => {
          if (blob) downloadBlob(blob, "noctower-topology.png");
        }, "image/png");
      }
      URL.revokeObjectURL(url);
    };
    img.onerror = () => URL.revokeObjectURL(url);
    img.src = url;
  }

  return (
    <div className="topo">
      <div className="topo-stats" role="list">
        <div role="listitem"><b>{devices.length}</b> {t("enrolled devices")}</div>
        <div role="listitem"><b>{neighbors}</b> {t("reported neighbors")}</div>
        <div role="listitem"><b>{map.edges.length}</b> {t("reported links")}</div>
        <div role="listitem" className={downLinks || highLinks ? "bad" : undefined}>
          <b>{downLinks}</b> {t("links on a down interface")}
        </div>
      </div>
      <div className="topo-wrap">
        <div className="topo-canvas">
          <div className="topo-tools" role="toolbar" aria-label={t("Map controls")}>
            <button
              className={"btn sm " + (groupBySite ? "primary" : "ghost")}
              aria-pressed={groupBySite}
              onClick={() => {
                setGroupBySite((v) => !v);
                setView({ x: 0, y: 0, k: 1 });
              }}
            >
              {t("Group by site")}
            </button>
            <button className="btn sm ghost" onClick={resetLayout} title={t("Reset layout")}>
              {t("Reset layout")}
            </button>
            <button className="btn sm ghost" onClick={exportSVG} title={t("Export SVG")}>
              SVG
            </button>
            <button className="btn sm ghost" onClick={exportPNG} title={t("Export PNG")}>
              PNG
            </button>
            <button className="btn sm ghost" onClick={() => zoom(1.25)} aria-label={t("Zoom in")} title={t("Zoom in")}><Icon name="zoomIn" /></button>
            <button className="btn sm ghost" onClick={() => zoom(0.8)} aria-label={t("Zoom out")} title={t("Zoom out")}><Icon name="zoomOut" /></button>
            <button className="btn sm ghost" onClick={() => setView({ x: 0, y: 0, k: 1 })} aria-label={t("Fit to view")} title={t("Fit to view")}><Icon name="fit" /></button>
            <span className="small faint">{Math.round(view.k * 100)}%</span>
          </div>
          <svg
            ref={svg}
            className="topo-svg"
            viewBox={`${vb.x} ${vb.y} ${vb.w} ${vb.h}`}
            role="group"
            aria-label={t("Topology map of {n} enrolled devices", { n: devices.length })}
            onPointerDown={(e) => {
              if (e.button !== 0 || (e.target as Element).closest(".topo-node, .topo-edge")) return;
              drag.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y, moved: false };
              e.currentTarget.setPointerCapture(e.pointerId);
            }}
            onPointerMove={(e) => {
              const d = drag.current;
              if (!d) return;
              const u = unit();
              if (Math.abs(e.clientX - d.x) + Math.abs(e.clientY - d.y) > 3) d.moved = true;
              setView((v) => ({ ...v, x: d.vx + (e.clientX - d.x) * u, y: d.vy + (e.clientY - d.y) * u }));
            }}
            onPointerUp={() => {
              if (drag.current && !drag.current.moved) {
                setSelNode(null);
                setSelEdge(null);
              }
              drag.current = null;
            }}
            onLostPointerCapture={() => (drag.current = null)}
          >
            <g transform={`translate(${view.x} ${view.y}) translate(${cx} ${cy}) scale(${view.k}) translate(${-cx} ${-cy})`}>
              {map.sites.map((s) => (
                <g key={s.key}>
                  <rect x={s.x} y={s.y} width={s.w} height={s.h} rx={12} className="topo-site-box" />
                  <text x={s.x + 12} y={s.y + 20} className="topo-site-label">{s.name}</text>
                </g>
              ))}
              {map.edges.map((e) => {
                const a = byKey.get(e.from)!,
                  b = byKey.get(e.to)!;
                const active = edgeActive(e);
                const hot = Boolean((selected || selectedEdge) && active);
                return (
                  <g
                    key={e.key}
                    className={"topo-edge " + e.utilLevel + (active ? "" : " dim") + (hot ? " hot" : "")}
                    role="button"
                    tabIndex={0}
                    aria-label={`${e.protocol} link ${a.label} ${e.localPort} to ${b.label} ${e.remotePort}, ${utilText(e)}`}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      activateEdge(e);
                    }}
                    onDoubleClick={(ev) => {
                      ev.stopPropagation();
                      openEdgeTarget(e);
                    }}
                    onKeyDown={(ev) => {
                      if (ev.key === "Enter" || ev.key === " ") {
                        ev.preventDefault();
                        activateEdge(e);
                      }
                    }}
                  >
                    <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} className="topo-edge-hit" strokeWidth={14} />
                    <line x1={a.x} y1={a.y} x2={b.x} y2={b.y}>
                      <title>{`${e.protocol} · ${a.label} ${e.localPort} → ${b.label} ${e.remotePort} · ${utilText(e)}`}</title>
                    </line>
                    {hot && (
                      <text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 - 6} textAnchor="middle" className="topo-edge-label">
                        {e.protocol} · {short(e.localPort, 16)}
                      </text>
                    )}
                  </g>
                );
              })}
              {map.nodes.map((n) => {
                const device = n.deviceId !== undefined;
                const r = device ? 24 : 15;
                return (
                  <g
                    key={n.key}
                    className={"topo-node " + n.status + (selNode === n.key ? " sel" : "") + (nodeActive(n) ? "" : " dim")}
                    transform={`translate(${n.x} ${n.y})`}
                    role="button"
                    tabIndex={0}
                    aria-pressed={selNode === n.key}
                    aria-label={`${n.label}, ${statusText(n)}`}
                    onClick={() => activateNode(n)}
                    onDoubleClick={() => device && navigate("/snmp/" + n.deviceId)}
                    onFocus={(e) => reveal(n, e.currentTarget)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        activateNode(n);
                      }
                    }}
                  >
                    {n.status === "degraded" && <circle r={r + 6} className="halo" />}
                    <circle r={r} className="body" />
                    {device ? (
                      <path className="glyph" d="M-10 -5h20v10h-20zM-6 0h1M-2 0h1M2 0h1M6 0h1" />
                    ) : (
                      <circle r={4} className="glyph-dot" />
                    )}
                    <text y={r + 15} textAnchor="middle" className="topo-label">{short(n.label)}</text>
                    {device && <text y={r + 29} textAnchor="middle" className="topo-sub">{short(n.sub, 26)}</text>}
                  </g>
                );
              })}
            </g>
          </svg>
          <div className="topo-legend small">
            <span><i className="lg up" /> {t("Polling")}</span>
            <span><i className="lg degraded" /> {t("Active incidents")}</span>
            <span><i className="lg down" /> {t("Poll failing")}</span>
            <span><i className="lg neighbor" /> {t("Reported neighbor")}</span>
            <span><i className="ll low" /> {t("<50% utilization")}</span>
            <span><i className="ll med" /> {t("50–80%")}</span>
            <span><i className="ll high" /> {t("≥80%")}</span>
            <span><i className="ll down" /> {t("Local interface down")}</span>
            <span className="faint">{t("Drag to pan · Ctrl + wheel to zoom · click or double-click a device or link to open it")}</span>
          </div>
        </div>
        <aside className="topo-side" aria-live="polite">
          {selectedEdge ? (
            <>
              <div className="row">
                <span className={"tag-proto " + selectedEdge.protocol.toLowerCase()}>{selectedEdge.protocol}</span>
                <h3 className="ellipsis">{t("Link details")}</h3>
              </div>
              <p className="small">{utilText(selectedEdge)}</p>
              <p className="small mono">
                {byKey.get(selectedEdge.from)?.label} ({selectedEdge.localPort}) → {byKey.get(selectedEdge.to)?.label} ({selectedEdge.remotePort})
              </p>
              <p className="small">
                {t("In")} {pct(selectedEdge.inPct)} · {t("Out")} {pct(selectedEdge.outPct)}
              </p>
              <div className="row">
                {selectedEdge.ifIndex !== undefined ? (
                  <a className="btn sm primary" href={`#/snmp/${selectedEdge.reporter}/interfaces/${selectedEdge.ifIndex}`}>
                    {t("Open interface")}
                  </a>
                ) : (
                  <a className="btn sm primary" href={`#/snmp/${selectedEdge.reporter}`}>
                    {t("Open device")}
                  </a>
                )}
              </div>
            </>
          ) : selected ? (
            <>
              <div className="row">
                <span className={"dot " + (selected.status === "neighbor" ? "paused" : selected.status)} aria-hidden="true" />
                <h3 className="ellipsis">{selected.label}</h3>
              </div>
              <p className="small muted">{statusText(selected)}</p>
              {selected.sub && <p className="small mono">{selected.sub}</p>}
              {selected.deviceId !== undefined ? (
                <>
                  <p className="small muted">{t("Site")}: {selected.siteName}</p>
                  <p className="small">{(() => { const d = devices.find((x) => x.id === selected.deviceId); return d?.observed_ms ? t("Last successful poll {when}", { when: dateTime(d.observed_ms) }) : t("Awaiting first measurement"); })()}</p>
                  <a className="btn sm primary" href={"#/snmp/" + selected.deviceId}>{t("Open device")}</a>
                </>
              ) : (
                <p className="small">{t("Reported by {names}. NocTower does not poll this neighbor.", { names: selected.reporters.map((r) => byKey.get("d" + r)?.label ?? "#" + r).join(", ") })}</p>
              )}
              <h4>{t("Links ({n})", { n: links.length })}</h4>
              <ul className="topo-links">
                {links.map((l) => {
                  const other = byKey.get(l.from === selected.key ? l.to : l.from)!;
                  return (
                    <li key={l.key}>
                      <div className="row">
                        <span className={"tag-proto " + l.protocol.toLowerCase()}>{l.protocol}</span>
                        <button className="linkish ellipsis" onClick={() => setSelNode(other.key)}>{other.label}</button>
                      </div>
                      <div className="small muted">
                        {byKey.get("d" + l.reporter)?.label} {l.localPort} → {l.remotePort}
                      </div>
                      <div className="small">
                        {l.oper === "down" ? <span className="bad">{t("Local interface down")}</span> : l.oper === "up" ? t("Local interface up") : t("Interface state unavailable")} · {t("In")} {pct(l.inPct)} · {t("Out")} {pct(l.outPct)}
                        {l.ifIndex !== undefined && <> · <a href={"#/snmp/" + l.reporter + "/interfaces/" + l.ifIndex}>{t("Interface")}</a></>}
                      </div>
                    </li>
                  );
                })}
              </ul>
            </>
          ) : (
            <div className="topo-hint">
              <Icon name="topology" size={28} />
              <p>{t("Select a device, neighbor or link to inspect details.")}</p>
              <p className="small faint">{t("Each line is one LLDP or CDP row from an enrolled device. Neighbors are never enrolled automatically.")}</p>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
