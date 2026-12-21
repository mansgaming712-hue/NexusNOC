import { useEffect, useMemo, useRef, useState } from "react";
import { navigate } from "../lib/router";
import { dateTime, pct } from "../lib/format";
import { getLang, t } from "../lib/i18n";
import { buildTopology, type MapEdge, type MapNode, type TopoDevice } from "../lib/topology";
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

function short(s: string, max = 22) {
  return s.length > max ? s.slice(0, max - 1) + "…" : s;
}

/** Interactive neighbor map: drag to pan, wheel or buttons to zoom, select a node for its links. */
export function TopologyMap({ devices }: { devices: TopoDevice[] }) {
  const lang = getLang();
  const map = useMemo(() => buildTopology(devices), [devices, lang]);
  const byKey = useMemo(() => new Map(map.nodes.map((n) => [n.key, n])), [map]);
  const [view, setView] = useState({ x: 0, y: 0, k: 1 });
  const [sel, setSel] = useState<string | null>(null);
  const svg = useRef<SVGSVGElement>(null);
  const drag = useRef<{ x: number; y: number; vx: number; vy: number; moved: boolean } | null>(null);

  const { minX, minY, maxX, maxY } = map.bounds;
  const vbw = Math.max(480, maxX - minX + PAD * 2), vbh = Math.max(360, maxY - minY + PAD * 2);
  const cx = (minX + maxX) / 2, cy = (minY + maxY) / 2;
  const vb = { x: cx - vbw / 2, y: cy - vbh / 2, w: vbw, h: vbh };

  // Keep the user's pan and zoom across refreshes; reset only when the set of nodes changes.
  const shape = map.nodes.map((n) => n.key).join(",");
  useEffect(() => setView({ x: 0, y: 0, k: 1 }), [shape]);
  useEffect(() => {
    if (sel && !byKey.has(sel)) setSel(null);
  }, [byKey, sel]);

  useEffect(() => {
    const el = svg.current;
    if (!el) return;
    const wheel = (e: WheelEvent) => {
      if (!e.ctrlKey && !e.metaKey && !e.altKey) return; // plain wheel keeps scrolling the page
      e.preventDefault();
      setView((v) => ({ ...v, k: Math.min(MAX_K, Math.max(MIN_K, v.k * (e.deltaY < 0 ? 1.15 : 1 / 1.15))) }));
    };
    el.addEventListener("wheel", wheel, { passive: false });
    return () => el.removeEventListener("wheel", wheel);
  }, []);

  // The SVG letterboxes the viewBox ("meet"), so one screen pixel covers the larger of the two ratios.
  const unit = () => {
    const el = svg.current;
    return el ? Math.max(vb.w / Math.max(1, el.clientWidth), vb.h / Math.max(1, el.clientHeight)) : 1;
  };
  // Bring a node into view when it gets keyboard focus, so Tab never lands off-screen.
  const reveal = (n: MapNode, target: Element) => {
    if (!target.matches(":focus-visible")) return;
    setView((v) => ({ ...v, x: -v.k * (n.x - cx), y: -v.k * (n.y - cy) }));
  };
  const zoom = (f: number) => setView((v) => ({ ...v, k: Math.min(MAX_K, Math.max(MIN_K, v.k * f)) }));
  const selected = sel ? byKey.get(sel) : undefined;
  const links = selected ? map.edges.filter((e) => e.from === selected.key || e.to === selected.key) : [];
  const touches = (e: MapEdge) => !selected || e.from === selected.key || e.to === selected.key;
  const downLinks = map.edges.filter((e) => e.oper === "down").length;
  const neighbors = map.nodes.filter((n) => n.deviceId === undefined).length;

  function activate(n: MapNode) {
    setSel((s) => (s === n.key ? null : n.key));
  }

  return (
    <div className="topo">
      <div className="topo-stats" role="list">
        <div role="listitem"><b>{devices.length}</b> {t("enrolled devices")}</div>
        <div role="listitem"><b>{neighbors}</b> {t("reported neighbors")}</div>
        <div role="listitem"><b>{map.edges.length}</b> {t("reported links")}</div>
        <div role="listitem" className={downLinks ? "bad" : undefined}><b>{downLinks}</b> {t("links on a down interface")}</div>
      </div>
      <div className="topo-wrap">
        <div className="topo-canvas">
          <div className="topo-tools" role="toolbar" aria-label={t("Map controls")}>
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
              if (e.button !== 0 || (e.target as Element).closest(".topo-node")) return;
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
              if (drag.current && !drag.current.moved) setSel(null);
              drag.current = null;
            }}
            onLostPointerCapture={() => (drag.current = null)}
          >
            <g transform={`translate(${view.x} ${view.y}) translate(${cx} ${cy}) scale(${view.k}) translate(${-cx} ${-cy})`}>
              {map.edges.map((e) => {
                const a = byKey.get(e.from)!, b = byKey.get(e.to)!;
                return (
                  <g key={e.key} className={"topo-edge " + e.oper + (touches(e) ? "" : " dim") + (selected && touches(e) ? " hot" : "")}>
                    <line x1={a.x} y1={a.y} x2={b.x} y2={b.y}>
                      <title>{`${e.protocol} · ${a.label} ${e.localPort} → ${b.label} ${e.remotePort}`}</title>
                    </line>
                    {selected && touches(e) && (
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
                    className={"topo-node " + n.status + (sel === n.key ? " sel" : "") + (selected && sel !== n.key && !links.some((l) => l.from === n.key || l.to === n.key) ? " dim" : "")}
                    transform={`translate(${n.x} ${n.y})`}
                    role="button"
                    tabIndex={0}
                    aria-pressed={sel === n.key}
                    aria-label={`${n.label}, ${statusText(n)}`}
                    onClick={() => activate(n)}
                    onDoubleClick={() => device && navigate("/snmp/" + n.deviceId)}
                    onFocus={(e) => reveal(n, e.currentTarget)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        activate(n);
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
            <span><i className="ll down" /> {t("Local interface down")}</span>
            <span className="faint">{t("Drag to pan · Ctrl + wheel to zoom · double-click a device to open it")}</span>
          </div>
        </div>
        <aside className="topo-side" aria-live="polite">
          {selected ? (
            <>
              <div className="row">
                <span className={"dot " + (selected.status === "neighbor" ? "paused" : selected.status)} aria-hidden="true" />
                <h3 className="ellipsis">{selected.label}</h3>
              </div>
              <p className="small muted">{statusText(selected)}</p>
              {selected.sub && <p className="small mono">{selected.sub}</p>}
              {selected.deviceId !== undefined ? (
                <>
                  <p className="small">{(() => { const d = devices.find((x) => x.id === selected.deviceId); return d?.observed_ms ? t("Last successful poll {when}", { when: dateTime(d.observed_ms) }) : t("Awaiting first measurement"); })()}</p>
                  <a className="btn sm" href={"#/snmp/" + selected.deviceId}>{t("Open device interfaces")}</a>
                </>
              ) : (
                <p className="small">{t("Reported by {names}. NexusNOC does not poll this neighbor.", { names: selected.reporters.map((r) => byKey.get("d" + r)?.label ?? "#" + r).join(", ") })}</p>
              )}
              <h4>{t("Links ({n})", { n: links.length })}</h4>
              <ul className="topo-links">
                {links.map((l) => {
                  const other = byKey.get(l.from === selected.key ? l.to : l.from)!;
                  return (
                    <li key={l.key}>
                      <div className="row">
                        <span className={"tag-proto " + l.protocol.toLowerCase()}>{l.protocol}</span>
                        <button className="linkish ellipsis" onClick={() => setSel(other.key)}>{other.label}</button>
                      </div>
                      <div className="small muted">
                        {byKey.get("d" + l.reporter)?.label} {l.localPort} → {l.remotePort}
                      </div>
                      {l.protocol === "CDP" && (
                        <div className="small">
                          {l.oper === "down" ? <span className="bad">{t("Local interface down")}</span> : l.oper === "up" ? t("Local interface up") : t("Interface state unavailable")} · {t("In")} {pct(l.inPct)} · {t("Out")} {pct(l.outPct)}
                          {l.ifIndex !== undefined && <> · <a href={"#/snmp/" + l.reporter + "/interfaces/" + l.ifIndex}>{t("Interface")}</a></>}
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            </>
          ) : (
            <div className="topo-hint">
              <Icon name="topology" size={28} />
              <p>{t("Select a device or neighbor to see the links it reported.")}</p>
              <p className="small faint">{t("Each line is one LLDP or CDP row from an enrolled device. Neighbors are never enrolled automatically.")}</p>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
