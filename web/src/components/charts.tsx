// Charts drawn as plain SVG. A lost probe is a red tick on the baseline, a gap
// with no data is a grey band. Nothing is interpolated across missing data.
import { useMemo, useState } from "react";
import type { Point, Rollup } from "../lib/types";
import { bitRate, clockTime, ms, niceMax, pct } from "../lib/format";
import { t } from "../lib/i18n";

export function Sparkline({ points, width = 220, height = 34 }: { points: Point[]; width?: number; height?: number }) {
  const d = useMemo(() => {
    const ok = points.filter((p) => p.ok && p.ms !== undefined);
    if (points.length < 2) return null;
    const max = niceMax(Math.max(...ok.map((p) => p.ms as number), 0.001));
    const n = points.length;
    const x = (i: number) => (i / (n - 1)) * width;
    const y = (v: number) => height - 3 - (v / max) * (height - 6);
    let path = "";
    let pen = false;
    const losses: number[] = [];
    points.forEach((p, i) => {
      if (!p.ok || p.ms === undefined) {
        losses.push(x(i));
        pen = false;
        return;
      }
      path += `${pen ? "L" : "M"}${x(i).toFixed(1)},${y(p.ms).toFixed(1)}`;
      pen = true;
    });
    return { path, losses };
  }, [points, width, height]);
  if (!d) return <svg className="spark" width={width} height={height} aria-hidden="true" />;
  return (
    <svg className="spark" width="100%" height={height} viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" aria-hidden="true">
      <path className="line" d={d.path} vectorEffect="non-scaling-stroke" />
      {d.losses.map((lx, i) => (
        <rect key={i} className="loss" x={lx - 0.75} y={height - 6} width={1.5} height={6} />
      ))}
    </svg>
  );
}

interface Series {
  t: number;
  ms: number | null; // avg or single value
  lo?: number | null;
  hi?: number | null;
  lossPct: number | null; // null = no data at all
}

function fromPoints(points: Point[]): Series[] {
  return points.map((p) => ({ t: p.t, ms: p.ok ? (p.ms ?? null) : null, lossPct: p.ok ? 0 : 100 }));
}

function fromRollups(r: Rollup[]): Series[] {
  return r.map((x) => ({
    t: x.bucket,
    ms: x.avg_us === null ? null : x.avg_us / 1000,
    lo: x.min_us === null ? null : x.min_us / 1000,
    hi: x.p95_us === null ? null : x.p95_us / 1000,
    lossPct: x.sent > 0 ? ((x.sent - x.recv) / x.sent) * 100 : null,
  }));
}

export function LatencyChart({ points, rollups, height = 180, from, to, bucketMs }: { points?: Point[]; rollups?: Rollup[]; height?: number; from?: number; to?: number; bucketMs?: number }) {
  const W = 800;
  const H = height;
  const padL = 44;
  const padB = 20;
  const series = useMemo(() => (rollups ? fromRollups(rollups) : fromPoints(points ?? [])), [points, rollups]);
  const [hover, setHover] = useState<number | null>(null);
  if (series.length === 0) return <div className="empty small">No measurements in this period yet.</div>;
  const t0 = from ?? series[0].t;
  const t1 = to ?? series[series.length - 1].t + (bucketMs ?? 0);
  const span = Math.max(1, t1 - t0);
  const vals = series.flatMap((s) => [s.ms, s.hi].filter((v): v is number => v !== null && v !== undefined));
  const max = niceMax(Math.max(0.001, ...vals));
  const x = (t: number) => padL + ((t - t0) / span) * (W - padL - 4);
  const y = (v: number) => 6 + (1 - v / max) * (H - padB - 10);
  const base = H - padB;

  let line = "";
  let pen = false;
  let band = "";
  const bandPts: { x: number; lo: number; hi: number }[] = [];
  const flushBand = () => {
    if (bandPts.length > 1) {
      band += "M" + bandPts.map((p) => `${p.x.toFixed(1)},${y(p.hi).toFixed(1)}`).join("L") + "L" + [...bandPts].reverse().map((p) => `${p.x.toFixed(1)},${y(p.lo).toFixed(1)}`).join("L") + "Z";
    }
    bandPts.length = 0;
  };
  // Gaps: spacing larger than 2.5x the usual step means no data was collected there.
  const steps = series.slice(1).map((s, i) => s.t - series[i].t).sort((a, b) => a - b);
  const step = bucketMs ?? steps[Math.floor(steps.length / 2)] ?? 0;
  const gaps: { x0: number; x1: number }[] = [];
  series.forEach((s, i) => {
    if (i > 0 && step > 0 && s.t - series[i - 1].t > step * 2.5) {
      gaps.push({ x0: x(series[i - 1].t + step), x1: x(s.t) });
      pen = false;
      flushBand();
    }
    if (s.ms === null) {
      pen = false;
      flushBand();
      return;
    }
    line += `${pen ? "L" : "M"}${x(s.t).toFixed(1)},${y(s.ms).toFixed(1)}`;
    pen = true;
    if (s.lo !== undefined && s.hi !== undefined && s.lo !== null && s.hi !== null) bandPts.push({ x: x(s.t), lo: s.lo, hi: s.hi });
  });
  flushBand();
  const ticks = [0, 0.5, 1].map((f) => f * max);
  const timeTicks = [0, 0.25, 0.5, 0.75, 1].map((f) => t0 + f * span);
  const hv = hover !== null ? series[hover] : null;

  const onMove = (e: React.MouseEvent<SVGSVGElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    const px = ((e.clientX - r.left) / r.width) * W;
    let best = 0;
    let bd = Infinity;
    series.forEach((s, i) => {
      const d = Math.abs(x(s.t) - px);
      if (d < bd) {
        bd = d;
        best = i;
      }
    });
    setHover(best);
  };

  return (
    <div>
      <svg className="chart" viewBox={`0 0 ${W} ${H}`} height={H} preserveAspectRatio="none" onMouseMove={onMove} onMouseLeave={() => setHover(null)} role="img" aria-label="Latency over time">
        {ticks.map((v) => (
          <g key={v}>
            <line className="grid-line" x1={padL} x2={W} y1={y(v)} y2={y(v)} />
            <text className="axis" x={padL - 6} y={y(v) + 3} textAnchor="end">
              {v < 10 ? v.toFixed(1) : Math.round(v)}
            </text>
          </g>
        ))}
        {gaps.map((g, i) => (
          <rect key={i} className="gap" x={g.x0} width={Math.max(1, g.x1 - g.x0)} y={6} height={base - 6} opacity={0.7} />
        ))}
        {band && <path className="band" d={band} />}
        <path className="line" d={line} vectorEffect="non-scaling-stroke" />
        {series.map((s, i) =>
          s.lossPct !== null && s.lossPct > 0 ? <rect key={i} className="loss" x={x(s.t) - 1} y={base - Math.max(3, (s.lossPct / 100) * 26)} width={2} height={Math.max(3, (s.lossPct / 100) * 26)} /> : null,
        )}
        {timeTicks.map((t, i) => (
          <text key={i} className="axis" x={x(t)} y={H - 4} textAnchor={i === 0 ? "start" : i === 4 ? "end" : "middle"}>
            {clockTime(t)}
          </text>
        ))}
        {hv && <line className="cursor" x1={x(hv.t)} x2={x(hv.t)} y1={6} y2={base} />}
      </svg>
      <div className="chart-tip" aria-live="polite">
        {hv ? (
          <>
            {new Date(hv.t).toLocaleTimeString()} · latency {ms(hv.ms)}
            {hv.hi !== undefined && hv.hi !== null && <> · p95 {ms(hv.hi)}</>} · loss {hv.lossPct === null ? "no data" : pct(hv.lossPct)}
          </>
        ) : (
          <span className="faint">Latency in ms. Red marks are lost probes; grey bands are periods with no measurements.</span>
        )}
      </div>
    </div>
  );
}

/** Horizontal bar for an availability value; missing data is drawn as such. */
export function AvailBar({ value, coverage }: { value: number | null; coverage: number | null }) {
  return (
    <div className="hop-bar" title={value === null ? "No data" : `${value.toFixed(3)}% available, ${coverage?.toFixed(1) ?? "?"}% of the period measured`}>
      {value !== null && <i style={{ width: `${100 - value}%`, marginLeft: `${value}%` }} />}
    </div>
  );
}

/** One bucket of a flow bandwidth series, as the flows API returns it. */
export interface RatePoint {
  ts_ms: number;
  bps: number;
  minutes: number;
}

/**
 * Traffic rate over time. Buckets with no flow records are grey gaps, not
 * zeros: an exporter that stopped sending is not an idle link.
 */
export function BandwidthChart({ points, from, to, stepMs, height = 180 }: { points: RatePoint[]; from: number; to: number; stepMs: number; height?: number }) {
  const W = 800;
  const H = height;
  const padL = 64;
  const padB = 20;
  const [hover, setHover] = useState<number | null>(null);
  if (points.length === 0) return <div className="empty small">{t("No flow records in this period.")}</div>;
  const span = Math.max(1, to - from);
  const max = niceMax(Math.max(1, ...points.map((p) => p.bps)));
  const x = (v: number) => padL + ((Math.min(Math.max(v, from), to) - from) / span) * (W - padL - 4);
  const y = (v: number) => 6 + (1 - v / max) * (H - padB - 10);
  const base = H - padB;
  const stepMin = Math.max(1, Math.round(stepMs / 60000));

  // Each bucket is drawn across its own width, so a lone bucket still shows.
  let line = "";
  let area = "";
  let run: { x0: number; x1: number; y: number }[] = [];
  const gaps: { x0: number; x1: number }[] = [];
  const flush = () => {
    if (run.length) {
      line += "M" + run.map((r) => `${r.x0.toFixed(1)},${r.y.toFixed(1)}L${r.x1.toFixed(1)},${r.y.toFixed(1)}`).join("L");
      area += `M${run[0].x0.toFixed(1)},${base}L` + run.map((r) => `${r.x0.toFixed(1)},${r.y.toFixed(1)}L${r.x1.toFixed(1)},${r.y.toFixed(1)}`).join("L") + `L${run[run.length - 1].x1.toFixed(1)},${base}Z`;
    }
    run = [];
  };
  let cursor = from;
  points.forEach((p) => {
    if (p.ts_ms > cursor) {
      gaps.push({ x0: x(cursor), x1: x(p.ts_ms) });
      flush();
    }
    run.push({ x0: x(p.ts_ms), x1: x(p.ts_ms + stepMs), y: y(p.bps) });
    cursor = p.ts_ms + stepMs;
  });
  flush();
  if (cursor < to) gaps.push({ x0: x(cursor), x1: x(to) });
  const ticks = [0, 0.5, 1].map((f) => f * max);
  const timeTicks = [0, 0.25, 0.5, 0.75, 1].map((f) => from + f * span);
  const hv = hover !== null ? points[hover] : null;

  const onMove = (e: React.MouseEvent<SVGSVGElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    const px = ((e.clientX - r.left) / r.width) * W;
    let best: number | null = null;
    points.forEach((p, i) => {
      if (px >= x(p.ts_ms) && px <= x(p.ts_ms + stepMs)) best = i;
    });
    setHover(best);
  };

  return (
    <div>
      <svg className="chart" viewBox={`0 0 ${W} ${H}`} height={H} preserveAspectRatio="none" onMouseMove={onMove} onMouseLeave={() => setHover(null)} role="img" aria-label={t("Bandwidth over time")}>
        {ticks.map((v) => (
          <g key={v}>
            <line className="grid-line" x1={padL} x2={W} y1={y(v)} y2={y(v)} />
            <text className="axis" x={padL - 6} y={y(v) + 3} textAnchor="end">
              {bitRate(v)}
            </text>
          </g>
        ))}
        {gaps.map((g, i) => (
          <rect key={i} className="gap" x={g.x0} width={Math.max(1, g.x1 - g.x0)} y={6} height={base - 6} opacity={0.7} />
        ))}
        {area && <path className="band" d={area} />}
        <path className="line" d={line} vectorEffect="non-scaling-stroke" />
        {timeTicks.map((v, i) => (
          <text key={i} className="axis" x={x(v)} y={H - 4} textAnchor={i === 0 ? "start" : i === 4 ? "end" : "middle"}>
            {clockTime(v)}
          </text>
        ))}
        {hv && <rect className="cursor" fill="none" x={x(hv.ts_ms)} width={Math.max(1, x(hv.ts_ms + stepMs) - x(hv.ts_ms))} y={6} height={base - 6} />}
      </svg>
      <div className="chart-tip" aria-live="polite">
        {hv ? (
          <>
            {new Date(hv.ts_ms).toLocaleString()} · {bitRate(hv.bps)} · {t("{n} of {m} minutes with flow records", { n: hv.minutes, m: stepMin })}
          </>
        ) : (
          <span className="faint">{t("Average bit rate per bucket. Grey bands are periods with no flow records.")}</span>
        )}
      </div>
    </div>
  );
}
