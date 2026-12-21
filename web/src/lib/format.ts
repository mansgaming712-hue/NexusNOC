// Formatting helpers. A missing measurement is shown as an em dash, never as 0.
import { getLang } from "./i18n";

export const DASH = "—";

export function ms(v: number | null | undefined, digits?: number): string {
  if (v === null || v === undefined || Number.isNaN(v)) return DASH;
  const d = digits ?? (v < 1 ? 2 : v < 10 ? 1 : 0);
  return `${v.toFixed(d)} ms`;
}

export function pct(v: number | null | undefined, digits = 1): string {
  if (v === null || v === undefined || Number.isNaN(v)) return DASH;
  if (v > 0 && v < Math.pow(10, -digits)) return `<${Math.pow(10, -digits)}%`;
  return `${v.toFixed(digits)}%`;
}

export function availability(v: number | null | undefined): string {
  if (v === null || v === undefined) return DASH;
  if (v >= 100) return "100%";
  if (v >= 99) return `${v.toFixed(3)}%`;
  return `${v.toFixed(2)}%`;
}

export function ago(ts: number | string | null | undefined, now = Date.now()): string {
  if (!ts) return DASH;
  const t = typeof ts === "string" ? Date.parse(ts) : ts;
  if (!t || Number.isNaN(t)) return DASH;
  const s = Math.round((now - t) / 1000);
  const id = getLang() === "id";
  if (s < 5) return id ? "baru saja" : "just now";
  if (s < 60) return id ? `${s} dtk lalu` : `${s}s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return id ? `${m} mnt lalu` : `${m}m ago`;
  const h = Math.round(m / 60);
  if (h < 48) return id ? `${h} jam lalu` : `${h}h ago`;
  return id ? `${Math.round(h / 24)} hari lalu` : `${Math.round(h / 24)}d ago`;
}

export function duration(fromMs: number, toMs = Date.now()): string {
  const s = Math.max(0, Math.round((toMs - fromMs) / 1000));
  const [us, um, uh, ud] = getLang() === "id" ? [" dtk", " mnt", " j", " hr"] : ["s", "m", "h", "d"];
  if (s < 60) return `${s}${us}`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}${um} ${s % 60}${us}`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}${uh} ${m % 60}${um}`;
  return `${Math.floor(h / 24)}${ud} ${h % 24}${uh}`;
}

export function dateTime(ts: number | null | undefined): string {
  if (!ts) return DASH;
  return new Date(ts).toLocaleString(undefined, { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function clockTime(ts: number): string {
  return new Date(ts).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

export function plural(n: number, one: string, many = one + "s"): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** Nice axis maximum: 1, 2, 5 x 10^n just above v. */
export function niceMax(v: number): number {
  if (!(v > 0)) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

export function kindLabel(kind: string): string {
  return ({ icmp: "ICMP", tcp: "TCP", http: "HTTP", tls: "TLS", dns: "DNS", ntp: "NTP" } as Record<string, string>)[kind] ?? kind.toUpperCase();
}

function scaled(v: number, units: string[]): string {
  let i = 0;
  while (Math.abs(v) >= 1000 && i < units.length - 1) {
    v /= 1000;
    i++;
  }
  const d = i === 0 || Math.abs(v) >= 100 ? 0 : Math.abs(v) >= 10 ? 1 : 2;
  return `${v.toFixed(d)} ${units[i]}`;
}

/** A bit rate in decimal units (1 Mbps = 1,000,000 bit/s). */
export function bitRate(bps: number | null | undefined): string {
  if (bps === null || bps === undefined || Number.isNaN(bps)) return DASH;
  return scaled(bps, ["bps", "kbps", "Mbps", "Gbps", "Tbps", "Pbps"]);
}

/** A byte count in decimal units (1 MB = 1,000,000 bytes). */
export function byteCount(b: number | null | undefined): string {
  if (b === null || b === undefined || Number.isNaN(b)) return DASH;
  return scaled(b, ["B", "kB", "MB", "GB", "TB", "PB", "EB"]);
}

/** A large count, abbreviated (12.3k, 4.56M). */
export function count(n: number | null | undefined): string {
  if (n === null || n === undefined || Number.isNaN(n)) return DASH;
  if (Math.abs(n) < 1000) return String(Math.round(n));
  return scaled(n, ["", "k", "M", "G", "T", "P"]).replace(" ", "");
}
