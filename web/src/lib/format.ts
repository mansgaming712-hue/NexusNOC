// Formatting helpers. A missing measurement is shown as an em dash, never as 0.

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
  if (s < 5) return "just now";
  if (s < 60) return `${s}s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h}h ago`;
  return `${Math.round(h / 24)}d ago`;
}

export function duration(fromMs: number, toMs = Date.now()): string {
  const s = Math.max(0, Math.round((toMs - fromMs) / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h ${m % 60}m`;
  return `${Math.floor(h / 24)}d ${h % 24}h`;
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
