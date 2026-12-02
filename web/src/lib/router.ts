import { useEffect, useState } from "react";

// Hash routing keeps the Go server's SPA fallback simple and works behind any proxy path.
export function currentPath(): string {
  const h = window.location.hash.replace(/^#/, "");
  return h || "/";
}

export function navigate(path: string) {
  if (currentPath() !== path) window.location.hash = path;
}

export function usePath(): string {
  const [p, setP] = useState(currentPath());
  useEffect(() => {
    const f = () => setP(currentPath());
    window.addEventListener("hashchange", f);
    return () => window.removeEventListener("hashchange", f);
  }, []);
  return p;
}

/** match("/monitors/:id", "/monitors/4") -> { id: "4" } */
export function match(pattern: string, path: string): Record<string, string> | null {
  const a = pattern.split("/").filter(Boolean);
  const b = path.split("?")[0].split("/").filter(Boolean);
  if (a.length !== b.length) return null;
  const out: Record<string, string> = {};
  for (let i = 0; i < a.length; i++) {
    if (a[i].startsWith(":")) {
      try { out[a[i].slice(1)] = decodeURIComponent(b[i]); }
      catch { return null; }
    }
    else if (a[i] !== b[i]) return null;
  }
  return out;
}

export function query(path: string): URLSearchParams {
  const i = path.indexOf("?");
  return new URLSearchParams(i >= 0 ? path.slice(i + 1) : "");
}
