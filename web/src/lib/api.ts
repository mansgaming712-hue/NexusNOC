// Small fetch wrapper: same-origin cookie session, CSRF header on writes,
// strict JSON, and errors with the server's message.

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

let csrf = "";
export function setCSRF(v: string) {
  csrf = v;
}

type Listener = () => void;
const unauthorized = new Set<Listener>();
export function onUnauthorized(f: Listener) {
  unauthorized.add(f);
  return () => unauthorized.delete(f);
}

// The tenant this page was loaded for (0: none). A session's tenant switch is shared by every tab of the browser, so
// without this a tab still showing one customer would read and write another one's data after a switch made in
// another tab, or the user's own tenant after the server ended the switch. Sent as X-NexusNOC-Tenant, which the
// server re-checks on every request; account routes (/auth/*) act on the person, not a tenant, and go without it.
let pinned = 0;
const tenantLost = new Set<Listener>();
export function pinTenant(id: number) {
  pinned = id;
}
/** Called when the server refuses the pinned tenant (the switch ended); the page must reload to learn where it is. */
export function onTenantLost(f: Listener) {
  tenantLost.add(f);
  return () => tenantLost.delete(f);
}

export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrf) headers["X-CSRF-Token"] = csrf;
  if (pinned > 0 && !path.startsWith("/api/v1/auth/")) headers["X-NexusNOC-Tenant"] = String(pinned);
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers,
      credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "network", "Cannot reach the NexusNOC server.");
  }
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let data: unknown = undefined;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!res.ok) {
    const d = (data ?? {}) as { error?: string; code?: string };
    if (res.status === 404 && headers["X-NexusNOC-Tenant"] && d.error === "tenant not found") tenantLost.forEach((f) => f());
    if (res.status === 401 && !["/api/v1/auth/login", "/api/v1/auth/me", "/api/v1/sso/ldap/login"].includes(path)) unauthorized.forEach((f) => f());
    throw new ApiError(res.status, d.code ?? "error", d.error ?? `Request failed (${res.status})`);
  }
  return data as T;
}

export const get = <T,>(p: string) => api<T>("GET", p);
export const post = <T,>(p: string, b?: unknown) => api<T>("POST", p, b ?? {});
export const put = <T,>(p: string, b: unknown) => api<T>("PUT", p, b);
export const del = <T,>(p: string) => api<T>("DELETE", p);
