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

export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrf) headers["X-CSRF-Token"] = csrf;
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
    if (res.status === 401 && !["/api/v1/auth/login", "/api/v1/auth/me", "/api/v1/sso/ldap/login"].includes(path)) unauthorized.forEach((f) => f());
    throw new ApiError(res.status, d.code ?? "error", d.error ?? `Request failed (${res.status})`);
  }
  return data as T;
}

export const get = <T,>(p: string) => api<T>("GET", p);
export const post = <T,>(p: string, b?: unknown) => api<T>("POST", p, b ?? {});
export const put = <T,>(p: string, b: unknown) => api<T>("PUT", p, b);
export const del = <T,>(p: string) => api<T>("DELETE", p);
