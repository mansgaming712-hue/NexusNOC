import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, fetchDownload, get, onTenantLost, pinTenant, post, streamTenantOK } from "./api";

function stubFetch(status = 200, body: unknown = {}) {
  const calls: { path: string; headers: Record<string, string> }[] = [];
  vi.stubGlobal("fetch", async (path: string, init: { headers: Record<string, string> }) => {
    calls.push({ path, headers: init.headers });
    return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  });
  return calls;
}

afterEach(() => {
  pinTenant(0);
  vi.unstubAllGlobals();
});

describe("tenant pin", () => {
  it("keeps a tab acting in the tenant it was loaded for", async () => {
    const calls = stubFetch();
    pinTenant(42);
    await get("/api/v1/monitors");
    await post("/api/v1/monitors", { name: "x" });
    expect(calls.map((c) => c.headers["X-NocTower-Tenant"])).toEqual(["42", "42"]);
  });

  it("leaves account routes and unpinned tabs alone", async () => {
    const calls = stubFetch();
    await get("/api/v1/monitors");
    pinTenant(42);
    await get("/api/v1/auth/me");
    await post("/api/v1/auth/tenant", { tenant_id: 7 });
    await post("/api/v1/auth/logout");
    expect(calls.map((c) => c.headers["X-NocTower-Tenant"])).toEqual([undefined, undefined, undefined, undefined]);
  });

  it("reports a pinned tenant the session can no longer use", async () => {
    stubFetch(404, { error: "tenant not found", code: "not_found" });
    const lost = vi.fn();
    const off = onTenantLost(lost);
    pinTenant(42);
    await expect(get("/api/v1/monitors")).rejects.toBeInstanceOf(ApiError);
    expect(lost).toHaveBeenCalledTimes(1);
    off();
  });

  it("does not take an ordinary 404 for a lost tenant", async () => {
    stubFetch(404, { error: "not found", code: "not_found" });
    const lost = vi.fn();
    const off = onTenantLost(lost);
    pinTenant(42);
    await expect(get("/api/v1/monitors/9")).rejects.toBeInstanceOf(ApiError);
    expect(lost).not.toHaveBeenCalled();
    off();
  });
});

describe("pinned downloads and live stream", () => {
  it("sends the pinned tenant with a file download and names it from the server", async () => {
    const calls: { path: string; headers: Record<string, string> }[] = [];
    vi.stubGlobal("fetch", async (path: string, init: { headers: Record<string, string> }) => {
      calls.push({ path, headers: init.headers });
      return new Response("a,b\n", { status: 200, headers: { "Content-Type": "text/csv", "Content-Disposition": 'attachment; filename="sla-report.csv"' } });
    });
    pinTenant(42);
    const f = await fetchDownload("/api/v1/reports/sla?format=csv", "fallback.csv");
    expect(calls[0].headers["X-NocTower-Tenant"]).toBe("42");
    expect(f.name).toBe("sla-report.csv");
    expect(await f.blob.text()).toBe("a,b\n");
  });

  it("reports a lost tenant on a download", async () => {
    stubFetch(404, { error: "tenant not found", code: "not_found" });
    const lost = vi.fn();
    const off = onTenantLost(lost);
    pinTenant(42);
    await expect(fetchDownload("/api/v1/audit?format=csv", "audit.csv")).rejects.toBeInstanceOf(ApiError);
    expect(lost).toHaveBeenCalledTimes(1);
    off();
  });

  it("drops a live stream that serves another tenant than the pinned one", () => {
    const lost = vi.fn();
    const off = onTenantLost(lost);
    pinTenant(42);
    expect(streamTenantOK("42")).toBe(true);
    expect(lost).not.toHaveBeenCalled();
    expect(streamTenantOK("7")).toBe(false);
    expect(lost).toHaveBeenCalledTimes(1);
    pinTenant(0);
    expect(streamTenantOK("7")).toBe(true);
    off();
  });
});
