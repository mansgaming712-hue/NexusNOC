import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, get, onTenantLost, pinTenant, post } from "./api";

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
    expect(calls.map((c) => c.headers["X-NexusNOC-Tenant"])).toEqual(["42", "42"]);
  });

  it("leaves account routes and unpinned tabs alone", async () => {
    const calls = stubFetch();
    await get("/api/v1/monitors");
    pinTenant(42);
    await get("/api/v1/auth/me");
    await post("/api/v1/auth/tenant", { tenant_id: 7 });
    await post("/api/v1/auth/logout");
    expect(calls.map((c) => c.headers["X-NexusNOC-Tenant"])).toEqual([undefined, undefined, undefined, undefined]);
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
