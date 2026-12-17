import { describe, expect, it } from "vitest";
import { worksInMSP } from "./session";

describe("customer list visibility", () => {
  const t = (msp: boolean, parent: number | null) => ({ id: 9, name: "T", slug: "t", created_at: 0, msp, parent_tenant_id: parent });
  it("follows the tenant the session works in, not who switched", () => {
    expect(worksInMSP(t(true, null))).toBe(true); // MSP staff at home, or a super admin switched into an MSP
    expect(worksInMSP(t(false, 3))).toBe(false); // inside a customer
    expect(worksInMSP(t(false, null))).toBe(false); // a super admin in the platform tenant
  });
});
