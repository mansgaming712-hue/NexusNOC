import { describe, expect, it } from "vitest";
import { parseDomains, ssoBody } from "./sso";

describe("sso settings", () => {
  it("parses domain lists", () => {
    expect(parseDomains(" Example.com, @corp.example.org\nexample.com ;x.io ")).toEqual(["example.com", "corp.example.org", "x.io"]);
    expect(parseDomains("")).toEqual([]);
  });
  it("drops empty group rows and keeps domains out unless they may be edited", () => {
    const f = { saml: { enabled: true }, jit: true, group_roles: [{ group: " NOC ", role: "operator" }, { group: "  ", role: "viewer" }], domains: "a.example" };
    expect(ssoBody(f, false)).toEqual({ saml: { enabled: true }, jit: true, group_roles: [{ group: "NOC", role: "operator" }] });
    expect(ssoBody(f, true).domains).toEqual(["a.example"]);
  });
});
