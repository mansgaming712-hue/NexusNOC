import { describe, expect, it } from "vitest";
import { match, query } from "./router";

describe("router", () => {
  it("matches params", () => {
    expect(match("/monitors/:id", "/monitors/4")).toEqual({ id: "4" });
    expect(match("/monitors/:id", "/monitors")).toBeNull();
    expect(match("/monitors", "/monitors?x=1")).toEqual({});
  });
  it("reads the query", () => {
    expect(query("/reports?monitor=3").get("monitor")).toBe("3");
  });
});
