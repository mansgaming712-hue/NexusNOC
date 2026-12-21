import { describe, expect, it } from "vitest";
import { DASH, ago, availability, bitRate, byteCount, count, duration, ms, niceMax, pct } from "./format";

describe("format", () => {
  it("never turns a missing value into zero", () => {
    expect(ms(null)).toBe(DASH);
    expect(ms(undefined)).toBe(DASH);
    expect(pct(null)).toBe(DASH);
    expect(availability(null)).toBe(DASH);
  });
  it("formats latency with sensible precision", () => {
    expect(ms(0.242)).toBe("0.24 ms");
    expect(ms(4.56)).toBe("4.6 ms");
    expect(ms(123.4)).toBe("123 ms");
  });
  it("keeps small loss visible", () => {
    expect(pct(0.01)).toBe("<0.1%");
    expect(pct(0)).toBe("0.0%");
  });
  it("does not round 99.95 up to 100", () => {
    expect(availability(99.95)).toBe("99.950%");
    expect(availability(100)).toBe("100%");
  });
  it("formats relative time and durations", () => {
    expect(ago(1000, 1000 + 30_000)).toBe("30s ago");
    expect(ago(0)).toBe(DASH);
    expect(duration(0, 3_725_000)).toBe("1h 2m");
  });
  it("picks nice axis maxima", () => {
    expect(niceMax(0)).toBe(1);
    expect(niceMax(7)).toBe(10);
    expect(niceMax(0.3)).toBe(0.5);
    expect(niceMax(120)).toBe(200);
  });
  it("formats traffic in decimal units", () => {
    expect(bitRate(null)).toBe(DASH);
    expect(bitRate(0)).toBe("0 bps");
    expect(bitRate(999)).toBe("999 bps");
    expect(bitRate(1500)).toBe("1.50 kbps");
    expect(bitRate(2_066.6667)).toBe("2.07 kbps");
    expect(bitRate(10_000_000_000)).toBe("10.0 Gbps");
    expect(byteCount(undefined)).toBe(DASH);
    expect(byteCount(15500)).toBe("15.5 kB");
    expect(byteCount(123_456_789)).toBe("123 MB");
    expect(count(42)).toBe("42");
    expect(count(12_345)).toBe("12.3k");
    expect(count(null)).toBe(DASH);
  });
});
