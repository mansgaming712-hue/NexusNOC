import { describe, expect, it } from "vitest";
import { detectLang, translate } from "./i18n";
import { ID } from "./i18n-id";

// Every source file of the interface, read as text.
const files = import.meta.glob(["../**/*.ts", "../**/*.tsx", "!../**/*.test.ts"], { query: "?raw", import: "default", eager: true }) as Record<string, string>;
const used = new Set<string>();
for (const text of Object.values(files)) {
  for (const m of text.matchAll(/\b(?:t|tr)\("((?:[^"\\]|\\.)*)"/g)) used.add(JSON.parse('"' + m[1] + '"'));
}
const app = files["../App.tsx"];
for (const m of app.matchAll(/label: "([^"]+)", icon: "\w+"(?:, perm: "[^"]+")?, group: "([^"]+)"/g)) {
  used.add(m[1]);
  used.add(m[2]);
}

describe("i18n", () => {
  it("picks a stored choice, then the browser languages, then English", () => {
    expect(detectLang("id", ["en-US"])).toBe("id");
    expect(detectLang(null, ["id-ID", "en"])).toBe("id");
    expect(detectLang(null, ["en-GB", "id"])).toBe("en");
    expect(detectLang("fr", ["de-DE"])).toBe("en");
  });
  it("falls back to English and fills placeholders", () => {
    expect(translate("id", "A string nobody translated")).toBe("A string nobody translated");
    expect(translate("en", "Page {n}", { n: 3 })).toBe("Page 3");
    expect(translate("id", "Page {n}", { n: 3 })).toBe("Halaman 3");
    expect(translate("id", "{n} hops", {})).toBe("{n} hop");
  });
  it("translates every string the interface asks for", () => {
    expect(used.size).toBeGreaterThan(150);
    const missing = [...used].filter((s) => !(s in ID));
    expect(missing).toEqual([]);
  });
  it("translates every role the sidebar shows", () => {
    // App.tsx shows t(role.replace("_", " ")); the roles are the keys of Admin.tsx's ROLE_LABEL.
    const admin = files["../pages/Admin.tsx"];
    const block = /const ROLE_LABEL[^{]*\{([^}]*)\}/.exec(admin)?.[1] ?? "";
    const roles = [...block.matchAll(/^\s*(\w+):/gm)].map((m) => m[1]);
    expect(roles.length).toBeGreaterThanOrEqual(7);
    expect(roles.map((r) => r.replace("_", " ")).filter((r) => !(r in ID))).toEqual([]);
  });
  it("keeps placeholders intact in every translation", () => {
    const vars = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
    for (const [en, id] of Object.entries(ID)) expect(vars(id), en).toEqual(vars(en));
  });
});
