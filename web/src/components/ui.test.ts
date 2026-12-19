import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { DownloadLink } from "./ui";

describe("DownloadLink", () => {
  it("gives the browser no export address of its own to open", () => {
    // Open in new tab, middle click and "Save link as" fetch a link's href without the tab's tenant header, so they
    // would export whatever tenant the session was switched to last (another customer's audit log) under this tab's
    // banner. Only the click handler, which sends the header, may fetch the export.
    const html = renderToStaticMarkup(createElement(DownloadLink, { href: "/api/v1/audit?format=csv&limit=1000", name: "audit.csv", className: "btn", children: "CSV" }));
    expect(html).not.toContain("/api/v1/audit");
    expect(html).toContain("CSV");
    expect(html).toMatch(/^<button type="button" class="btn"/);
  });
});
