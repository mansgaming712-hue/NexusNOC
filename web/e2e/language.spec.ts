import { expect, test } from "@playwright/test";

test("keep the selected language across reload, login and navigation", async ({ page }) => {
  await page.goto("/#/login");
  await expect(page.getByRole("button", { name: "Change language to Bahasa Indonesia" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);
  await page.getByRole("button", { name: "Change language to Bahasa Indonesia" }).click();
  await expect(page.locator("html")).toHaveAttribute("lang", "id");
  await page.reload();
  await page.getByLabel("Email").fill("demo@nexusnoc.local");
  await page.getByLabel("Kata sandi", { exact: true }).fill(process.env.NEXUSNOC_E2E_PASSWORD!);
  await page.getByRole("button", { name: "Masuk", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Pusat komando", exact: true })).toBeVisible();
  await page.goto("/#/topology");
  await expect(page.getByRole("heading", { name: "Topologi jaringan", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Ganti bahasa ke English" }).click();
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  await expect(page.getByRole("heading", { name: "Network topology", exact: true })).toBeVisible();
});
