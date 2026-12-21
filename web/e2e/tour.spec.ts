import { expect, test, type Page } from "@playwright/test";
import { execFile, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createSocket } from "node:dgram";
import { once } from "node:events";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";

// Opt-in README tour. Records the real UI of the labelled demo, a local Net-SNMP agent and a public
// RIPE routing watch. tools/demo-render/tour.sh runs it and turns the video into the README GIF.
const pause = (page: Page, ms: number) => page.waitForTimeout(ms);
let frame = 0;
// Capture frames for `ms` milliseconds. Screenshots instead of recordVideo keep the tour independent of
// Playwright's bundled ffmpeg; tour.sh assembles the frames at the rate written to fps.txt.
const hold = async (page: Page, dir: string, ms: number) => {
  const end = Date.now() + ms;
  do {
    const next = Date.now() + 1000 / FPS;
    await page.screenshot({ path: join(dir, "frame-" + String(frame++).padStart(5, "0") + ".png") });
    const wait = next - Date.now();
    if (wait > 0) await page.waitForTimeout(wait);
  } while (Date.now() < end);
};
const FPS = 6;

test("record the README feature tour", async ({ browser, page, baseURL }, info) => {
  const bin = process.env.NEXUSNOC_TEST_SNMPD;
  test.skip(!process.env.NEXUSNOC_TOUR || !bin || info.project.name !== "desktop", "Opt-in desktop tour recording");
  test.setTimeout(240000);
  const dir = await mkdtemp(join(tmpdir(), "nexusnoc-tour-"));
  const socket = createSocket("udp4");
  socket.bind(0, "127.0.0.1");
  await once(socket, "listening");
  const port = socket.address().port;
  socket.close();
  const community = randomBytes(24).toString("hex");
  const conf = join(dir, "agent.conf");
  const fixture = resolve("../internal/snmp/testdata/lldp_agent.py");
  await writeFile(conf, [
    "agentaddress udp:127.0.0.1:" + port,
    "sysName core-sw-01",
    "pass_persist .1.3.6.1.4.1.9.9.23 /usr/bin/python3 " + fixture + " cdp",
    "pass_persist .1.0.8802.1.1.2 /usr/bin/python3 " + fixture,
    "sysDescr Net-SNMP loopback agent",
    "rocommunity " + community + " 127.0.0.1", "",
  ].join("\n"), { mode: 0o600 });
  const agentEnv = { ...process.env, SNMP_PERSISTENT_DIR: dir, SNMPCONFPATH: dir, HOME: dir, MIBS: "" };
  await writeFile(join(dir, "snmp.conf"), "defCommunity " + community + "\n", { mode: 0o600 });
  const agent = spawn(bin!, ["-f", "-Lo", "-C", "-c", conf, "-p", join(dir, "agent.pid")], { stdio: "ignore", env: agentEnv });
  const exit = once(agent, "exit");
  try {
    await expect.poll(async () => {
      try {
        const r = await promisify(execFile)("snmpget", ["-v2c", "-t", "1", "-r", "0", "-On", "127.0.0.1:" + port, ".1.3.6.1.2.1.1.5.0"], { env: agentEnv, timeout: 2500 });
        return r.stdout.includes("core-sw-01");
      } catch { return false; }
    }, { timeout: 20000 }).toBe(true);

    // Set up off camera: sign in, enroll the agent, add a routing watch and wait for evidence.
    await page.goto("/#/login");
    await page.getByLabel("Email").fill("demo@nexusnoc.local");
    await page.getByLabel("Password", { exact: true }).fill(process.env.NEXUSNOC_E2E_PASSWORD!);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Command center", exact: true })).toBeVisible();
    await page.goto("/#/snmp");
    await page.getByRole("button", { name: "Enroll device" }).click();
    const form = page.getByRole("dialog");
    await form.getByLabel("Device name").fill("core-sw-01");
    await form.getByLabel(/Management IP/).fill("127.0.0.1");
    await form.getByLabel("UDP port").fill(String(port));
    await form.getByLabel("Interval (seconds)").fill("15");
    await form.getByLabel("SNMP version").selectOption("2c");
    await form.getByLabel(/Read-only community/).fill(community);
    await form.getByRole("button", { name: "Enroll device" }).click();
    await expect(page.getByText("Responding", { exact: true })).toBeVisible({ timeout: 25000 });
    const device = page.url().split("#")[1];
    await page.goto("/#/routing");
    await page.getByLabel("Watched public prefix").fill("193.0.0.0/21");
    await page.getByLabel("Observation source").selectOption("rpki");
    await page.getByLabel("Origin ASN to validate").fill("3333");
    await page.getByRole("button", { name: "Add routing watch" }).click();
    const watches = page.getByRole("table", { name: "Scheduled routing watches" });
    await expect(watches.locator("details summary")).toBeVisible({ timeout: 60000 });
    // Let the agent collect a few interface samples and the demo lab produce measurements.
    await pause(page, 35000);

    const frames = info.outputPath("frames");
    await mkdir(frames, { recursive: true });
    await writeFile(join(frames, "fps.txt"), String(FPS));
    const ctx = await browser.newContext({ baseURL, storageState: await page.context().storageState(),
      viewport: { width: 1280, height: 800 }, colorScheme: "light" });
    const cam = await ctx.newPage();
    const shoot = (ms: number) => hold(cam, frames, ms);
    try {
      await cam.goto("/#/overview");
      await expect(cam.getByRole("heading", { name: "Command center", exact: true })).toBeVisible();
      await shoot(3500);
      await cam.goto("/#/wall");
      await expect(cam.getByRole("button", { name: /Slow API:/ })).toBeVisible();
      await shoot(4500);
      await cam.goto("/#" + device);
      await expect(cam.getByRole("heading", { name: "core-sw-01", exact: true })).toBeVisible();
      await shoot(3000);
      await cam.getByRole("table", { name: "Interface observations" }).getByRole("link").first().click();
      await expect(cam.getByRole("heading", { name: "Interface analytics" })).toBeVisible();
      await shoot(3500);
      await cam.goto("/#/topology");
      await cam.getByRole("button", { name: "List", exact: true }).click();
      await cam.locator("summary").filter({ hasText: "core-sw-01" }).click();
      await expect(cam.getByText("Fixture neighbor", { exact: true })).toBeVisible();
      await shoot(3500);
      await cam.goto("/#/routing");
      const table = cam.getByRole("table", { name: "Scheduled routing watches" });
      await table.locator("details summary").click();
      await expect(table.getByText(/RIPEstat RPKI validation/)).toBeVisible();
      await shoot(4000);
      await cam.goto("/#/incidents");
      await shoot(3000);
      await cam.goto("/#/reports");
      await shoot(3500);
    } finally { await ctx.close(); }
  } finally {
    agent.kill("SIGTERM");
    await exit;
    await rm(dir, { recursive: true, force: true });
  }
});
