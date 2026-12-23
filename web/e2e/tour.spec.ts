import { expect, test, type Page } from "@playwright/test";
import { execFile, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createSocket } from "node:dgram";
import { once } from "node:events";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";

// Opt-in README tour. Records the real UI of the labelled demo, a local Net-SNMP agent, NetFlow v5
// sent from loopback when NEXUSNOC_E2E_FLOW_LISTEN is set, and a public RIPE routing watch when
// NEXUSNOC_TEST_RIPE is set. tools/demo-render/tour.sh runs it and turns the frames into the README GIF.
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

// A small NetFlow v5 exporter: a few documentation-range conversations, sent every two seconds.
const FLOWS: [string, string, number, number, number, number][] = [
  // src, dst, src port, dst port, protocol, bytes per packet
  ["10.20.0.15", "203.0.113.40", 51544, 443, 6, 1500000],
  ["10.20.0.22", "198.51.100.7", 40122, 443, 6, 820000],
  ["10.20.0.31", "192.0.2.53", 53211, 53, 17, 24000],
  ["10.20.0.15", "198.51.100.80", 50110, 22, 6, 160000],
  ["10.20.0.44", "203.0.113.90", 61001, 5201, 6, 2400000],
  ["10.20.0.22", "192.0.2.10", 49821, 3389, 6, 310000],
];
const ip4 = (s: string) => Buffer.from(s.split(".").map(Number));
function netflow5(seq: number): Buffer {
  const b = Buffer.alloc(24 + FLOWS.length * 48);
  const now = Date.now();
  b.writeUInt16BE(5, 0);
  b.writeUInt16BE(FLOWS.length, 2);
  b.writeUInt32BE(60000, 4);
  b.writeUInt32BE(Math.floor(now / 1000), 8);
  b.writeUInt32BE(seq, 16);
  FLOWS.forEach(([src, dst, sp, dp, proto, bytes], i) => {
    const o = 24 + i * 48;
    ip4(src).copy(b, o);
    ip4(dst).copy(b, o + 4);
    b.writeUInt16BE(1, o + 12); // input interface
    b.writeUInt16BE(2, o + 14); // output interface
    const jitter = 0.7 + Math.random() * 0.6;
    b.writeUInt32BE(Math.max(1, Math.round((bytes * jitter) / 1200)), o + 16);
    b.writeUInt32BE(Math.round(bytes * jitter), o + 20);
    b.writeUInt16BE(sp, o + 32);
    b.writeUInt16BE(dp, o + 34);
    b[o + 38] = proto;
  });
  return b;
}

test("record the README feature tour", async ({ browser, page, baseURL }, info) => {
  const bin = process.env.NEXUSNOC_TEST_SNMPD;
  test.skip(!process.env.NEXUSNOC_TOUR || !bin || info.project.name !== "desktop", "Opt-in desktop tour recording");
  test.setTimeout(360000);
  let flowTimer: ReturnType<typeof setInterval> | undefined;
  let flowSocket: ReturnType<typeof createSocket> | undefined;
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
    const ripe = !!process.env.NEXUSNOC_TEST_RIPE;
    if (ripe) {
      await page.goto("/#/routing");
      await page.getByLabel("Watched public prefix").fill("193.0.0.0/21");
      await page.getByLabel("Observation source").selectOption("rpki");
      await page.getByLabel("Origin ASN to validate").fill("3333");
      await page.getByRole("button", { name: "Add routing watch" }).click();
      const watches = page.getByRole("table", { name: "Scheduled routing watches" });
      await expect(watches.locator("details summary")).toBeVisible({ timeout: 60000 });
    }
    const flowListen = process.env.NEXUSNOC_E2E_FLOW_LISTEN;
    if (flowListen) {
      await page.goto("/#/flows");
      await page.getByRole("button", { name: "Enroll exporter" }).click();
      const dlg = page.getByRole("dialog");
      await dlg.getByLabel("Name").fill("edge-rtr-01");
      await dlg.getByLabel("Source IP").fill("127.0.0.1");
      await dlg.getByRole("button", { name: "Enroll exporter" }).click();
      await expect(page.getByRole("table", { name: "Flow exporters" })).toBeVisible();
      const port = Number(flowListen.split(":").pop());
      const tx = createSocket("udp4");
      tx.bind(0, "127.0.0.1");
      await once(tx, "listening");
      let seq = 0;
      flowTimer = setInterval(() => {
        const pkt = netflow5(seq);
        seq += FLOWS.length;
        tx.send(pkt, port, "127.0.0.1");
      }, 2000);
      flowSocket = tx;
    }
    // Let the agent collect a few interface samples, the demo lab produce measurements and the flow
    // collector fill a couple of minutes.
    await pause(page, flowListen ? 130000 : 35000);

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
      if (ripe) {
        await cam.goto("/#/routing");
        const table = cam.getByRole("table", { name: "Scheduled routing watches" });
        await table.locator("details summary").click();
        await expect(table.getByText(/RIPEstat RPKI validation/)).toBeVisible();
        await shoot(4000);
      }
      if (flowListen) {
        await cam.goto("/#/flows");
        await expect(cam.getByRole("table", { name: "Top talkers" })).toBeVisible({ timeout: 30000 });
        await shoot(3500);
        await cam.getByRole("button", { name: "Applications", exact: true }).click();
        await shoot(2500);
      }
      await cam.goto("/#/correlation");
      await expect(cam.getByRole("heading", { name: "Alert correlation", exact: true })).toBeVisible();
      await shoot(3500);
      await cam.goto("/#/incidents");
      await shoot(3000);
      await cam.goto("/#/reports");
      await shoot(3500);
    } finally { await ctx.close(); }
  } finally {
    if (flowTimer) clearInterval(flowTimer);
    flowSocket?.close();
    agent.kill("SIGTERM");
    await exit;
    await rm(dir, { recursive: true, force: true });
  }
});
