import { expect, test } from "@playwright/test";
import { execFile, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createSocket } from "node:dgram";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";

test("enroll a local agent and open its measured interface history", async ({ page }, info) => {
  const bin = process.env.NEXUSNOC_TEST_SNMPD;
  test.skip(!bin, "requires local Net-SNMP");
  const dir = await mkdtemp(join(tmpdir(), "nexusnoc-ui-snmp-"));
  const socket = createSocket("udp4");
  socket.bind(0, "127.0.0.1");
  await once(socket, "listening");
  const port = socket.address().port;
  socket.close();
  const community = randomBytes(24).toString("hex");
  const conf = join(dir, "agent.conf");
  await writeFile(
    conf,
    [
      "agentaddress udp:127.0.0.1:" + port,
      "sysName NexusNOC-loopback",
      "pass_persist .1.3.6.1.4.1.9.9.23 /usr/bin/python3 "+resolve("../internal/snmp/testdata/lldp_agent.py")+" cdp",
      "pass_persist .1.0.8802.1.1.2 /usr/bin/python3 " + resolve("../internal/snmp/testdata/lldp_agent.py"),
      "sysDescr Net-SNMP loopback integration agent",
      "rocommunity " + community + " 127.0.0.1",
      "",
    ].join("\n"),
    { mode: 0o600 },
  );
  const agentEnv = {...process.env,SNMP_PERSISTENT_DIR:dir,SNMPCONFPATH:dir,HOME:dir,MIBS:""};
  await writeFile(join(dir,"snmp.conf"),"defCommunity "+community+"\n",{mode:0o600});
  const agent = spawn(bin!, ["-f", "-Lo", "-C", "-c", conf, "-p", join(dir, "agent.pid")], {
    stdio: "ignore",
    env: agentEnv,
  });
  const exit = once(agent, "exit");
  try {
    // Start the browser flow only after an authenticated agent round trip.
    await expect.poll(async ()=>{
      try {
        const result=await promisify(execFile)("snmpget",["-v2c","-t","1","-r","0","-On","127.0.0.1:"+port,".1.3.6.1.2.1.1.5.0"],{env:agentEnv,timeout:2500});
        return result.stdout.includes("NexusNOC-loopback");
      }catch{return false}
    },{timeout:20000,message:"the isolated SNMP agent answers sysName"}).toBe(true);
    await page.goto("/#/login");
    await page.getByLabel("Email").fill("demo@nexusnoc.local");
    await page.getByLabel("Password", { exact: true }).fill(process.env.NEXUSNOC_E2E_PASSWORD!);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Command center", exact: true })).toBeVisible();
    await page.goto("/#/snmp");
    await page.getByRole("button", { name: "Enroll device" }).click();
    const form = page.getByRole("dialog");
    await form.getByLabel("Device name").fill("Loopback agent");
    await form.getByLabel(/Management IP/).fill("127.0.0.1");
    await form.getByLabel("UDP port").fill(String(port));
    await form.getByLabel("Interval (seconds)").fill("15");
    await form.getByLabel("SNMP version").selectOption("2c");
    await form.getByLabel(/Read-only community/).fill(community);
    await form.getByRole("button", { name: "Enroll device" }).click();
    await expect(page.getByRole("heading", { name: "Loopback agent", exact: true })).toBeVisible();
    await expect(page.getByText("Responding", { exact: true })).toBeVisible({ timeout: 25000 });
    const link = page.getByRole("table", { name: "Interface observations" }).getByRole("link").first();
    await expect(link).toBeVisible();
    await page.screenshot({ path: info.outputPath("snmp-device.png") });
    await link.click();
    await expect(page.getByRole("heading", { name: "Interface analytics" })).toBeVisible();
    const rows = page.getByRole("table", { name: "Interface sample history" }).locator("tbody tr");
    await expect.poll(() => rows.count(), { timeout: 30000 }).toBeGreaterThanOrEqual(2);
    await page.screenshot({ path: info.outputPath("snmp-interface.png") });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBeTruthy();
    await page.goto("/#/topology");
    await expect(page.getByRole("button",{name:/^Fixture neighbor, /})).toBeVisible();
    await page.getByRole("button",{name:/^Fixture neighbor, /}).click();
    await expect(page.locator(".topo-side").getByRole("button",{name:"Loopback agent",exact:true}).first()).toBeVisible();
    await page.getByRole("button", { name: "List", exact: true }).click();
    await page.locator("summary").filter({hasText:"Loopback agent"}).click();
    await expect(page.getByText("Fixture neighbor",{exact:true})).toBeVisible();
    await expect(page.getByText("Fixture CDP peer",{exact:true})).toBeVisible();
    await page.getByLabel(/Authorized CIDR/).fill("127.0.0.1/32");
    await page.getByRole("button",{name:"Find observed addresses"}).click();
    await expect(page.getByRole("table",{name:"Discovered addresses"}).getByRole("cell",{name:"127.0.0.1",exact:true})).toBeVisible();
    await page.screenshot({path:info.outputPath("lldp-topology.png")});
    await page.getByRole("link",{name:"Open device interfaces"}).click();
    await page.getByRole("button", { name: "Remove device", exact: true }).click();
    await page.getByRole("button", { name: "Confirm removal" }).click();
    await expect(page.getByRole("heading", { name: "SNMP devices", exact: true })).toBeVisible();
  } finally {
    agent.kill("SIGTERM");
    await exit;
    await rm(dir, { recursive: true, force: true });
  }
});
