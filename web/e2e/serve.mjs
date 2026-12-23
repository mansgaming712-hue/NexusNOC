import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const data = mkdtempSync(join(tmpdir(), "nexusnoc-browser-"));
const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith("NEXUSNOC_")));
const child = spawn(resolve(process.env.NEXUSNOC_E2E_BINARY || "../bin/nexusnoc"), ["serve"], {
  stdio: ["ignore", "inherit", "inherit"],
  env: {...env, NEXUSNOC_ADDR: "127.0.0.1:18748", NEXUSNOC_DATA_DIR: data,
    NEXUSNOC_DEMO: "true", NEXUSNOC_ALLOW_CIDRS: "127.0.0.1/32,::1/128", NEXUSNOC_ASN_LOOKUP: "false",
    NEXUSNOC_DEMO_PASSWORD: process.env.NEXUSNOC_E2E_PASSWORD,
    NEXUSNOC_PUBLIC_URL: "http://127.0.0.1:18748",
    // The README tour feeds the flow collector from loopback.
    ...(process.env.NEXUSNOC_E2E_FLOW_LISTEN ? {NEXUSNOC_FLOW_LISTEN: process.env.NEXUSNOC_E2E_FLOW_LISTEN} : {})},
});
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => child.kill("SIGTERM"));
child.on("error", err => { console.error(err.message); rmSync(data, {recursive:true, force:true}); process.exitCode=1; });
child.on("exit", code => { rmSync(data, {recursive:true, force:true}); process.exitCode=code ?? 1; });
