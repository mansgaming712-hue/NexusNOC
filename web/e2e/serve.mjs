import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const data = mkdtempSync(join(tmpdir(), "noctower-browser-"));
const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith("NOCTOWER_")));
const child = spawn(resolve(process.env.NOCTOWER_E2E_BINARY || "../bin/noctower"), ["serve"], {
  stdio: ["ignore", "inherit", "inherit"],
  env: {...env, NOCTOWER_ADDR: "127.0.0.1:18748", NOCTOWER_DATA_DIR: data,
    NOCTOWER_DEMO: "true", NOCTOWER_ALLOW_CIDRS: "127.0.0.1/32,::1/128", NOCTOWER_ASN_LOOKUP: "false",
    NOCTOWER_DEMO_PASSWORD: process.env.NOCTOWER_E2E_PASSWORD,
    NOCTOWER_PUBLIC_URL: "http://127.0.0.1:18748",
    // The README tour feeds the flow collector from loopback.
    ...(process.env.NOCTOWER_E2E_FLOW_LISTEN ? {NOCTOWER_FLOW_LISTEN: process.env.NOCTOWER_E2E_FLOW_LISTEN} : {})},
});
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => child.kill("SIGTERM"));
child.on("error", err => { console.error(err.message); rmSync(data, {recursive:true, force:true}); process.exitCode=1; });
child.on("exit", code => { rmSync(data, {recursive:true, force:true}); process.exitCode=code ?? 1; });
