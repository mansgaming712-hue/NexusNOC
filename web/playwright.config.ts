import { defineConfig } from "@playwright/test";
import { randomBytes } from "node:crypto";

process.env.NEXUSNOC_E2E_PASSWORD ??= randomBytes(24).toString("hex");
const baseURL = "http://127.0.0.1:18748";
export default defineConfig({
  testDir: "./e2e", workers: 1, retries: 0, timeout: 90000,
  use: {baseURL, browserName: "chromium", colorScheme:"light", locale:"en-US",
    launchOptions: {executablePath: process.env.NEXUSNOC_E2E_CHROMIUM}},
  projects: [
    {name:"desktop", use:{viewport:{width:1440,height:960}}},
    {name:"mobile", use:{viewport:{width:390,height:844}, isMobile:true, hasTouch:true}},
  ],
  webServer: {command: "node e2e/serve.mjs", url: baseURL + "/readyz",
    reuseExistingServer:false, timeout:30000, gracefulShutdown:{signal:"SIGTERM",timeout:20000}},
});
