import { expect,test } from "@playwright/test";
test("display an attributed RIPE collector observation",async({page},info)=>{
 test.skip(!process.env.NEXUSNOC_TEST_RIPE,"opt-in public RIPE integration");
 await page.goto("/#/login");
 await page.getByLabel("Email").fill("demo@nexusnoc.local");
 await page.getByLabel("Password",{exact:true}).fill(process.env.NEXUSNOC_E2E_PASSWORD!);
 await page.getByRole("button",{name:"Sign in",exact:true}).click();
 await expect(page.getByRole("heading",{name:"Command center",exact:true})).toBeVisible();
 await page.goto("/#/routing");
 await page.getByLabel("Network prefix").fill("193.0.0.0/21");
 await page.getByLabel(/Observation time/).fill("2025-01-01T00:00:00Z");
 await page.getByRole("button",{name:"Look up"}).click();
 const table=page.getByRole("table",{name:"Collector observations"});
 await expect(table).toBeVisible({timeout:20000});
 await expect(table.getByRole("cell",{name:"3333",exact:true}).first()).toBeVisible();
 await expect(page.getByText(/RIPEstat \/ RIPE RIS · RRC00/)).toBeVisible();
 await page.screenshot({path:info.outputPath("bgp-collector.png")});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth+1)).toBeTruthy();
});
