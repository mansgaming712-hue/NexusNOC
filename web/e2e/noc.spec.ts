import { expect, test, type Page } from "@playwright/test";

async function signIn(page: Page) {
  await page.goto("/#/login");
  await page.getByLabel("Email").fill("demo@nexusnoc.local");
  await page.getByLabel("Password", {exact:true}).fill(process.env.NEXUSNOC_E2E_PASSWORD!);
  await page.getByRole("button",{name:"Sign in",exact:true}).click();
  await expect(page.getByRole("heading",{name:"Command center",exact:true})).toBeVisible();
}

test("navigate every tenant workspace at the available width", async ({page},info) => {
  const errors: string[]=[];
  page.on("pageerror", e=>{errors.push(e.message); console.error("Browser error", page.url(), e.message);});
  await signIn(page);
  if (info.project.name === "mobile") await page.getByRole("button",{name:"Menu",exact:true}).click();
  await page.getByRole("navigation").getByRole("link",{name:"Monitors",exact:true}).click();
  await expect(page.getByRole("heading",{level:1,name:"Monitors",exact:true})).toBeVisible();
  await page.getByRole("textbox",{name:"Filter monitors"}).fill("Slow API");
  await expect(page.locator("tbody tr")).toHaveCount(1);
  await page.getByRole("link",{name:"Slow API",exact:true}).click();
  await expect(page.getByRole("heading",{name:"Slow API",exact:true})).toBeVisible();
  const routes: [string,string][] = [
    ["overview","Command center"],["monitors","Monitors"],["mtr","Continuous MTR"],
    ["topology","Network topology"],["routing","BGP intelligence"],["snmp","SNMP devices"],["logs","Logs and traps"],["flows","Flows"],["incidents","Incidents"],["rules","Alert rules"],["channels","Notification channels"],
    ["maintenance","Maintenance windows"],["correlation","Alert correlation"],["integrations","Ticket integrations"],["reports","Reports"],["sites","Sites"],
    ["users","Users"],["sso","Single sign-on"],["msp","Customers"],["tenants","Tenants"],["tokens","API tokens"],["agents","Probe agents"],["audit","Audit log"],["system","System"],
    ["api","API"],["account","Account"],
  ];
  for(const [route,heading] of routes) {
    await page.goto("/#/"+route);
    await expect(page.getByRole("heading",{level:1,name:heading,exact:true})).toBeVisible();
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
    await expect(page.getByText("Could not load this",{exact:true})).toHaveCount(0);
    const width=await page.evaluate(()=>({actual:document.documentElement.scrollWidth,viewport:window.innerWidth, layout:document.documentElement.clientWidth}));
    expect(width.actual,route).toBeLessThanOrEqual(width.layout+1);
    if(process.env.NEXUSNOC_CAPTURE) await page.screenshot({path:info.outputPath(route+".png")});
  }
  await page.goto("/#/reports");
  await page.getByRole("combobox",{name:"Report monitor",exact:true}).selectOption({label:"Web app"});
  await expect(page.getByRole("heading",{name:"Evidence timeline"})).toBeVisible();
  await expect(page.getByRole("button",{name:"Apply evidence sources"})).toBeVisible();
  await page.goto("/#/wall");
  await expect(page.getByRole("link",{name:"Exit"})).toBeVisible();
  await expect(page.getByRole("button",{name:/Slow API:/})).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth-document.documentElement.clientWidth),"wallboard overflow").toBeLessThanOrEqual(1);
  if(process.env.NEXUSNOC_CAPTURE) await page.screenshot({path:info.outputPath("wallboard.png")});
  expect(errors).toEqual([]);
});

test("publish a measured check, open as a guest and revoke it", async ({page,browser})=>{
  await signIn(page);
  await page.goto("/#/monitors");
  await page.getByRole("link",{name:"Web app",exact:true}).click();
  await page.getByLabel(/Public service name/).fill("Customer portal");
  await page.getByRole("button",{name:"Publish status page"}).click();
  const href = await page.getByRole("link",{name:"View public page for Customer portal"}).getAttribute("href");
  expect(href).toMatch(/^#\/status\/[A-Za-z0-9_-]{32}$/);
  const guest=await browser.newContext();
  try {
    const publicPage=await guest.newPage();
    await publicPage.goto(new URL(href!,page.url()).href);
    await expect(publicPage.getByRole("heading",{name:"Customer portal"})).toBeVisible();
    await expect(publicPage.getByText("DEMO",{exact:true})).toBeVisible();
    await expect(publicPage.getByText("Up",{exact:true})).toBeVisible({timeout:25000});
    await page.getByRole("button",{name:"Revoke link"}).click();
    await expect(page.getByRole("button",{name:"Publish status page"})).toBeVisible();
    await publicPage.reload();
    await expect(publicPage.getByRole("heading",{name:"Status unavailable"})).toBeVisible();
  } finally {await guest.close();}
});

test("keyboard opens the command palette and navigates",async({page})=>{
  await signIn(page);
  await page.keyboard.press("Control+k");
  const search=page.getByRole("combobox",{name:"Search"});
  await expect(search).toBeFocused();
  await search.fill("Platform health");
  await expect(page.getByRole("option",{name:"Platform health Go to",selected:true})).toBeVisible();
  await search.press("Enter");
  await expect(page.getByRole("heading",{name:"System",exact:true})).toBeVisible();
});
