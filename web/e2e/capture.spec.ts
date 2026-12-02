import { expect, test } from "@playwright/test";

// Opt-in evidence capture. Authenticate before recording so the video contains only the wallboard.
test("record the live loopback wallboard", async ({browser,request,baseURL},info) => {
  test.skip(!process.env.NEXUSNOC_CAPTURE || info.project.name !== "desktop", "Opt-in desktop recording");
  const login=await request.post("/api/v1/auth/login",{headers:{Origin:baseURL!},data:{
    email:"demo@nexusnoc.local",password:process.env.NEXUSNOC_E2E_PASSWORD
  }});
  expect(login.ok()).toBeTruthy();
  const size={width:1280,height:800};
  const ctx=await browser.newContext({baseURL,storageState:await request.storageState(),viewport:size,
    colorScheme:"light",recordVideo:{dir:info.outputDir,size}});
  const page=await ctx.newPage();
  try {
    await page.goto("/#/wall");
    await expect(page.getByRole("button",{name:/Slow API:/})).toBeVisible();
    const clock=page.locator(".wall-clock");
    // Wait for eight real refreshes of the displayed clock.
    for (let i=0;i<8;i++) {
      const before=await clock.textContent();
      await expect(clock).not.toHaveText(before!);
    }
    await page.screenshot({path:info.outputPath("wallboard.png")});
  } finally {await ctx.close();}
  await page.video()!.saveAs(info.outputPath("live-wallboard.webm"));
});
