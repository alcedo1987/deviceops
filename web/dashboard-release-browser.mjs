import assert from "node:assert/strict";

// The console flow separately uploads a package, creates one draft, verifies
// the receipt and polls it. Here the old URLs must preserve role boundaries.
export async function checkDashboardRelease(browser, origin, password) {
  for (const width of [390,1440]) {
    for (const role of ["operator", "viewer"]) {
      const context = await browser.newContext({viewport:{width,height:900}, serviceWorkers:"block"});
      const blocked = [], errors = [];
      await context.route("**/*", route => {
        const req = route.request(), url = new URL(req.url());
        if (url.origin === origin && (req.method() === "GET" || (url.pathname === "/login" && req.method() === "POST"))) return route.continue();
        blocked.push(url.pathname);
        return route.abort();
      });
      try {
        const page = await context.newPage();
        page.setDefaultTimeout(7000);
        page.on("pageerror", error => errors.push(error.message));
        await page.goto(origin + "/dashboard/?view=tasks");
        await page.locator("[name=username]").fill("stage3-" + role);
        await page.locator("[name=password]").fill(password);
        await page.getByRole("button", { name:"登录" }).click();
        await page.getByRole("table",{name:"升级任务"}).waitFor();
        const create = page.getByRole("button",{name:"新建升级任务",exact:true});
        if (role === "operator") {
          await create.click();
          await page.getByRole("dialog",{name:"新建升级任务"}).waitFor();
          await page.keyboard.press("Escape");
        } else assert.equal(await create.count(),0);
        for (const path of ["/dashboard/tasks/synthetic-task-a","/dashboard/batches/synthetic-batch-a"]) {
          await page.goto(origin + path);
          await page.getByRole("heading",{name:"合成交互安装任务",exact:true}).waitFor();
          if (path.includes("batches")) await page.getByRole("region",{name:"批次详情"}).waitFor();
          assert.equal(new URL(page.url()).searchParams.get("task_id"),"synthetic-task-a");
          assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth),false);
          assert.doesNotMatch(await page.content(), /\/synthetic\/private\//);
        }
        assert.deepEqual(errors,[]);
        assert.deepEqual(blocked,[]);
        console.log("Release navigation", width, role, "passed");
      } finally { await context.close(); }
    }
  }
}
