import assert from "node:assert/strict";
import { checkDashboardRelease } from "../dashboard-release-browser.mjs";
import { chromium } from "playwright-core";
const origin = process.env.UI_FIXTURE_ORIGIN;
assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
    "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
try {
  const context = await browser.newContext({serviceWorkers:"block"});
  const blocked = [];
  let reads = 0;
  await context.route("**/*", route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== origin) { blocked.push(url.origin); return route.abort(); }
    if (url.pathname === "/dashboard/p2p" && request.resourceType() === "fetch" && ++reads > 1) {
      return route.fulfill({status:401, body:""});
    }
    return route.continue();
  });
  const page = await context.newPage();
  page.setDefaultTimeout(8000);
  const errors = [];
  page.on("pageerror", err => errors.push(err.message));
  const request = origin + "/dashboard/share-request?page=p2p";
  await page.goto(request);
  assert.equal(new URL(page.url()).pathname, "/login");
  await page.locator("[name=username]").fill("stage3-operator");
  await page.locator("[name=password]").fill(process.env.UI_FIXTURE_PASSWORD);
  await page.getByRole("button", {name:"登录"}).click();
  await page.waitForURL(request);
  const post = page.waitForResponse(r => r.url().endsWith("/dashboard/share-request") && r.request().method() === "POST");
  await page.getByRole("button", {name:"确认打开只读大屏"}).click();
  assert.equal((await post).status(),503);
  await page.getByText(/暂时无法签发/).waitFor();
  await page.clock.install();
  await page.goto(origin + "/dashboard/p2p?sample=1");
  await page.getByRole("heading",{name:"P2P 监控"}).waitFor();
  assert.equal(await page.getByRole("button").count(),1);
  await page.clock.fastForward(11000);
  await page.getByRole("alert").filter({hasText:"会话已过期"}).waitFor();
  assert.equal(await page.locator("table").count(),0);
  await page.clock.fastForward(20000);
  assert.equal(reads,2);
  const logout = page.waitForResponse(r => r.url().endsWith("/dashboard/logout"));
  await page.getByRole("button",{name:"退出登录"}).click();
  assert.equal((await logout).status(),303);
  await page.waitForURL(origin + "/login");
  assert.equal((await context.cookies()).filter(c=>c.name==="dashboard_auth_token_v1").length,0);
  const expired = await page.goto(origin + "/dashboard/p2p?grant=spent&from=1");
  assert.equal(expired.status(),401);
  const relogin = await page.getByRole("link",{name:"重新登录"}).getAttribute("href");
  assert.equal(new URL(relogin,origin).searchParams.get("redirect"),"/dashboard/p2p?from=1");
  assert.deepEqual(blocked,[]);
  assert.deepEqual(errors,[]);
  await checkDashboardRelease(browser,origin,process.env.UI_FIXTURE_PASSWORD);
  console.log("Login, confirmation, no authority, projected board, polling, expiration and logout passed");
} finally {
  await browser.close();
}
