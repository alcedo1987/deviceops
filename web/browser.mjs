import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const base = process.env.UI_FIXTURE_ORIGIN;
assert.match(base, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
const preview = "/dashboard/recovery-preview";
const api = "/api/v1/ops/recovery";
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args: ["--disable-background-networking", "--no-first-run", "--no-default-browser-check"],
});
const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
const observed = [];
const denied = [];
const errors = [];
const consoleErrors = [];
let expectCleanConsole = true;
await context.route("**/*", route => {
  const req = route.request();
  const u = new URL(req.url());
  if (u.origin !== base || req.method() !== "GET") {
    denied.push([req.method(), u.origin + u.pathname]);
    return route.abort();
  }
  observed.push(u.pathname);
  return route.continue();
});
const page = await context.newPage();
page.on("pageerror", error => errors.push(error.message));
page.on("console", message => {
  if (expectCleanConsole && message.type() === "error") consoleErrors.push(message.text());
});
const button = name => page.getByRole("button", { name, exact: true });
const signInAs = async role => context.addCookies(["/dashboard", "/api/v1/ops"].map(path => ({
  name: process.env.UI_COOKIE_NAME, value: process.env["UI_" + role], domain: "127.0.0.1", path,
  httpOnly: true, sameSite: "Strict",
})));

try {
  await signInAs("VIEWER");
  const body = await page.goto(base + preview + "?event_id=scoped-event");
  assert.equal(body.status(), 200);
  await page.getByRole("heading", { name:"恢复时间线" }).waitFor();
  await page.getByRole("link", { name:"返回主控制台" }).waitFor();
  assert.equal(await page.locator(".queue li").count(), 1);
  assert.equal(await button("核对提案原件").count(), 0);
  assert.equal(await page.getByRole("link", {name: "打开此版本的审批链接"}).count(), 0);
  const longID = page.locator(".detail-identity p");
  assert.match(await longID.textContent(), /^win-[a-f0-9]{64}$/);
  for (const width of [1440, 390]) {
    await page.setViewportSize({width, height: 900});
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    assert.ok(await longID.evaluate(node => node.scrollWidth <= node.clientWidth && node.getBoundingClientRect().right <=
      node.closest("article").getBoundingClientRect().right));
  }
  const projection = await page.locator(".timeline li").evaluateAll(nodes =>
    nodes.map(node => [node.querySelector("strong").textContent, node.querySelector("span:not(.step)").textContent,
      node.querySelector("time")?.dateTime]));
  const go = await context.request.get(base + api + "/scoped-event");
  assert.equal(go.status(), 200);
  const timeline = (await go.json()).timeline;
  assert.equal(timeline.state, "HOLD");
  assert.deepEqual(projection, timeline.phases.map(phase => [phase.label, phase.status, phase.at]));
  await page.locator(".message").getByText(timeline.message, { exact: true }).waitFor();
  assert(observed.includes(api) && observed.includes(api + "/scoped-event"));

  expectCleanConsole = false;
  await page.goto(base + preview + "?event_id=other-event");
  await page.getByText("当前事件不可见。请核对事件引用与权限。").waitFor();
  assert(!((await page.locator("main").innerText()).includes("other-event")));

  expectCleanConsole = true;
  await signInAs("OPERATOR");
  await page.goto(base + preview + "?event_id=scoped-event&version=" + "f".repeat(64));
  await button("打开当前版本").waitFor();
  assert.equal(await button("核对提案原件").count(), 0);
  assert.equal(await page.getByRole("link", {name: "打开此版本的审批链接"}).count(), 0);
  await button("打开当前版本").click();
  await button("核对提案原件").waitFor();

  const path = api + "/scoped-event/proposal?version=" + timeline.version;
  await page.route(base + path, route => route.fulfill({ status: 200, contentType:"text/plain; charset=utf-8", body:"changed bytes" }));
  await button("核对提案原件").click();
  await page.getByRole("alert").filter({ hasText: "原件 SHA-256" }).waitFor();
  assert.equal(await page.getByRole("dialog").count(), 0);
  await page.unroute(base + path);
  await button("核对提案原件").click();
  await page.getByRole("dialog").getByText("SHA-256 匹配").waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390);
  assert.match(await page.getByRole("dialog").locator("pre").textContent(), /"eventId":"scoped-event"/);
  assert.equal(await page.getByRole("button", { name:/批准|Stop/ }).count(), 0);

  // Same loaded document, with the former session revoked before the next read.
  expectCleanConsole = false;
  await context.clearCookies();
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await page.getByText("当前会话已失效，请重新登录。").waitFor();
  assert.equal(await page.getByRole("dialog").count(), 0);
  assert.equal(await page.locator(".queue li").count(), 0);
  assert.equal(await page.locator(".timeline li").count(), 0);
  assert.equal(await page.locator("pre").count(), 0);

  expectCleanConsole = true;
  await signInAs("ADMIN");
  await page.goto(base + preview + "?event_id=other-event");
  const handoff = page.getByRole("link", {name: "打开此版本的审批链接"});
  await handoff.waitFor();
  const link = new URL(await handoff.getAttribute("href"), base);
  assert.equal(link.pathname, "/dashboard/recovery");
  assert.equal(link.searchParams.get("event_id"), "other-event");
  assert.match(link.searchParams.get("version"), /^[a-f0-9]{64}$/);
  const destination = await context.request.get(link.toString(), {maxRedirects:0});
  assert.equal(destination.status(), 302);
  assert.equal(destination.headers().location, preview + link.search);
  await page.goto(base + destination.headers().location);
  await page.getByRole("button", {name:"批准恢复", exact:true}).waitFor();
  assert.equal(new URL(page.url()).searchParams.get("version"),link.searchParams.get("version"));
  assert(observed.every(path => path === preview || path === preview + "/app.css" || path === preview + "/app.js" ||
    path === api || path === api + "/scoped-event" || path === api + "/other-event" || path === api + "/scoped-event/proposal"));
  assert.deepEqual(denied, []);
  assert.deepEqual(errors, []);
  assert.deepEqual(consoleErrors, []);
  console.log("Chrome: 1440px/390px no overflow, zero healthy-flow console errors or external requests, phase parity, approval handoff, original verification and authority loss");
} finally {
  await browser.close();
}
