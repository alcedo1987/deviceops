import assert from "node:assert/strict";
import { createInterface } from "node:readline";
import { chromium } from "playwright-core";

const base = process.env.P102_ORIGIN;
assert.match(base, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args: ["--disable-background-networking", "--no-first-run"],
});
const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
const outbound = [];
await context.route("**/*", route => {
  const request = route.request();
  if (new URL(request.url()).origin !== base || request.method() !== "GET") {
    outbound.push(request.method());
    return route.abort();
  }
  return route.continue();
});
const errors = [];
const page = await context.newPage();
page.on("pageerror", error => errors.push(error.message));
try {
  await context.addCookies(["/dashboard", "/api/v1/ops"].map(path => ({
    name: process.env.P102_COOKIE_NAME, value: process.env.P102_COOKIE, domain: "127.0.0.1", path, httpOnly: true, sameSite: "Strict",
  })));
  const address = base + "/dashboard/recovery-preview?event_id=" + process.env.P102_EVENT;
  await page.goto(address);
  const sidebar = page.getByRole("complementary", { name: "案例建议" });
  const good = sidebar.getByRole("article", { name: "演示进程停止，环回连接被拒" });
  const mismatch = sidebar.getByRole("article", { name: "应用在线，但环回探针超时" });
  await good.getByText("适用", { exact: true }).waitFor();
  await mismatch.getByText("仅供排查", { exact: true }).waitFor();
  assert.equal(await page.locator(".timeline li").count(), 6);
  await mismatch.getByText("查看条件对比").click();
  await mismatch.getByText("当前观察", { exact: true }).first().waitFor();
  await mismatch.getByText("案例预期", { exact: true }).first().waitFor();
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 844 });
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  }
  await mismatch.getByRole("button", { name: "打开 inspect" }).click();
  await page.getByRole("dialog", {name: "Inspect · 当前证据"}).waitFor();
  await page.getByRole("dialog").getByRole("button", {name: "关闭"}).click();
  await good.getByText("查看条件对比").click();
  const input = createInterface({ input: process.stdin, terminal: false });
  async function mutate(command) {
    const committed = Promise.race([
      new Promise(resolve => input.once("line", resolve)),
      new Promise((_, reject) => { const t = setTimeout(() => reject(new Error(command + " timed out")), 3000); t.unref(); }),
    ]);
    console.log(command);
    assert.equal(await committed, "committed");
  }
  await mutate("WITHDRAW");
  await sidebar.getByRole("button", { name: "刷新案例" }).click();
  await sidebar.getByText("案例已撤回或失效", {exact:true}).waitFor();
  assert.equal(await good.count(), 0);
  await mismatch.waitFor();
  await page.reload();
  await mismatch.waitFor();
  assert.equal(await good.count(), 0);
  await mutate("REVOKE_CASE_GRANT");
  input.close();
  await sidebar.getByRole("button", {name:"刷新案例"}).click();
  await sidebar.getByText("当前会话无法读取案例", {exact:true}).waitFor();
  assert.equal(await page.locator(".case-card").count(), 0);
  assert.equal(await page.locator(".timeline li").count(), 6);
  await context.clearCookies();
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await page.getByText("当前会话已失效，请重新登录。").waitFor();
  assert.equal(await page.locator(".case-card").count(), 0);
  assert.deepEqual(outbound, []);
  assert.deepEqual(errors, []);
  console.log("Chrome/PG: case applicability, version differences, inspect, 1440px and 390px, true withdrawal, no stale card after reload, independent case grant loss, expired session and only same-origin GET");
} finally { await browser.close(); }
