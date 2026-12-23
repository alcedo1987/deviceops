import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const base = process.env.UI_FIXTURE_ORIGIN;
assert.match(base, /^http:\/\/127\.0\.0\.1:\d+$/);
const width = Number(process.env.UI_WIDTH);
assert([1440, 390].includes(width));
const height = width === 1440 ? 960 : 844;
const shell = "/dashboard/recovery-preview";
const enroll = "/api/v1/ops/enrollments";
const keys = "/api/v1/ops/enrollment-keys";
const links = "/api/v1/ops/bootstrap-links";
const bandwidth = "/api/v1/ops/reports/bandwidth";
const p2p = "/api/v1/ops/reports/p2p";
const redact = value => value.replace(/\b[a-f0-9]{64}\b/gi, "[redacted]");
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
    "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
const external = [];
const errors = [];
const documents = [];
const traffic = [];
const expected = new Set();
let stage = "startup";

async function trackedContext() {
  const context = await browser.newContext({ viewport: { width, height }, serviceWorkers: "block" });
  context.setDefaultTimeout(6500);
  context.on("page", page => {
    page.on("pageerror", error => errors.push(redact(error.message)));
    page.on("console", message => {
      if (message.type() !== "error") return;
      const location = message.location().url;
      const code = /^Failed to load resource:.*\b(401|403|503)\b/.exec(message.text())?.[1];
      if (code && location && expected.has(new URL(location).pathname + ":" + code)) return;
      errors.push(redact(message.text()));
    });
  });
  context.on("request", request => {
    if (request.isNavigationRequest()) documents.push(new URL(request.url()).pathname);
  });
  context.on("response", response => {
    const { pathname } = new URL(response.url());
    if (pathname.startsWith("/api/v1/ops/")) {
      traffic.push({ path: pathname, status: response.status(), headers: response.headers(), method: response.request().method() });
    }
  });
  await context.route("**/*", route => {
    const origin = new URL(route.request().url()).origin;
    if (origin === base) return route.continue();
    external.push(origin);
    return route.abort();
  });
  return context;
}

const ui = (page, role, name) => page.getByRole(role, { name, exact: true });
const distributionHeadings = { "带宽状态": "带宽采样", "P2P 监控": "分发与 P2P" };
const view = (page, name) => ui(page, "heading", distributionHeadings[name] ?? name).waitFor();
const button = (target, name) => ui(target, "button", name);
const nav = page => ui(page, "navigation", "控制台主导航");
const routeAliases = {
  "注册审批": ["终端入网", "注册审批"], "自动化装机密钥": ["终端入网", "自动化装机密钥"],
  "带宽状态": ["分发与 P2P", "带宽状态"], "P2P 监控": ["分发与 P2P"],
};
async function navigate(page, title) {
  const [parent, tab] = routeAliases[title] || [title];
  if (width === 390) await button(page, "打开导航").click();
  const system = button(nav(page), "组织与系统");
  if (parent === "分发与 P2P" && await system.getAttribute("aria-expanded") === "false") await system.click();
  await ui(nav(page), "link", parent).click();
  if (tab) await ui(page.getByRole("navigation", { name: parent + "页签", exact: true }), "link", tab).click();
}
const reply = (page, path, method, status) => page.waitForResponse(response =>
  new URL(response.url()).pathname === path && response.request().method() === method && response.status() === status);
const hide = page => page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pagehide")));
const restore = page => page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })));
const focus = page => page.evaluate(() => window.dispatchEvent(new Event("focus")));
const noOverflow = async page => assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);

async function login(page, role) {
  await page.goto(base + "/login?redirect=%2Fdashboard%2F");
  await page.locator("[name=username]").fill("stage3-" + role);
  await page.locator("[name=password]").fill(process.env.UI_FIXTURE_PASSWORD);
  await Promise.all([page.waitForURL(base + shell + "?view=overview"), button(page, "登录").click()]);
  await view(page, "运维总览");
}

async function open(page, target, name, title = name) {
  await button(target, name).click();
  const modal = ui(page, "dialog", title);
  await modal.waitFor();
  assert.equal(await modal.evaluate(node => node.matches(":modal") &&
    document.activeElement === node.querySelector('[aria-label="关闭"]')), true);
  return modal;
}

async function confirm(page, modal, path, status, label) {
  const [response] = await Promise.all([reply(page, path, "POST", status), button(modal, label).click()]);
  const headers = await response.request().allHeaders();
  assert.equal(headers.origin, base);
  // The server also requires Sec-Fetch-Site=same-origin, which routed Chrome requests can omit from Playwright's trace.
  return response.json();
}

function expectFixtureError(page, path, status) {
  expected.add(path + ":" + status);
  let used = false;
  return page.route(url => url.origin === base && url.pathname === path, route => {
    if (used || route.request().method() !== "GET") return route.fallback();
    used = true;
    return route.fulfill({ status, headers: { "Cache-Control": "no-store" }, json: { error: "FIXTURE" } });
  });
}

let page;
try {
  const context = await trackedContext();
  page = await context.newPage();
  const row = id => page.getByRole("row").filter({ hasText: id });
  const noReceipt = () => page.getByLabel("密钥交付内容", { exact: true }).waitFor({ state: "detached" });
  const select = async (menu, table) => {
    await navigate(page, menu);
    await view(page, menu === "注册审批" ? "注册申请" : menu);
    if (table) await ui(page, "region", table).waitFor();
    await noOverflow(page);
  };

  stage = "entry and SPA navigation";
  await login(page, "operator");
  let startDocs = documents.length;
  let marker = await page.evaluate(() => window.fixtureDocument = Math.random());
  await select("设备管理");
  await select("带宽状态", "采样");
  await select("注册审批", "注册记录");
  await page.goBack();
  await view(page, "带宽状态");
  await page.goForward();
  await ui(page, "region", "注册记录").waitFor();
  assert.equal((await context.request.get(base + shell + "?view=p2p&from=broken")).status(), 404);

  stage = "enrollment";
  assert.equal(await button(page, "批量批准").count(), 0);
  let modal = await open(page, row("SYNTHETIC-APPROVE"), "审批", "核对并审批注册");
  assert.equal(await modal.getByLabel("设备短码").count(), 1);
  assert.equal(await button(modal, "修改组织归属").count(), 1);
  await modal.getByLabel("设备短码").fill("7314");
  assert.equal((await confirm(page, modal, enroll + "/approve", 200, "批准入网")).approved, 1);
  await row("SYNTHETIC-APPROVE").waitFor({ state: "detached" });
  await page.getByRole("checkbox", { name: "选择 SYNTHETIC-REJECT" }).check();
  modal = await open(page, page, "批量拒绝", "批量拒绝注册");
  await modal.getByLabel("原因").fill("隔离验证拒绝");
  assert.equal((await confirm(page, modal, enroll + "/reject", 200, "确认拒绝")).rejected, 1);
  await row("SYNTHETIC-REJECT").waitFor({ state: "detached" });
  const buckets = ui(page, "navigation", "注册状态筛选");
  await buckets.getByRole("link", { name: /^已生效/ }).click();
  await ui(row("DEV-002"), "link", "DEV-002").click();
  await page.locator("h1 .shared-atomic-value").filter({ hasText: /^DEV-002$/ }).waitFor();
  await page.goBack();
  modal = await open(page, row("DEV-002"), "查看详情", "注册申请详情");
  await button(modal, "吊销").click();
  modal = page.getByRole("dialog", { name: "吊销注册申请", exact: true });
  await modal.getByLabel("原因").fill("隔离验证吊销");
  await confirm(page, modal, enroll + "/DEV-002/revoke", 200, "确认吊销");
  await row("DEV-002").waitFor({ state: "detached" });

  stage = "key receipt refresh and readback failure";
  await select("自动化装机密钥", "装机密钥");
  const keyID = "ik-stage3_01.a";
  const createKey = async id => {
    const modal = await open(page, page, "创建装机密钥");
    await modal.getByLabel("密钥 ID（选填）").fill(id);
    return confirm(page, modal, keys, 201, "确认创建");
  };
  modal = await open(page, page, "创建装机密钥");
  const keyField = modal.getByLabel("密钥 ID（选填）");
  assert.equal(await keyField.getAttribute("maxlength"), "128");
  assert.match(await keyField.getAttribute("title"), /留空自动生成/);
  await modal.getByText(/留空自动生成/).waitFor();
  const creationRequests = request => request.method() === "POST" && new URL(request.url()).pathname === keys;
  let invalidPosts = 0;
  function countInvalidPosts(request) {
    if (creationRequests(request)) invalidPosts++;
  }
  page.on("request", countInvalidPosts);
  assert.equal(await keyField.evaluate(input => input.checkValidity()), true);
  for (const invalidID of ["临时密钥", "key name", "key:name", "key/name", ".", ".."]) {
    await keyField.fill(invalidID);
    assert.equal(await keyField.evaluate(input => input.validity.patternMismatch), true, invalidID);
    await button(modal, "确认创建").click();
    assert.equal(await keyField.evaluate(input => document.activeElement === input), true);
  }
  page.off("request", countInvalidPosts);
  assert.equal(invalidPosts, 0);
  await keyField.fill(keyID);
  assert.equal(await keyField.evaluate(input => input.checkValidity()), true);
  const create = await confirm(page, modal, keys, 201, "确认创建");
  assert.equal(create.key.id, keyID);
  const secretDialog = ui(page, "dialog", "一次性装机密钥回执");
  assert.ok(create.installer_key);
  const keyOutput = secretDialog.getByLabel("密钥交付内容", { exact: true });
  await button(secretDialog, "显示明文").click();
  assert.ok(await keyOutput.textContent() === create.installer_key, "new key receipt matches the write result");
  await button(secretDialog, "关闭回执").click();
  await noReceipt();
  assert.equal(await page.getByText(create.installer_key, { exact: true }).count(), 0);
  assert.ok(!(await (await context.request.get(base + keys)).text()).includes(create.installer_key));

  await button(row(keyID), "审计").click();
  modal = ui(page, "dialog", "装机密钥审计");
  await ui(modal, "region", "装机密钥审计").waitFor();
  await button(modal, "关闭").click();
  modal = await open(page, row(keyID), "轮换", "轮换装机密钥");
  await modal.getByLabel("原因").fill("隔离验证轮换");
  const rotated = await confirm(page, modal, keys + "/" + keyID + "/rotate", 200, "确认轮换");
  assert.ok(rotated.installer_key && rotated.installer_key !== create.installer_key);
  await button(secretDialog, "显示明文").click();
  assert.ok(await keyOutput.textContent() === rotated.installer_key, "rotated key receipt matches the write result");
  await page.evaluate(path => {
    history.pushState(null, "", path);
    window.dispatchEvent(new PopStateEvent("popstate"));
  }, shell + "?view=bandwidth");
  await view(page, "带宽状态");
  await noReceipt();
  await page.goBack();
  await ui(page, "region", "装机密钥").waitFor();
  assert.equal(await page.getByText(rotated.installer_key, { exact: true }).count(), 0);
  modal = await open(page, row(rotated.key.id), "吊销", "吊销装机密钥");
  await modal.getByLabel("原因").fill("隔离验证回收密钥");
  await confirm(page, modal, keys + "/" + rotated.key.id + "/revoke", 200, "确认吊销");
  await row(rotated.key.id).waitFor({ state: "detached" });

  modal = await open(page, page, "创建装机密钥");
  await modal.getByLabel("密钥 ID（选填）").fill("readback-unavailable");
  await expectFixtureError(page, keys, 503);
  await confirm(page, modal, keys, 201, "确认创建");
  await secretDialog.waitFor();
  await page.getByText(/写入已成功，列表刷新失败/).waitFor();
  await hide(page);
  await noReceipt();
  await restore(page);
  await row("readback-unavailable").waitFor();

  stage = "legacy credentials alias";
  assert.equal(await page.evaluate(() => window.fixtureDocument), marker);
  assert.equal(documents.length, startDocs);
  await page.goto(base + shell + "?view=bootstrap-links&include_revoked=true");
  await ui(page, "region", "装机密钥").waitFor();
  assert.match(page.url(), /view=enrollment&tab=credentials&include_revoked=true$/);
  assert.equal(traffic.filter(response => response.path.startsWith(links)).length, 0);
  startDocs = documents.length;
  marker = await page.evaluate(() => window.fixtureDocument = Math.random());

  stage = "bandwidth and P2P polling";
  await select("带宽状态", "采样");
  await page.getByText("基准限速").waitFor();
  await page.getByText("16.00 Mbps").first().waitFor();
  assert.equal(await button(page, "修改限速").count(), 0);
  await page.clock.install();
  const initial = reply(page, p2p, "GET", 200);
  await select("P2P 监控", "P2P 完成数据");
  const rolling = await (await initial).json();
  assert.equal(Date.parse(rolling.to) - Date.parse(rolling.from), 7 * 86400000);
  assert.equal(rolling.unspecified_ratio, 0.25);
  const next = reply(page, p2p, "GET", 200);
  await page.clock.runFor(10000);
  assert.ok((await (await next).json()).to > rolling.to);
  const from = "2026-01-01T00:00:00Z";
  const to = "2026-01-07T00:00:00Z";
  await page.locator("[name=from]").fill(from);
  await page.locator("[name=to]").fill(to);
  const [first] = await Promise.all([reply(page, p2p, "GET", 200), button(page, "查询").click()]);
  const firstBody = await first.json();
  assert.deepEqual([firstBody.from, firstBody.to], [from, to]);
  const fixedPoll = reply(page, p2p, "GET", 200);
  await page.clock.runFor(10000);
  const secondBody = await (await fixedPoll).json();
  assert.deepEqual([secondBody.from, secondBody.to], [from, to]);
  const pollCount = () => traffic.filter(item => item.path === p2p).length;
  const beforeHide = pollCount();
  await hide(page);
  await page.clock.runFor(11000);
  assert.equal(pollCount(), beforeHide);
  const resume = reply(page, p2p, "GET", 200);
  await restore(page);
  await resume;
  const rollingAgain = reply(page, p2p, "GET", 200);
  await ui(page, "link", "恢复 7 天滚动窗口").click();
  assert.ok(!new URL((await rollingAgain).url()).searchParams.has("from"));
  await select("自动化装机密钥", "装机密钥");
  const beforeNav = pollCount();
  await page.clock.runFor(11000);
  assert.equal(pollCount(), beforeNav);
  assert.equal(await page.evaluate(() => window.fixtureDocument), marker);
  assert.equal(documents.length, startDocs);

  stage = "403 during receipt and 401 cleared session";
  await createKey("access-revocation");
  await secretDialog.waitFor();
  await expectFixtureError(page, keys, 403);
  await focus(page);
  await noReceipt();
  await ui(page, "region", "装机密钥").waitFor({ state: "detached" });
  await button(page, "账号菜单").waitFor();
  assert.equal(await page.getByText("登录会话已失效。", { exact: true }).count(), 0);
  await login(page, "operator");
  await select("P2P 监控", "P2P 完成数据");
  await expectFixtureError(page, p2p, 403);
  const forbidden = reply(page, p2p, "GET", 403);
  await page.clock.runFor(10000);
  await forbidden;
  await ui(page, "region", "P2P 完成数据").waitFor({ state: "detached" });
  const beforeForbidden = pollCount();
  await page.clock.runFor(21000);
  assert.equal(pollCount(), beforeForbidden);

  const viewer = await trackedContext();
  page = await viewer.newPage();
  await login(page, "viewer");
  for (const [menu, writeLabel] of [["自动化装机密钥", "创建装机密钥"], ["带宽状态", "修改限速"]]) {
    await select(menu);
    assert.equal(await button(page, writeLabel).count(), 0);
  }
  await select("注册审批");
  for (const name of ["审批", "拒绝", "吊销", "批量批准", "批量拒绝"]) assert.equal(await button(page, name).count(), 0);
  await select("P2P 监控", "P2P 完成数据");
  await page.clock.install();
  expected.add(p2p + ":401");
  expected.add("/api/v1/ops/auth/whoami:401");
  await viewer.clearCookies();
  const unauthorized = reply(page, "/api/v1/ops/auth/whoami", "GET", 401);
  await focus(page);
  await unauthorized;
  await ui(page, "region", "P2P 完成数据").waitFor({ state: "detached" });
  const relogin = page.getByRole("link", { name: /登录/ });
  await relogin.waitFor();
  assert.match(await relogin.getAttribute("href"), /^\/login\?redirect=%2Fdashboard%2Frecovery-preview/);
  const beforeRevoked = pollCount();
  await page.clock.runFor(21000);
  assert.equal(pollCount(), beforeRevoked);

  stage = "scoped P2P and Go share";
  const restricted = await trackedContext();
  page = await restricted.newPage();
  await login(page, "scoped");
  await select("注册审批");
  await page.getByText("当前筛选范围暂无注册记录。", { exact: true }).waitFor();
  for (const name of ["拒绝", "吊销", "批量拒绝"]) assert.equal(await button(page, name).count(), 0);
  assert.equal(await ui(page.getByRole("navigation", { name: "终端入网页签", exact: true }), "link", "自动化装机密钥").count(), 0);
  assert.equal((await restricted.request.get(base + shell + "?view=bandwidth")).status(), 403);
  await select("P2P 监控", "P2P 完成数据");
  assert.equal((await restricted.request.get(base + p2p + "?label.file-acl-partition=B")).status(), 403);
  const shared = await trackedContext();
  const grant = await shared.request.post(base + "/api/v1/dashboard/share", {
    headers: { Authorization: "Bearer " + process.env.UI_SHARE_ISSUER },
    data: { page: "p2p", label_key: "file-acl-partition", label_value: "A" },
  });
  assert.equal(grant.status(), 401, "the legacy Bearer cannot issue a browser share");
  const deniedShare = await shared.request.get(base + "/dashboard/p2p", { maxRedirects: 0 });
  assert.ok([302, 401, 403].includes(deniedShare.status()));
  await deniedShare.dispose();
  const shareJSON = await shared.request.get(base + enroll);
  assert.equal(shareJSON.status(), 401);
  assert.equal(shareJSON.headers()["cache-control"], "no-store");
  assert.equal(shareJSON.headers()["www-authenticate"], undefined);

  assert.ok(traffic.some(response => response.path === bandwidth));
  for (const { path, headers } of traffic) {
    assert.equal(headers["cache-control"], "no-store", path);
    assert.equal(headers["www-authenticate"], undefined, path);
  }
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  assert.deepEqual(traffic.filter(({ path }) =>
    /\/(?:bootstrap-links|runtime-config|worker|archive|unarchive|soft-delete)(?:\/|$)/.test(path)), []);
  console.log(JSON.stringify({ viewport: [width, height], administrationResponses: traffic.length,
    unexpectedConsoleErrors: errors.length, externalRequests: external.length, legacyShareDenied: true }));
} catch (failure) {
  console.error("Stage 3 browser fixture failed during", stage, "at", page && new URL(page.url()).pathname);
  console.error("Recent HTTP statuses", traffic.slice(-8).map(({ path, method, status }) => ({ path, method, status })));
  console.error("Unexpected browser errors", errors);
  console.error(redact(failure.stack || String(failure)));
  process.exitCode = 1;
} finally {
  await browser.close();
}
