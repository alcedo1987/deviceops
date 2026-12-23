import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const base = process.env.UI_FIXTURE_ORIGIN;
assert.match(base, /^http:\/\/127\.0\.0\.1:\d+$/);
const width = Number(process.env.UI_WIDTH);
assert([1440, 390].includes(width));
const height = width === 1440 ? 960 : 844;
const preview = "/dashboard/recovery-preview";
const taskHome = preview + "?view=tasks";
const taskURL = taskHome + "&task_id=synthetic-task-a";
const batchURL = taskURL + "&batch_id=synthetic-batch-a";
const deviceURL = preview + "?view=devices&device_id=DEV-001";
const releaseAPI = "/api/v1/ops/releases";
const batchAPI = releaseAPI + "/synthetic-task-a/batches/synthetic-batch-a";
const deviceAPI = "/api/v1/ops/devices/DEV-001";
const desktopAPI = "/api/v1/ops/remote-desktop/sessions";
const attendAPI = batchAPI + "/devices/DEV-001/attend-install";
const redact = value => value.replace(/\b[a-f0-9]{64}\b/gi, "[redacted]");
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
    "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
const context = await browser.newContext({ viewport: { width, height }, serviceWorkers: "block" });
const external = [];
const errors = [];
const documents = [];
const posts = [];
const expected = new Set();
const managementResponses = [];
function monitor(page) {
  page.on("pageerror", error => errors.push(redact(error.message)));
  page.on("console", message => {
    if (message.type() !== "error") return;
    const location = message.location().url;
    const code = /^Failed to load resource:.*\b(401|403|503)\b/.exec(message.text())?.[1];
    if (code && location && expected.has(new URL(location).pathname + ":" + code)) return;
    errors.push(redact(message.text()));
  });
}
context.on("page", monitor);
context.on("request", req => {
  const path = new URL(req.url()).pathname;
  if (req.isNavigationRequest()) documents.push(path);
  if (req.method() === "POST") posts.push(path);
});
context.on("response", reply => {
  const path = new URL(reply.url()).pathname;
  if (path.startsWith("/api/v1/ops/")) managementResponses.push([path, reply.headers()["cache-control"], reply.headers()["www-authenticate"], reply.status()]);
});
await context.route("**/*", route => {
  if (new URL(route.request().url()).origin === base) return route.continue();
  external.push(new URL(route.request().url()).origin);
  return route.abort();
});

try {
  const page = await context.newPage();
  const button = name => page.getByRole("button", { name, exact: true });
  const heading = name => page.getByRole("heading", { name, exact: true });
  const link = name => page.getByRole("link", { name, exact: true });
  const nav = name => page.getByRole("navigation", { name: "Jarvis 工作台导航" }).getByRole("link", { name, exact: true });
  const dialog = name => page.getByRole("dialog", { name, exact: true });
  const count = path => posts.filter(item => path === item).length;
  const response = (path, method, code) => page.waitForResponse(reply => {
    const url = new URL(reply.url());
    return url.pathname === path && reply.request().method() === method && reply.status() === code;
  });
  const noOverflow = async () => {
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
  };
  const login = async (role, destination = taskHome) => {
    await page.goto(base + "/login?redirect=" + encodeURIComponent(destination));
    await page.locator("[name=username]").fill("review-" + role);
    await page.locator("[name=password]").fill(process.env.UI_FIXTURE_PASSWORD);
    await Promise.all([page.waitForURL(base + destination), button("登录").click()]);
    try {
      await page.locator(".management-table").first().waitFor({ timeout: 8000 });
    } catch (failure) {
      console.error("Management login diagnostics", await page.locator("body").innerText(), managementResponses, errors);
      throw failure;
    }
    await noOverflow();
  };
  const open = async (name, title) => {
    await button(name).click();
    const modal = dialog(title);
    await modal.waitFor();
    assert.equal(await modal.evaluate(node => node.matches(":modal")), true);
    assert.equal(await modal.evaluate(node => document.activeElement === node.querySelector("#management-cancel")), true);
    return modal;
  };
  const click = (modal, name) => modal.getByRole("button", { name, exact: true }).click();
  const focus = () => page.evaluate(() => window.dispatchEvent(new Event("focus")));

  await login("operator");
  const doc = await page.evaluate(() => window.managementTestDocument = Math.random());
  const startDocs = documents.length;
  const form = page.locator(".management-form");
  const taskName = "回环草稿 " + width;
  const fillDraft = async name => {
    await form.locator("[name=name]").fill(name);
    await form.locator("select").first().selectOption("demo-release-file-a");
    await form.locator("[name=target_value]").fill("DEV-001");
  };

  await fillDraft(taskName);
  await form.getByText("安装参数（选填）").click();
  assert.equal(await form.locator("[name=install_args]").isDisabled(), true);
  const before = count(releaseAPI);
  const draft = response(releaseAPI, "POST", 201);
  const draftRead = response(releaseAPI, "GET", 200);
  await form.evaluate(node => { node.requestSubmit(); node.requestSubmit(); });
  const saved = await (await draft).json();
  assert.equal(saved.status, "draft");
  await draftRead;
  await link(taskName).waitFor();
  assert.equal(count(releaseAPI) - before, 1);
  await link("查看任务详情").click();
  await heading(taskName).waitFor();
  await nav("发布任务").click();
  await link(taskName).waitFor();

  expected.add(releaseAPI + ":503");
  await fillDraft("回读失败仍保留草稿");
  await page.route(url => url.pathname === releaseAPI && url.searchParams.has("page"),
    route => route.fulfill({ status: 503, headers: { "Cache-Control": "no-store" }, json: { error: "UNAVAILABLE" } }), { times: 1 });
  await button("创建草稿").click();
  await page.getByText(/草稿已创建 · 回读失败仍保留草稿.*列表刷新失败/).waitFor();
  await button("刷新").click();
  await link("回读失败仍保留草稿").waitFor();

  await link("合成交互安装任务").click();
  await page.waitForURL(base + taskURL);
  await heading("合成交互安装任务").waitFor();
  await link("批次 #1").click();
  await page.waitForURL(base + batchURL);
  await heading("批次 #1").waitFor();
  await link("DEV-001").click();
  await page.waitForURL(base + deviceURL);
  await heading("DEV-001").waitFor();
  await link("synthetic-batch-a").waitFor();
  await page.goBack();
  await heading("批次 #1").waitFor();
  await page.goForward();
  await heading("DEV-001").waitFor();
  await link("synthetic-batch-a").click();
  await heading("批次 #1").waitFor();

  const invalid = taskHome + "&batch_id=synthetic-batch-a";
  assert.equal((await context.request.get(base + invalid)).status(), 404);
  await page.evaluate(path => {
    history.pushState(null, "", path);
    window.dispatchEvent(new PopStateEvent("popstate"));
  }, invalid);
  await page.getByText("管理页链接无效。").waitFor();
  await page.goBack();
  await heading("批次 #1").waitFor();

  let modal = await open("接管安装", "确认接管安装");
  await page.route(url => url.pathname === batchAPI, async route => {
    const reply = await route.fetch();
    const next = await reply.json();
    next.devices[0].updated_at = "2026-01-01T00:00:00Z";
    await route.fulfill({ response: reply, json: next });
  }, { times: 1 });
  await focus();
  await modal.waitFor({ state: "detached" });
  await page.getByText("设备状态或确认有效期已变更，请重新核对。").waitFor();
  assert.equal(count(attendAPI), 0);
  const restored = response(batchAPI, "GET", 200);
  await button("刷新").click();
  await restored;
  modal = await open("接管安装", "确认接管安装");
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pagehide")));
  await modal.waitFor({ state: "detached" });
  assert.equal(await page.locator(".management-table").count(), 0);
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })));
  modal = await open("接管安装", "确认接管安装");

  const attended = response(attendAPI, "POST", 200);
  await modal.getByRole("button", { name: "确认接管安装" }).evaluate(node => { node.click(); node.click(); });
  assert.equal((await (await attended).json()).accepted, true);
  await link("打开目标设备").waitFor();
  await button("接管安装").waitFor({ state: "detached" });
  assert.equal(count(attendAPI), 1);
  await noOverflow();
  await link("打开目标设备").click();
  await heading("DEV-001").waitFor();

  modal = await open("远程桌面", "发起远程桌面");
  assert.equal(count(desktopAPI), 0);
  const openedDesktop = page.waitForResponse(reply =>
    new URL(reply.url()).pathname === desktopAPI && reply.request().method() === "POST");
  await click(modal, "发起远程桌面");
  const desktopReply = await openedDesktop;
  assert.equal(desktopReply.status(), 200, "the synthetic device accepts a remote preflight");
  modal = dialog("确认连接远程桌面");
  await modal.waitFor({ timeout: 8000 }).catch(async error => {
    throw new Error("remote confirmation dialog did not open: " + await page.locator(".management-view").innerText(), { cause: error });
  });
  assert.equal(await modal.evaluate(node => document.activeElement === node.querySelector("#management-cancel")), true);
  assert.equal(await link("进入远程桌面").count(), 0);
  const confirmCount = () => posts.filter(path => path.startsWith(desktopAPI + "/") && path.endsWith("/confirm")).length;
  await page.keyboard.press("Escape");
  assert.equal(confirmCount(), 0);
  modal = await open("远程桌面", "发起远程桌面");
  await click(modal, "发起远程桌面");
  const confirmRequest = page.waitForRequest(request => {
    const path = new URL(request.url()).pathname;
    return request.method() === "POST" && path.startsWith(desktopAPI + "/") && path.endsWith("/confirm");
  });
  await click(dialog("确认连接远程桌面"), "确认连接远程桌面");
  const confirmBody = (await confirmRequest).postDataJSON();
  assert.ok(Object.hasOwn(confirmBody, "challenge_id") && !Object.hasOwn(confirmBody, "takeover"), "ordinary confirm payload");
  const handoff = link("进入远程桌面");
  await handoff.waitFor();
  assert.equal(confirmCount(), 1);
  assert.ok(/^\/remote-desktop\/connect\?grant=[a-f0-9]{64}$/.test(await handoff.getAttribute("href")), "invalid handoff target");
  await noOverflow();
  assert.equal(await page.evaluate(() => window.managementTestDocument), doc);
  assert.equal(documents.length, startDocs, "same-shell navigation reloaded the document");
  const popupReady = page.waitForEvent("popup");
  await handoff.click();
  const popup = await popupReady;
  await popup.getByText(/会话已就绪/).waitFor();
  const target = new URL(popup.url());
  assert.ok(target.origin === base && /^\/remote-desktop\/sessions\/[0-9a-z-]+\/bridge$/.test(target.pathname) && !target.search, "invalid popup target");
  await popup.close();
  await handoff.waitFor({ state: "detached" });

  expected.add(deviceAPI + ":403");
  await page.route(url => url.pathname === deviceAPI,
    route => route.fulfill({ status: 403, headers: { "Cache-Control": "no-store" }, json: { error: "FORBIDDEN" } }), { times: 1 });
  await focus();
  await page.getByText("当前会话已无此操作权限。").waitFor();
  assert.equal(await page.locator(".management-table").count(), 0);
  assert.equal(await button("远程桌面").count(), 0);
  assert.equal(await page.getByRole("dialog").count(), 0);

  await login("viewer");
  assert.equal(await button("创建草稿").count(), 0);
  assert.equal((await page.goto(base + deviceURL)).status(), 200);
  await heading("DEV-001").waitFor();
  assert.equal(await button("远程桌面").count(), 0);
  await noOverflow();
  const logout = page.waitForResponse(reply => new URL(reply.url()).pathname === "/dashboard/logout", { timeout: 8000 });
  await button("退出会话").click();
  assert.equal((await logout).status(), 204);
  await page.waitForURL(base + "/login");
  assert((await context.cookies()).every(cookie => cookie.name !== "dashboard_auth_token_v1"));
  await login("operator", batchURL);
  await context.clearCookies();
  expected.add(batchAPI + ":401");
  await focus();
  const relogin = link("重新登录");
  await relogin.waitFor();
  const redirect = new URL(await relogin.getAttribute("href"), base).searchParams.get("redirect");
  assert.equal(redirect, batchURL);
  assert.equal(await page.locator(".management-table").count(), 0);

  assert(managementResponses.length > 0);
  assert(managementResponses.every(([, cache, basic]) => cache === "no-store" && basic === undefined));
  assert.deepEqual(external, []);
  assert.deepEqual(errors, []);
  console.log(`Chrome ${width}×${height}: SPA history and deep links, two drafts and refresh feedback, one attended dispatch, challenge and nonce handoff, 401/403 clear, no-store, zero external requests and application errors`);
} catch (error) {
  console.error(redact(error.stack || String(error)));
  process.exitCode = 1;
} finally {
  await browser.close();
}
