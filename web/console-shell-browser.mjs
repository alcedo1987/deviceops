import { chooseRoundOption, roundValue } from "./round-select-browser.mjs";
import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { checkEnrollmentBrowserFlow } from "./enrollment-browser-flow.mjs";
import { checkFileBrowserFlow } from "./files-browser-flow.mjs";
import { checkReleaseBrowserFlow } from "./release-browser-flow.mjs";
import { checkOrganizationBrowserFlow } from "./organization-browser-flow.mjs";
import { checkPeopleBrowserFlow } from "./people-browser-flow.mjs";
import { checkDistributionBrowserFlow } from "./distribution-browser-flow.mjs";
import { accountPasswordPath, accountSessionsPath, checkAccountSecurity, expectedPasswordConsoleError } from "./e2e/account-security-flow.mjs";
import { checkTerminalPolicyReadOnly, checkTerminalPolicyWrites, checkTerminalProjectionAPI,
  terminalPolicyHref, terminalPolicyPaths, terminalProjectionPath } from "./e2e/terminal-policy-flow.mjs";

const origin = process.env.UI_FIXTURE_ORIGIN;
assert.match(origin, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
const password = process.env.UI_FIXTURE_PASSWORD;
assert.ok(password);
const width = Number(process.env.UI_WIDTH);
assert.ok([1440, 390].includes(width));
const viewport = { width, height: width === 1440 ? 900 : 844 };
const preview = "/dashboard/recovery-preview";
const whoami = "/api/v1/ops/auth/whoami";
const deviceAPI = "/api/v1/ops/devices";
const device = "DEV-001";
const desktopAPI = "/api/v1/ops/remote-desktop/sessions";
const labelWriteAPI = "/api/v1/ops/grouping/devices/" + device + "/labels";
const connectPath = "/remote-desktop/connect";
const deviceListHref = preview + "?view=devices&status=online";
const policyWritePaths = new Set([terminalPolicyPaths.pull, terminalPolicyPaths.apps, terminalPolicyPaths.params, terminalPolicyPaths.templates]);
const profileHref = preview + "?view=profile";
const profileHeadings = ["个人资料", "我的权限与管辖范围", "账号安全与会话管理", "工作台个人偏好"];
const confirmPath = path => path.startsWith(desktopAPI + "/") && path.endsWith("/confirm");
const redact = value => value.replace(/\b[a-f0-9]{64}\b/gi, "[redacted]");
const chrome = process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const browser = await chromium.launch({
  executablePath: chrome,
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
    "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});

async function runScenario(viewport, name, run, { allowDesktop = false, allowLabelWrite = false, allowedPosts = [] } = {}) {
  const context = await browser.newContext({ viewport, serviceWorkers: "block" });
  const external = [], errors = [], requests = [];
  const accountWrites = [];
  const terminalWrites = [];
  let passwordRejectionExpected = false, passwordRejectionLogged = false;
  function permitAccount(method, path, expected) {
    assert.equal(name, "W1a account security and Cookie rotation");
    const password = method === "POST" && path === accountPasswordPath;
    assert.ok(password || method === "DELETE" && path.startsWith(accountSessionsPath + "/"));
    if (expected === 422) {
      assert.ok(password && !passwordRejectionExpected);
      passwordRejectionExpected = true;
    }
    accountWrites.push(method + " " + path);
  }
  function permitTerminal(method, path) {
    assert.equal(name, "W1b terminal policy administration and audit");
    assert.ok(["POST", "PUT", "DELETE"].includes(method) && policyWritePaths.has(path));
    terminalWrites.push(method + " " + path);
  }
  function localOnly(route) {
    const url = new URL(route.request().url());
    if (url.origin === origin) return route.continue();
    external.push(url.origin);
    return route.abort();
  }
  try {
    await context.route("**/*", localOnly);
    const page = await context.newPage();
    page.setDefaultTimeout(8000);
    page.on("request", request => {
      const { pathname: path, searchParams } = new URL(request.url());
      const record = { path, method: request.method() };
      if (path === deviceAPI) record.status = searchParams.get("status");
      requests.push(record);
    });
    page.on("pageerror", error => errors.push(redact(error.message)));
    page.on("console", message => {
      if (message.type() === "error") {
        const location = message.location().url;
        const path = location.startsWith(origin) ? new URL(location).pathname : location;
        if (passwordRejectionExpected && !passwordRejectionLogged && expectedPasswordConsoleError(path, message.text())) {
          passwordRejectionLogged = true;
          return;
        }
        errors.push(redact(path + " " + message.text()));
      }
    });

    const checkViewport = async () => {
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), viewport.width);
    };
    const receipt = await run({ page, context, requests, checkViewport, permitAccount, permitTerminal, newPeerContext: async () => {
      const peer = await browser.newContext({ viewport, serviceWorkers: "block" });
      await peer.route("**/*", localOnly);
      return peer;
    } });
    assert.deepEqual(external, [], "outbound context requests");
    assert.deepEqual(errors, [], "page/console errors");
    assert.deepEqual(requests.filter(({ path }) => /\/(?:bootstrap-links|runtime-config|worker|archive|unarchive|soft-delete)(?:\/|$)/.test(path)), []);
    assert.deepEqual(requests.filter(({ path, method }) => !["GET", "HEAD"].includes(method) && path !== "/login" &&
      !(allowDesktop && method === "POST" && (path === desktopAPI || confirmPath(path))) &&
      !(allowLabelWrite && method === "POST" && path === labelWriteAPI) &&
      !(method === "POST" && allowedPosts.includes(path)) &&
      !accountWrites.includes(method + " " + path) && !terminalWrites.includes(method + " " + path)), []);
    assert.deepEqual(requests.filter(({ path, method }) => method === "POST" && path === accountPasswordPath ||
      method === "DELETE" && path.startsWith(accountSessionsPath + "/")).map(({ path, method }) => method + " " + path),
      accountWrites);
    assert.deepEqual(requests.filter(({ path, method }) => policyWritePaths.has(path) && !["GET", "HEAD"].includes(method))
      .map(({ path, method }) => method + " " + path), terminalWrites);
    console.log(JSON.stringify({ viewport: viewport.width + "x" + viewport.height, scenario: name, pageConsoleErrors: 0,
      externalRequests: 0, unexpectedWrites: 0, horizontalOverflow: 0, deferredAPIRequests: 0, ...receipt }));
  } finally {
    await context.close();
  }
}

const button = (page, name) => page.getByRole("button", { name, exact: true });
const heading = (page, name) => page.getByRole("heading", { name, exact: true });
const link = (page, name) => page.getByRole("link", { name, exact: true });
const deviceHeading = page => page.locator("h1 .shared-atomic-value").filter({ hasText: /^DEV-001$/ });

async function checkUnifiedProfile(page) {
  await heading(page, "我的").waitFor();
  for (const name of profileHeadings) await heading(page, name).waitFor();
  assert.equal(await page.getByRole("navigation", { name: "我的页签", exact: true }).count(), 0);
  const security = page.locator("#profile-security");
  await security.getByText("当前会话", { exact: true }).waitFor();
}

async function checkPasswordForm(page) {
  const dialog = page.getByRole("dialog", { name: "修改口令", exact: true });
  await dialog.getByText("修改后，当前浏览器保持登录，其他会话将下线。", { exact: true }).waitFor();
  for (const [name, autocomplete] of [["当前口令", "current-password"], ["新口令", "new-password"], ["确认新口令", "new-password"]]) {
    const input = dialog.getByLabel(name, { exact: true });
    assert.equal(await input.getAttribute("type"), "password");
    assert.equal(await input.getAttribute("autocomplete"), autocomplete);
    assert.equal(await input.isEnabled(), true);
  }
  await dialog.getByText("0 / 72 字节", { exact: true }).waitFor();
  assert.equal(await button(dialog, "保存口令").isDisabled(), true);
  return dialog;
}

async function login(page, username, redirect) {
  await page.goto(origin + "/login?redirect=" + encodeURIComponent(redirect));
  await page.locator('input[name="username"]').fill(username);
  await page.locator('input[name="password"]').fill(password);
  await button(page, "登录").click();
}

async function openCommand(page, shortcut) {
  const trigger = button(page, "打开命令面板");
  await trigger.focus();
  await page.keyboard.press(shortcut);
  const dialog = page.getByRole("dialog", { name: "命令面板", exact: true });
  await dialog.waitFor();
  assert.equal(await dialog.evaluate(node => node.matches(":modal")), true);
  await page.waitForFunction(() => document.activeElement?.getAttribute("aria-label") === "搜索模块与页签");
  await dialog.getByRole("textbox", { name: "搜索模块与页签" }).fill("设备管理");
  await dialog.getByRole("button", { name: /设备管理/ }).waitFor();
  await page.keyboard.press("Escape");
  await dialog.waitFor({ state: "hidden" });
  assert.equal(await trigger.evaluate(node => node === document.activeElement), true, "focus restored after Escape");
}

const navigationGroups = [
  { name: "核心运维", link: "终端入网" },
  { name: "Jarvis 智能运维", link: "恢复事件中心" },
  { name: "组织与系统", link: "设备组织结构" },
];

async function checkNavigationGroups(sidebar, expected) {
  for (const [index, group] of navigationGroups.entries()) {
    const toggle = button(sidebar, group.name);
    assert.equal(await toggle.getAttribute("aria-expanded"), String(expected[index]), group.name);
    const id = await toggle.getAttribute("aria-controls");
    assert.ok(id, group.name);
    const section = sidebar.locator("#" + id);
    assert.equal(await section.isVisible(), expected[index], group.name);
    assert.equal(await link(section, group.link).isVisible(), expected[index], group.name);
  }
}

async function changeNavigationGroups(sidebar) {
  for (const group of navigationGroups) await button(sidebar, group.name).click();
}

async function checkProfileChevron(sidebar, visible = true) {
  const profile = link(sidebar, "我的");
  assert.equal(await profile.getAttribute("href"), profileHref);
  const chevron = profile.locator(".ops-side-profile-chevron");
  if (visible) assert.equal(await chevron.getAttribute("aria-hidden"), "true");
  assert.equal(await chevron.isVisible(), visible);
}

async function checkShell({ page, requests, checkViewport }) {
  const width = page.viewportSize().width;
  await login(page, "review-admin", "/dashboard/");
  await page.waitForURL(origin + preview + "?view=overview");
  await heading(page, "运维总览").waitFor();
  assert.ok(requests.some(({ path }) => path === preview + "/app.js"), "embedded app script was requested");
  assert.ok(requests.some(({ path }) => path === preview + "/app.css"), "embedded app stylesheet was requested");
  await checkViewport();
  if (width === 1440) {
    const sidebar = page.locator(".ops-sidebar");
    await checkNavigationGroups(sidebar, [true, true, false]);
    await checkProfileChevron(sidebar);
    await button(sidebar, "核心运维").click();
    await checkNavigationGroups(sidebar, [false, true, false]);
    await button(sidebar, "Jarvis 智能运维").click();
    await checkNavigationGroups(sidebar, [false, false, false]);
    await button(sidebar, "组织与系统").click();
    await checkNavigationGroups(sidebar, [false, false, true]);
    assert.deepEqual(await sidebar.locator("#desktop-nav-system a").allTextContents(),
      ["设备组织结构", "人员组织与权限", "终端策略与白名单", "分发与 P2P"]);
    const expanded = button(page, "收起侧栏");
    await expanded.click();
    const collapsed = button(page, "展开侧栏");
    await collapsed.waitFor();
    assert.equal((await page.locator(".ops-sidebar").boundingBox()).width, 64);
    await checkViewport();
    await page.reload();
    await collapsed.waitFor();
    assert.equal((await page.locator(".ops-sidebar").boundingBox()).width, 64);
    await checkNavigationGroups(sidebar, [false, false, true]);
    await checkProfileChevron(sidebar, false);
    await button(sidebar, "核心运维").click();
    await checkNavigationGroups(sidebar, [true, false, true]);
    await button(sidebar, "核心运维").click();
    await collapsed.click();
    await expanded.waitFor();
    await checkNavigationGroups(sidebar, [false, false, true]);
    await changeNavigationGroups(sidebar);
    await checkNavigationGroups(sidebar, [true, true, false]);
  } else {
    assert.equal(await page.locator(".ops-sidebar").isVisible(), false);
    const drawerTrigger = button(page, "打开导航");
    await drawerTrigger.click();
    const drawer = page.getByRole("dialog", { name: "控制台导航", exact: true });
    await drawer.waitFor();
    assert.equal(await drawer.evaluate(node => node.matches(":modal") && node.contains(document.activeElement)), true);
    await checkNavigationGroups(drawer, [true, true, false]);
    await checkProfileChevron(drawer);
    await changeNavigationGroups(drawer);
    await checkNavigationGroups(drawer, [false, false, true]);
    await checkViewport();
    await page.keyboard.press("Escape");
    await drawer.waitFor({ state: "hidden" });
    assert.equal(await drawerTrigger.evaluate(node => node === document.activeElement), true);
    assert.equal(await drawerTrigger.getAttribute("aria-expanded"), "false");
    await page.reload();
    await drawerTrigger.click();
    await checkNavigationGroups(drawer, [false, false, true]);
    await changeNavigationGroups(drawer);
    await checkNavigationGroups(drawer, [true, true, false]);
    await page.keyboard.press("Escape");
    await drawer.waitFor({ state: "hidden" });
  }
  await openCommand(page, "Control+k");
  await openCommand(page, "Meta+k");
  await checkViewport();

  const account = button(page, "账号菜单");
  await account.click();
  const menu = page.locator(".ops-account-popover");
  assert.deepEqual(await menu.locator("a, button").allTextContents(), ["我的主页", "修改口令", "退出会话"]);
  await button(menu, "修改口令").click();
  const passwordDialog = await checkPasswordForm(page);
  await checkViewport();
  await button(passwordDialog, "取消").click();
  await passwordDialog.waitFor({ state: "hidden" });
  await account.click();
  await link(menu, "我的主页").click();
  await page.waitForURL(origin + profileHref);
  await checkUnifiedProfile(page);

  // The local fixture injects a malformed 200 projection to check the
  // data-error branch without turning intentional HTTP errors into console noise.
  const pendingList = url => url.pathname === "/api/v1/ops/enrollments" && url.searchParams.get("status") === "pending";
  const releaseList = url => url.pathname === "/api/v1/ops/releases";
  const headers = { "Cache-Control": "no-store" };
  let pendingReads = 0;
  await page.route(pendingList, route => route.fulfill({ headers, json: ++pendingReads === 1 ? {} : { counts: { pending: 0 } } }));
  await page.route(releaseList, route => route.fulfill({ headers, json: { tasks: [], total: 0 } }));
  try {
    await page.goto(origin + preview + "?view=overview");
    const work = page.getByRole("region", { name: "当前待处置", exact: true });
    await work.getByText("待审批注册暂不可用", { exact: true }).waitFor();
    assert.equal(await work.getByText("当前视角暂无可处置事项", { exact: true }).count(), 0);
    await button(work, "重试 待审批注册").click();
    await work.getByText("当前视角暂无可处置事项", { exact: true }).waitFor();
    assert.equal(await work.locator(".work-item").count(), 0);
    assert.equal(await work.getByText("0 项待处置", { exact: true }).getAttribute("data-active"), "false");
    await checkViewport();
  } finally {
    await page.unroute(pendingList);
    await page.unroute(releaseList);
  }

  await page.goto(origin + preview + "?view=bootstrap-links&include_revoked=true");
  await page.waitForURL(origin + preview + "?view=enrollment&tab=credentials&include_revoked=true");
  await heading(page, "自动化装机密钥").waitFor();
  await page.getByRole("link", { name: "自动化装机密钥", exact: true }).waitFor();
  assert.ok(requests.some(({ path }) => path === "/api/v1/ops/enrollment-keys"), "credential page requested the real fixture API");
  assert.ok(!requests.some(({ path }) => /\/bootstrap-links(?:\/|$)/.test(path)), "legacy alias called bootstrap-links endpoint");
  await checkViewport();
}

async function checkProfile({ page, context, requests, checkViewport }) {
  const href = profileHref + "&tab=permissions";
  await login(page, "review-profile-only", href);
  await page.waitForURL(origin + href);
  await checkUnifiedProfile(page);
  await page.waitForFunction(() => document.activeElement?.id === "profile-permissions");
  await page.getByText("当前账号暂未分配组织范围", { exact: true }).waitFor();
  assert.equal(await button(page, "Jarvis 智能伙伴").count(), 0);
  assert.equal(await page.getByRole("switch", { name: "智能伙伴回复气泡", exact: true }).isDisabled(), true);
  await page.getByText("review-profile-only", { exact: true }).last().waitFor();
  await page.getByRole("button", { name: "退出会话", exact: true }).waitFor();
  assert.equal(await page.locator('meta[name="deviceops-profile-only"][content="1"]').count(), 1);
  assert.equal(await page.locator('meta[name="deviceops-unified"][content="1"]').count(), 1);
  assert.equal(await page.locator('meta[name="deviceops-account-security"][content="1"]').count(), 1);
  for (const name of ["management", "global", "admin", "jarvis-business", "multi-entry", "release-review", "recovery", "shadow-oncall", "terminal-policy"]) {
    assert.equal(await page.locator('meta[name="deviceops-' + name + '"]').count(), 0, name);
  }
  assert.ok(requests.some(({ path }) => path === whoami));
  assert.equal(await page.getByText("当前账号可使用本人账号安全功能。", { exact: true }).count(), 1);
  for (const [tab, target] of [
    ["account", "profile-identity"], ["preferences", "profile-preferences"],
    ["sessions", "profile-security"], ["security", "profile-security"],
  ]) {
    const oldURL = origin + profileHref + "&tab=" + tab;
    await page.goto(oldURL);
    await page.waitForURL(oldURL);
    await checkUnifiedProfile(page);
    await page.waitForFunction(id => {
      const boundary = document.getElementById(id)?.getBoundingClientRect();
      return document.activeElement?.id === id && boundary && boundary.bottom > 0 && boundary.top < innerHeight;
    }, target);
    await checkDeviceViewport(page, checkViewport);
  }
  const logout = button(page, "退出会话");
  await logout.click();
  const confirmation = page.getByRole("dialog", { name: "退出当前会话", exact: true });
  await button(confirmation, "确认退出").waitFor();
  await button(confirmation, "取消").click();
  await confirmation.waitFor({ state: "hidden" });
  assert.equal(await logout.evaluate(node => node === document.activeElement), true);
  assert.deepEqual(requests.filter(({ path }) => path.startsWith("/api/") && path !== whoami && path !== accountSessionsPath), []);
  const forbidden = await context.request.get(origin + preview + "?view=devices", { maxRedirects: 0 });
  assert.equal(forbidden.status(), 403);
  await forbidden.dispose();
  await expectLocalStatus(context, terminalPolicyHref("pull"), 403);
  await expectLocalStatus(context, terminalPolicyPaths.pull, 403);
  await expectLocalStatus(context, terminalProjectionPath(device), 403);
  await checkViewport();
}

async function checkDeviceViewport(page, checkViewport) {
  await checkViewport();
  const layout = await page.locator("body").evaluate(content => ({
    wrappedAtomic: [...content.querySelectorAll(".shared-atomic-value")].filter(element =>
      getComputedStyle(element).whiteSpace !== "nowrap").length,
    flatDeviceOptions: [...content.querySelectorAll("select option")].filter(({ value }) =>
      /^DEV-\d{3}$|^[a-f0-9]{64}$/.test(value)).length,
  }));
  assert.deepEqual(layout, { wrappedAtomic: 0, flatDeviceOptions: 0 });
}

const waitDeviceSearch = (page, keyword) => page.waitForResponse(response => {
  const url = new URL(response.url());
  return url.pathname === deviceAPI && url.searchParams.get("keyword") === keyword &&
    url.searchParams.get("status") === "online" && response.ok();
});

async function openDesktopPreflight(page, trigger) {
  const pending = page.waitForResponse(response => new URL(response.url()).pathname === desktopAPI &&
    response.request().method() === "POST" && response.ok());
  await trigger.click();
  const dialog = page.getByRole("dialog", { name: "远程桌面", exact: true });
  await dialog.getByText("一次性确认凭据已就绪", { exact: true }).waitFor();
  assert.equal(await dialog.evaluate(node => node.matches(":modal")), true);
  assert.equal(await page.getByRole("dialog").count(), 1);
  assert.equal(await dialog.getByText(device, { exact: true }).count(), 1);
  assert.equal(await dialog.getByText("Windows", { exact: true }).count(), 1);
  const seconds = Number(await dialog.getByLabel("确认凭据剩余秒数").innerText());
  assert.ok(seconds > 0 && seconds <= 120);
  assert.equal(await dialog.getByRole("checkbox", { name: "强制接管现有会话" }).count(), 0);
  const { challenge_id: challenge } = await (await pending).json();
  assert.ok(typeof challenge === "string" && /^[a-f0-9]{64}$/.test(challenge), "unexpected challenge format");
  const leaksChallenge = await page.evaluate(secret => [location.href, document.body.innerText,
    JSON.stringify(localStorage), JSON.stringify(sessionStorage)].some(value => value.includes(secret)), challenge);
  assert.equal(leaksChallenge, false, "challenge must stay in dialog memory");
  return dialog;
}

async function inspectDetails(page, checkViewport) {
  const tabs = page.getByRole("navigation", { name: "设备管理页签", exact: true });
  const tab = name => link(tabs, name);
  await deviceHeading(page).waitFor();
  await heading(page, "运行中进程与关键服务").waitFor();
  assert.equal(await tab("运行状态").getAttribute("aria-current"), "page");
  const cards = page.getByRole("region", { name: "设备运行状态", exact: true });
  assert.equal(await cards.getByRole("article").count(), 8);
  const health = cards.getByRole("article").filter({ has: heading(page, "综合健康度") });
  await health.getByText("健康评分暂未采集 · Phase 2", { exact: true }).waitFor();
  await health.getByText("本次开机运行时长未采集", { exact: true }).waitFor();
  const cpu = cards.getByRole("article").filter({ has: heading(page, "CPU") });
  await cpu.getByText("Fixture CPU", { exact: true }).waitFor();
  await cpu.getByText("0%", { exact: true }).waitFor();
  await cards.getByRole("article").filter({ has: heading(page, "图形会话与远程协助") })
    .getByText("GPU 未采集", { exact: true }).waitFor();
  await page.getByText("当前未采集终端进程数据。", { exact: true }).waitFor();
  await checkDeviceViewport(page, checkViewport);

  await tab("发布批次").click();
  await heading(page, "所属发布批次").waitFor();
  const history = page.getByRole("region", { name: "发布批次", exact: true });
  const attended = history.getByRole("listitem").filter({ hasText: "人工接管" }).first();
  assert.match(await link(attended, "查看任务").getAttribute("href"), /view=release&tab=software&task_id=[^&]+$/);
  assert.match(await attended.getByRole("link", { name: /^批次 / }).getAttribute("href"), /task_id=[^&]+&batch_id=[^&]+/);
  await checkDeviceViewport(page, checkViewport);

  await tab("远程审计与日志").click();
  const audit = page.getByRole("table", { name: "远程桌面审计", exact: true });
  const auditRow = audit.getByRole("row").filter({ hasText: "手动结束" });
  await auditRow.getByText("已结束", { exact: true }).waitFor();
  await auditRow.getByText("控制台", { exact: true }).waitFor();
  await audit.getByRole("row").filter({ hasText: "设备平台未知" }).getByText("对话入口", { exact: true }).waitFor();
  assert.ok(!(await audit.innerText()).includes("fixture-hidden-audit-actor"));
  assert.ok(!(await audit.innerText()).includes("192.0.2.99"));
  const logs = page.getByRole("table", { name: "设备日志", exact: true });
  await logs.getByText("浏览器合成设备日志", { exact: true }).waitFor();
  const alerts = page.getByRole("table", { name: "关联告警", exact: true });
  const alertLink = link(alerts.getByRole("row").filter({ hasText: "浏览器合成设备日志" }), "查看告警");
  assert.match(await alertLink.getAttribute("href"), /view=alerts&tab=alerts&device_id=DEV-001#alert\/shell-fixture-log$/);
  const activityURL = page.url();
  await alertLink.click();
  await heading(page, "浏览器合成设备日志").waitFor();
  await page.goBack();
  await page.waitForURL(activityURL);
  await checkDeviceViewport(page, checkViewport);

  await tab("标签与能力清单").click();
  await heading(page, "设备标识与组织").waitFor();
  await heading(page, "能力清单").waitFor();
  await page.getByText("心跳遥测", { exact: true }).waitFor();
  await page.getByText("heartbeat_metrics", { exact: true }).waitFor();
  await button(page, "编辑单设备受控标签").click();
  const editor = page.getByRole("dialog", { name: "编辑单设备受控标签", exact: true });
  const keys = editor.getByLabel("标签键", { exact: true });
  const values = editor.getByLabel("标签值", { exact: true });
  await chooseRoundOption(keys, "fixture-empty-label");
  await editor.getByText("此标签键暂无候选值。", { exact: true }).waitFor();
  assert.equal(await button(editor, "保存标签").isEnabled(), false);
  const candidates = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.pathname === "/api/v1/ops/catalog/label-values" && url.searchParams.get("key") === "fixture-view-label";
  });
  await chooseRoundOption(keys, "fixture-view-label");
  assert.equal((await candidates).status(), 200);
  await chooseRoundOption(values, "浏览器回读标签");
  const labelWrite = page.waitForResponse(response => new URL(response.url()).pathname === labelWriteAPI &&
    response.request().method() === "POST");
  await button(editor, "保存标签").click();
  const labelResponse = await labelWrite;
  assert.equal(labelResponse.status(), 200);
  assert.deepEqual(labelResponse.request().postDataJSON(), { key: "fixture-view-label", value: "浏览器回读标签", source: "manual" });
  await editor.waitFor({ state: "hidden" });
  await page.getByText("浏览器回读标签", { exact: true }).waitFor();
  await checkDeviceViewport(page, checkViewport);

  assert.equal(await tab("终端文件").count(), 0, "the terminal file feature is disabled in this fixture");
  await checkDeviceViewport(page, checkViewport);
}

async function expectLocalStatus(context, path, expected) {
  const response = await context.request.get(origin + path, { maxRedirects: 0 });
  try { assert.equal(response.status(), expected, path); }
  finally { await response.dispose(); }
}

async function checkDeviceOperations({ page, context, requests, checkViewport }) {
  const initiationCount = () => requests.filter(({ path, method }) => path === desktopAPI && method === "POST").length;
  const confirmationCount = () => requests.filter(({ path, method }) => confirmPath(path) && method === "POST").length;
  const row = scope => scope.getByRole("row").filter({ has: page.getByText(device, { exact: true }) });
  await login(page, "review-admin", preview + "?view=overview");
  await heading(page, "运维总览").waitFor();
  await page.getByText("设备健康、待处置队列与发布动态", { exact: true }).waitFor();
  const quickActions = page.locator(".overview-actions");
  for (const label of ["新建升级任务", "快速连接远程桌面"]) {
    const control = button(quickActions, label);
    await control.waitFor();
    assert.deepEqual(await control.evaluate(node => {
      const style = getComputedStyle(node);
      return [style.fontSize, style.fontWeight];
    }), [page.viewportSize().width === 390 ? "11px" : "12px", "600"]);
  }
  const health = page.locator('section[aria-labelledby="overview-health"]');
  const header = health.locator(":scope > .overview-card-heading");
  const rate = header.locator(":scope > .overview-rate");
  const progress = health.getByRole("progressbar", { name: "整体在线率", exact: true });
  await rate.getByText("整体在线率", { exact: true }).waitFor();
  await progress.waitFor();
  assert.equal(await rate.locator("strong").textContent(), await progress.evaluate(bar => bar.value.toFixed(1) + "%"));
  const layout = await health.evaluate(section => {
    const header = section.querySelector(".overview-card-heading");
    return {
      header: header.getBoundingClientRect().toJSON(),
      title: header.querySelector("h2").getBoundingClientRect().toJSON(),
      rate: header.querySelector(".overview-rate").getBoundingClientRect().toJSON(),
      progress: section.querySelector("progress").getBoundingClientRect().toJSON(),
    };
  });
  assert.ok(layout.rate.left >= layout.title.right, "overall online rate sits to the right of 设备健康");
  assert.ok(layout.rate.top < layout.title.bottom && layout.title.top < layout.rate.bottom, "rate and title share a row");
  assert.ok(Math.abs(layout.rate.right - layout.header.right) <= 1, "overall online rate aligns to the header right edge");
  assert.ok(layout.progress.top >= layout.header.bottom - 1, "health progress remains below the header");
  const metricType = await health.locator(".overview-health-metric strong").first().evaluate(node => {
    const style = getComputedStyle(node);
    return [style.fontSize, style.fontWeight, style.fontVariantNumeric];
  });
  assert.deepEqual(metricType, [page.viewportSize().width === 390 ? "20px" : "24px", "720", "tabular-nums"]);
  const actions = [
    page.getByRole("link", { name: "前往处理", exact: true }).first(),
    link(page.getByRole("region", { name: "最近高危告警 Top 5" }), "告警中心"),
    link(page.getByRole("region", { name: "活跃升级任务进度" }), "升级与下发"),
  ];
  for (const action of actions) {
    assert.deepEqual(await action.evaluate(node => {
      const style = getComputedStyle(node);
      return [style.fontSize, style.fontWeight];
    }), ["12px", "600"]);
  }
  const alertLevel = page.locator(".overview-alert-level").first();
  assert.deepEqual(await alertLevel.evaluate(node => {
    const style = getComputedStyle(node);
    return [style.fontSize, style.fontWeight, getComputedStyle(node, "::before").width];
  }), ["11px", "650", "5px"]);
  assert.equal(await button(page, "发起故障恢复").count(), 0);
  assert.equal(requests.some(({ path, method }) => path === "/api/v1/ops/jarvis/recovery" && method === "POST"), false);
  await button(page, "快速连接远程桌面").click();
  const picker = page.getByRole("dialog", { name: "快速连接远程桌面", exact: true });
  const pickerSearch = picker.getByRole("searchbox", { name: "搜索设备", exact: true });
  await pickerSearch.waitFor();
  const preflight = button(picker, "开始预检");
  assert.equal(await preflight.isDisabled(), true);
  assert.equal(initiationCount(), 0);
  const offlineSearch = waitDeviceSearch(page, "DEV-002");
  await pickerSearch.fill("DEV-002");
  await offlineSearch;
  await picker.getByText("本页暂无符合条件的设备。", { exact: true }).waitFor();
  const onlineSearch = waitDeviceSearch(page, device);
  await pickerSearch.fill(device);
  await onlineSearch;
  await picker.getByRole("radio", { name: "选择 " + device, exact: true }).check();
  await picker.getByRole("region", { name: "已选设备", exact: true }).getByText(device, { exact: true }).waitFor();
  assert.equal(initiationCount(), 0, "choosing a device does not start remote preflight");
  await checkViewport();
  const quick = await openDesktopPreflight(page, preflight);
  assert.equal(initiationCount(), 1);
  assert.equal(confirmationCount(), 0);
  await button(quick, "取消").click();
  await quick.waitFor({ state: "hidden" });
  assert.equal(confirmationCount(), 0);

  await page.getByRole("link", { name: /^在线 \d+/ }).click();
  await page.waitForURL(origin + deviceListHref);
  const listTitle = heading(page, "设备管理");
  const subtitle = page.getByText("按组织、平台和状态定位终端，可从在线设备发起远程协助。", { exact: true });
  await subtitle.waitFor();
  const titleBox = await listTitle.boundingBox();
  const subtitleBox = await subtitle.boundingBox();
  assert.ok(Math.abs(titleBox.x - subtitleBox.x) <= 1 && subtitleBox.y >= titleBox.y + titleBox.height - 1,
    "device list subtitle sits beneath its title");
  const toolbar = page.locator(".device-list-toolbar");
  await toolbar.getByRole("searchbox", { name: "搜索设备", exact: true }).waitFor();
  assert.equal(await roundValue(toolbar.getByRole("combobox", { name: "状态", exact: true })), "online");
  assert.equal(await roundValue(toolbar.getByRole("combobox", { name: "平台", exact: true })), "");
  for (const label of ["状态", "平台"]) {
    const filter = toolbar.getByRole("combobox", { name: label, exact: true });
    const inset = await filter.evaluate(control =>
      control.getBoundingClientRect().right - control.querySelector("svg").getBoundingClientRect().right);
    assert.ok(inset >= 10, "filter arrow has space inside the right border");
  }
  const tree = page.getByRole("complementary", { name: "设备组织树筛选", exact: true });
  if (page.viewportSize().width === 390) {
    assert.equal(await tree.isVisible(), false);
    await button(page, "展开组织树").click();
  } else {
    await button(page, "收起组织树").waitFor();
  }
  await tree.getByRole("heading", { name: "设备组织树", exact: true }).waitFor();
  assert.deepEqual(await button(tree, "全部设备").evaluate(node => {
    const style = getComputedStyle(node);
    return [style.fontSize, style.textDecorationLine];
  }), ["16px", "none"]);
  await tree.getByRole("searchbox", { name: "搜索设备组织", exact: true }).waitFor();
  await button(tree, "折叠 浏览器合成组织").waitFor();
  const project = tree.getByRole("treeitem", { name: /^浏览器合成组织 · / });
  const projectTypography = await project.evaluate(node => {
    const row = node.firstElementChild;
    return [".shared-org-name", ".shared-org-count"].map(selector =>
      getComputedStyle(row.querySelector(selector)).fontSize);
  });
  assert.deepEqual(projectTypography, ["14px", "12px"]);
  const [scopedList] = await Promise.all([
    page.waitForResponse(response => {
      const url = new URL(response.url());
      return response.ok() && url.pathname === deviceAPI && url.searchParams.has("org_node_id") &&
        url.searchParams.get("status") === "online";
    }),
    button(project, "A").click(),
  ]);
  await page.waitForURL(url => /^[a-f0-9]{64}$/.test(url.searchParams.get("org_node_id") || "") &&
    url.searchParams.get("status") === "online");
  const deviceTable = page.getByRole("table", { name: "设备", exact: true });
  await row(deviceTable).waitFor();
  await page.waitForFunction(() => document.querySelector('table[aria-label="设备"]')?.rows.length === 2);
  assert.equal(await deviceTable.getByRole("row").count(), 2, "organization and online filters narrow the real listing");
  const { total, devices } = await scopedList.json();
  assert.equal(total, 1);
  await toolbar.locator(".device-list-count").filter({ hasText: /^1 台设备$/ }).waitFor();
  assert.deepEqual((await deviceTable.getByRole("columnheader").allTextContents()).map(text => text.trim()),
    ["设备 / 标识", "平台 / 值守", "组织路径", "状态", "最后心跳", "操作"]);
  const deviceRow = row(deviceTable);
  const deviceIdentity = deviceRow.getByRole("cell").first();
  const deviceLink = link(deviceIdentity, device);
  const detailURL = new URL(await deviceLink.getAttribute("href"), origin);
  assert.equal(detailURL.searchParams.get("device_id"), device);
  assert.equal(detailURL.searchParams.get("tab"), "running");
  const copyId = button(deviceIdentity, "复制设备 ID");
  assert.equal(await deviceLink.getByRole("button").count(), 0, "copy stays separate from the device link");
  const [listedDevice] = devices;
  assert.equal(listedDevice.id, device);
  const deviceLinkBox = await deviceLink.boundingBox();
  const deviceNameBox = await deviceIdentity.getByText(listedDevice.name, { exact: true }).boundingBox();
  assert.ok(deviceNameBox.y >= deviceLinkBox.y + deviceLinkBox.height - 1, "device name appears below the linked identifier");
  const rawId = deviceIdentity.locator("code");
  assert.equal(await rawId.getAttribute("title"), listedDevice.id);
  assert.ok((await rawId.boundingBox()).y > deviceNameBox.y, "device ID and copy appear beneath the name");
  await page.evaluate(() => {
    Object.defineProperty(navigator.clipboard, "writeText", {
      configurable: true,
      value: async text => { window.copiedDeviceId = text; },
    });
  });
  await copyId.click();
  assert.equal(await page.evaluate(() => window.copiedDeviceId), listedDevice.id);
  await deviceRow.getByText("Windows", { exact: true }).waitFor();
  await deviceRow.getByText("值守未上报", { exact: true }).waitFor();
  const breadcrumb = ["浏览器合成组织", ...listedDevice.organization_path.map(pair => pair.value)].join(" / ");
  await deviceRow.getByText(breadcrumb, { exact: true }).waitFor();
  const heartbeat = deviceRow.locator("time");
  assert.equal(await heartbeat.getAttribute("datetime"), listedDevice.last_heartbeat);
  const timeText = await heartbeat.textContent();
  assert.match(timeText, /^\d{1,2}:\d{2}:\d{2}$/);
  const heartbeatTitle = await heartbeat.getAttribute("title");
  assert.match(heartbeatTitle, /\d{4}/);
  assert.ok(heartbeatTitle.includes(timeText));
  assert.equal(await heartbeat.evaluate(node => getComputedStyle(node).whiteSpace), "nowrap");
  assert.ok(requests.some(({ path, status }) => path === deviceAPI && status === "online"));
  if (page.viewportSize().width === 390) assert.equal(await tree.isVisible(), false);
  await checkDeviceViewport(page, checkViewport);
  await link(row(deviceTable), "详情").click();
  await inspectDetails(page, checkViewport);

  await page.goto(origin + preview + "?view=devices&tab=running&device_id=DEV-002");
  const offlineHealth = page.locator(".dd-running-health");
  await offlineHealth.getByText("健康评分暂未采集 · Phase 2", { exact: true }).waitFor();
  await offlineHealth.getByText("末次快照 · 本次开机已连续运行 0 秒", { exact: true }).waitFor();
  await checkDeviceViewport(page, checkViewport);

  await page.goto(origin + deviceListHref + "&q=" + device);
  const desktop = await openDesktopPreflight(page, button(row(deviceTable), "远程桌面"));
  assert.equal(initiationCount(), 2, "one preflight per opening");
  assert.equal(confirmationCount(), 0, "no confirm before explicit click");
  assert.equal(requests.some(({ path }) => path === connectPath), false, "no handoff before explicit click");
  const consoleURL = page.url();
  const blockedPopup = page.viewportSize().width === 390;
  if (blockedPopup) await page.evaluate(() => { window.open = () => null; });
  const exchange = context.waitForEvent("request", req => new URL(req.url()).pathname===connectPath);
  const confirming = page.waitForRequest(request => request.method() === "POST" && confirmPath(new URL(request.url()).pathname));
  let opened = blockedPopup ? null : context.waitForEvent("page");
  await button(desktop, "确认连接").click();
  const confirmed = (await confirming).postDataJSON();
  assert.ok(Object.hasOwn(confirmed, "challenge_id") && !Object.hasOwn(confirmed, "takeover"), "ordinary confirm payload");
  if (blockedPopup) {
    await desktop.getByRole("status").filter({ hasText: /弹窗可能被浏览器拦截/ }).waitFor();
    const fallback = link(desktop, "在新标签页打开远程桌面");
    assert.equal(await fallback.getAttribute("target"), "_blank");
    assert.equal(await fallback.getAttribute("rel"), "noopener noreferrer");
    opened = context.waitForEvent("page");
    await fallback.click();
  }
  const remote = await opened;
  await remote.waitForURL(url => url.origin === origin && /^\/remote-desktop\/sessions\/[0-9a-z-]+\/bridge$/.test(url.pathname));
  assert.equal(new URL(remote.url()).search, "");
  assert.match(new URL((await exchange).url()).search, /^\?grant=[a-f0-9]{64}$/);
  await remote.getByText(/会话已就绪/).waitFor();
  assert.equal(await link(remote, "返回控制台").getAttribute("href"), "/dashboard/");
  assert.equal(await remote.evaluate(() => window.opener === null), true);
  await remote.close();
  if (blockedPopup) await button(desktop, "关闭弹窗").click();
  await desktop.waitFor({ state: "hidden" });
  assert.equal(page.url(), consoleURL, "handoff preserves the original console route");
  assert.equal(initiationCount(), 2);
  assert.equal(confirmationCount(), 1);
  await checkViewport();
}

async function checkGlobalViewer({ page, checkViewport }) {
  await login(page, "review-global-viewer", preview + "?view=overview");
  await heading(page, "运维总览").waitFor();
  assert.equal(await button(page, "快速连接远程桌面").count(), 0);
  for (const name of ["新建升级任务", "生成装机安全码", "发起故障恢复"]) assert.equal(await button(page, name).count(), 0);
  await page.getByRole("link", { name: /^在线 \d+/ }).click();
  await page.waitForURL(origin + deviceListHref);
  const row = page.getByRole("row").filter({ has: page.getByText(device, { exact: true }) });
  await page.getByRole("searchbox", { name: "搜索设备", exact: true }).fill(device);
  await row.waitFor();
  assert.equal(await button(row, "远程桌面").count(), 0);
  await link(row, "详情").click();
  await deviceHeading(page).waitFor();
  assert.equal(await button(page, "远程桌面").count(), 0);
  assert.equal(await link(page, "拉取文件").count(), 0);
  const tabs = page.getByRole("navigation", { name: "设备管理页签", exact: true });
  await link(tabs, "标签与能力清单").click();
  await page.getByText("heartbeat_metrics", { exact: true }).waitFor();
  assert.equal(await button(page, "编辑单设备受控标签").count(), 0);
  await link(tabs, "远程审计与日志").click();
  await page.getByRole("table", { name: "远程桌面审计", exact: true }).getByText("手动结束", { exact: true }).waitFor();
  await checkDeviceViewport(page, checkViewport);
}

async function checkAlertLogBrowserFlow({ page, checkViewport }) {
  await page.goto(origin + preview + "?view=alerts");
  await page.waitForURL(origin + preview + "?view=alerts&tab=alerts");
  await heading(page, "告警列表").waitFor();
  const message = "浏览器合成设备日志";
  await page.getByText(message, { exact: true }).waitFor();
  await page.getByText("更多筛选", { exact: true }).click();
  await chooseRoundOption(page.getByLabel("处理状态", { exact: true }), "resolved");
  await page.getByText(message, { exact: true }).waitFor({ state: "hidden" });
  await chooseRoundOption(page.getByLabel("处理状态", { exact: true }), "pending");
  await page.getByText(message, { exact: true }).waitFor();
  const search = page.getByRole("searchbox", { name: "关键词", exact: true });
  await search.fill("浏览器合成");
  await page.getByText(message, { exact: true }).waitFor();
  const pager = page.getByRole("navigation", { name: "设备告警分页", exact: true });
  await chooseRoundOption(pager.getByRole("combobox", { name: "每页条数", exact: true }), "20");
  await checkViewport();
  const list = page.getByRole("table", { name: "设备告警", exact: true });
  await link(list.getByRole("row").filter({ hasText: message }), "查看详情").click();
  await page.waitForURL(url => url.hash.startsWith("#alert/"));
  const detail = page.getByRole("region", { name: message, exact: true });
  await detail.getByText("触发时间", { exact: true }).waitFor();
  await link(detail, "返回列表").click();
  await detail.waitFor({ state: "hidden" });
  assert.equal(await search.inputValue(), "浏览器合成");
  await link(list.getByRole("row").filter({ hasText: message }), "查看详情").click();
  await link(detail, "查看设备").click();
  await page.waitForURL(url => url.searchParams.get("view") === "devices" &&
    url.searchParams.get("device_id") === device && url.searchParams.get("tab") === "running");
  await deviceHeading(page).waitFor();

  const request = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.pathname === "/api/v1/ops/catalog/logs" && url.searchParams.get("device_id") === device && response.ok();
  });
  await page.goto(origin + preview + "?view=logs&device_id=" + device + "&days=7");
  await request;
  await heading(page, "设备日志").waitFor();
  const log = page.getByRole("table", { name: "设备日志", exact: true }).getByRole("row").filter({ hasText: message });
  assert.match(await log.locator("time").innerText(), /^\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}$/);
  const range = page.getByRole("group", { name: "设备日志筛选", exact: true }).getByRole("combobox", { name: "时间范围", exact: true });
  assert.match(await range.innerText(), /最近 7 天/);
  const expandedWindow = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.pathname === "/api/v1/ops/catalog/logs" && url.searchParams.get("days") === "14" &&
      url.searchParams.get("device_id") === device && response.ok();
  });
  await chooseRoundOption(range, "14");
  await expandedWindow;
  await log.waitFor();
  await checkViewport();
}

async function checkPhase3Modules({ page, checkViewport }) {
  await login(page, "review-admin", preview + "?view=release&tab=software");
  const fixture = { page, origin, preview, checkViewport: () => checkDeviceViewport(page, checkViewport) };
  await checkReleaseBrowserFlow(fixture);
  await checkFileBrowserFlow(fixture);
  await checkEnrollmentBrowserFlow(fixture);
  await checkAlertLogBrowserFlow(fixture);
}

async function checkSystemModules({ page, checkViewport }) {
  await login(page, "review-admin", preview + "?view=organization&tab=tree");
  await heading(page, "设备组织结构").waitFor();
  const fixture = { page, origin, preview, checkViewport: () => checkDeviceViewport(page, checkViewport) };
  await checkOrganizationBrowserFlow(fixture);
  await checkPeopleBrowserFlow(fixture);
  await checkDistributionBrowserFlow(fixture);
}

async function checkReadOnlySystem({ page, context, checkViewport }) {
  await login(page, "review-global-viewer", preview + "?view=organization&tab=tree");
  for (const [route, title, denied] of [
    ["organization&tab=tree", "设备组织结构", ["预建节点", "批量移动 / 调整归组"]],
    ["projects", "设备组织结构", ["新增项目", "编辑维度", "删除项目"]],
    ["label-keys", "标签键与词表", ["新增标签键", "编辑标签键", "删除标签键", "管理"]],
    ["p2p", "分发与 P2P", ["修改限速"]],
    ["bandwidth", "带宽采样", ["修改限速"]],
    ["p2p-policies", "分发策略", ["新建 P2P 策略", "导入策略", "编辑", "删除"]],
  ]) {
    await page.goto(origin + preview + "?view=" + route);
    await heading(page, title).waitFor();
    if (route === "label-keys") {
      await button(page, "查看").first().click();
      const dialog = page.getByRole("dialog", { name: /^查看允许值 · / });
      await dialog.waitFor();
      assert.equal(await button(dialog, "添加").count(), 0);
      await button(dialog, "完成").click();
    }
    for (const name of denied) assert.equal(await button(page, name).count(), 0, route + " · " + name);
    await checkDeviceViewport(page, checkViewport);
  }
  for (const tab of ["members", "roles", "policies"]) {
    const response = await context.request.get(origin + preview + "?view=people&tab=" + tab);
    assert.equal(response.status(), 403);
    await response.dispose();
  }
}

async function checkDisabledModules({ page, context, requests }) {
  await login(page, "review-admin", preview + "?view=overview");
  await heading(page, "运维总览").waitFor();
  assert.equal(await link(page, "Agent 控制台").count(), 0);
  assert.equal(await button(page, "Jarvis 智能伙伴").count(), 0);
  for (const route of [
    "enrollment&tab=fast", "release&tab=config", "release&tab=ota", "files&tab=pulls",
    "devices&tab=terminal-files&device_id=DEV-001", "agent",
  ]) {
    const target = preview + "?view=" + route;
    const response = await context.request.get(origin + target);
    try {
      if (response.status() !== 403) {
        assert.equal(response.status(), 200, target);
        await page.goto(origin + target);
        await heading(page, "访问受限").waitFor();
      }
    } finally {
      await response.dispose();
    }
  }
  assert.ok(!requests.some(({ path }) => /^\/api\/v1\/ops\/(ota|config-deployments|setup|terminal-file-pulls|jarvis\/agent)(?:\/|$)/.test(path)));
}

async function checkAccountPreferences({ page, requests, checkViewport }) {
  await login(page, "review-admin", profileHref + "&tab=preferences");
  await checkUnifiedProfile(page);
  await chooseRoundOption(page.getByLabel("默认首页", { exact: true }), "organization");
  const sidebar = page.getByRole("switch", { name: "侧栏默认收起", exact: true });
  const compact = page.getByRole("switch", { name: "紧凑表格", exact: true });
  const grouped = page.getByLabel("默认展开组织与系统", { exact: true });
  await sidebar.check();
  await compact.check();
  await grouped.check();
  await page.reload();
  assert.equal(await roundValue(page.getByLabel("默认首页", { exact: true })), "organization");
  assert.equal(await sidebar.isChecked(), true);
  assert.equal(await compact.isChecked(), true);
  assert.equal(await grouped.isChecked(), true);
  await checkDeviceViewport(page, checkViewport);
  await page.goto(origin + preview);
  await page.waitForURL(url => url.searchParams.get("view") === "organization");
  await heading(page, "设备组织结构").waitFor();
  await page.goto(origin + profileHref);
  await page.getByText("所属人员组织未配置", { exact: true }).waitFor();
  await button(page, "编辑资料").click();
  const personalEdit = page.getByRole("dialog", { name: "编辑个人资料", exact: true });
  await personalEdit.waitFor();
  for (const label of ["姓名", "邮箱", "电话"]) await personalEdit.getByLabel(label, { exact: true }).waitFor();
  assert.equal(await button(personalEdit, "保存资料").isDisabled(), true);
  await button(personalEdit, "取消").click();
  await personalEdit.waitFor({ state: "hidden" });

  await button(page, "修改口令").click();
  const passwordDialog = await checkPasswordForm(page);
  await page.keyboard.press("Escape");
  await passwordDialog.waitFor({ state: "hidden" });

  const account = button(page, "账号菜单");
  await account.click();
  const menu = page.locator(".ops-account-popover");
  await button(menu, "退出会话").click();
  const confirmation = page.getByRole("dialog", { name: "退出当前会话", exact: true });
  const logoutRequests = () => requests.filter(({ path, method }) => path === "/dashboard/logout" && method === "POST").length;
  const profileURL = origin + profileHref;
  const cancel = button(confirmation, "取消");
  await cancel.waitFor();
  assert.equal(await cancel.evaluate(node => node === document.activeElement), true);
  assert.equal(await confirmation.evaluate(node => node.matches(":modal")), true);
  assert.equal(logoutRequests(), 0);
  assert.equal(page.url(), profileURL);
  await cancel.click();
  await confirmation.waitFor({ state: "hidden" });
  assert.equal(await account.evaluate(node => node === document.activeElement), true);
  assert.equal(logoutRequests(), 0);
  assert.equal(page.url(), profileURL);

  await account.click();
  await button(menu, "退出会话").click();
  await button(confirmation, "确认退出").waitFor();
  assert.equal(logoutRequests(), 0);
  await button(confirmation, "确认退出").click();
  await page.waitForURL(origin + "/login");
  assert.equal(logoutRequests(), 1);
}

async function checkScopedEnrollment({ page, checkViewport }) {
  await login(page, "review-operator", preview + "?view=enrollments");
  await heading(page, "注册申请").waitFor();
  const record = page.getByRole("row").filter({ hasText: "shell-enroll-device-A" });
  await record.waitFor();
  assert.equal(await page.getByText("shell-enroll-device-B", { exact: true }).count(), 0);
  assert.equal(await button(page, "拒绝").count(), 0);
  assert.equal(await button(page, "吊销").count(), 0);
  assert.equal(await link(page, "自动化装机密钥").count(), 0);
  await button(record, "审批").click();
  const dialog = page.getByRole("dialog", { name: "核对并审批注册", exact: true });
  await button(dialog, "修改组织归属").click();
  const organizations = page.getByRole("dialog", { name: "修改组织归属", exact: true });
  const submit = button(organizations, "确定选择");
  const project = organizations.getByRole("treeitem", { name: /^浏览器合成组织 · / });
  const target = button(project, "A");
  assert.equal(await submit.isEnabled(), false);
  await target.waitFor();
  assert.equal(await button(organizations, "B").count(), 0);
  await target.click();
  assert.equal(await submit.isEnabled(), true);
  await checkDeviceViewport(page, checkViewport);
  await submit.click();
  await organizations.waitFor({ state: "hidden" });
  await dialog.getByText(/^原预设 /).waitFor();
  await checkDeviceViewport(page, checkViewport);
  await button(dialog, "取消").click();
  await dialog.waitFor({ state: "hidden" });
}

try {
  await runScenario(viewport, "authenticated shell and legacy credentials", checkShell);
  await runScenario(viewport, "profile-only scope isolation", checkProfile);
  await runScenario(viewport, "Phase 1 release, files, enrollment and alerts", checkPhase3Modules, {
    allowedPosts: ["/api/v1/ops/catalog/files", "/api/v1/ops/releases", "/api/v1/ops/enrollment-keys", desktopAPI],
  });
  await runScenario(viewport, "overview and device operations", checkDeviceOperations, { allowDesktop: true, allowLabelWrite: true });
  await runScenario(viewport, "global viewer device reads", checkGlobalViewer);
  await runScenario(viewport, "restricted enrollment correction and denial controls", checkScopedEnrollment);
  await runScenario(viewport, "organization, people and distribution write/read", checkSystemModules, { allowedPosts: [
    "/api/v1/ops/catalog/organization-tree", "/api/v1/ops/catalog/projects", "/api/v1/ops/catalog/label-keys", "/api/v1/ops/grouping/batch-label",
    "/api/v1/ops/catalog/policy-import",
  ] });
  await runScenario(viewport, "global viewer system matrix", checkReadOnlySystem);
  await runScenario(viewport, "disabled production modules and Agent are unavailable", checkDisabledModules);
  await runScenario(viewport, "profile local preferences and confirmation dialogs", checkAccountPreferences, {
    allowedPosts: ["/dashboard/logout"],
  });
  await runScenario(viewport, "W1a account security and Cookie rotation", state => checkAccountSecurity({ ...state,
    origin, username: "review-account-security", password, permit: state.permitAccount,
    checkpoint: () => checkDeviceViewport(state.page, state.checkViewport) }));
  await runScenario(viewport, "W1b terminal policy administration and audit", async state => {
    await login(state.page, "review-admin", terminalPolicyHref("pull"));
    await state.page.waitForURL(origin + terminalPolicyHref("pull"));
    return checkTerminalPolicyWrites({ ...state, origin, permit: state.permitTerminal,
      checkpoint: () => checkDeviceViewport(state.page, state.checkViewport) });
  });
  for (const role of ["global-operator", "global-viewer"]) {
    await runScenario(viewport, "W1b terminal policy read-only " + role, async state => {
      await login(state.page, "review-" + role, terminalPolicyHref("pull"));
      await state.page.waitForURL(origin + terminalPolicyHref("pull"));
      return checkTerminalPolicyReadOnly({ ...state, origin, checkpoint: () => checkDeviceViewport(state.page, state.checkViewport) });
    });
  }
  await runScenario(viewport, "W1b scoped terminal policy projection", async state => {
    await login(state.page, "review-operator", preview + "?view=overview");
    await state.page.waitForURL(origin + preview + "?view=overview");
    await checkTerminalProjectionAPI({ ...state, origin, deviceID: device });
    assert.equal(await state.page.locator('nav a[href*="view=terminal-policy"]').count(), 0);
    assert.equal(await link(state.page.locator(".dd-file-source"), "终端策略与白名单").count(), 0);
    await expectLocalStatus(state.context, terminalPolicyHref("pull"), 403);
    await expectLocalStatus(state.context, terminalPolicyPaths.pull, 403);
    await expectLocalStatus(state.context, terminalProjectionPath("missing-w1b-fixture"), 404);
    await checkDeviceViewport(state.page, state.checkViewport);
    return { terminalPolicyScopedProjection: 1 };
  });
} catch (error) {
  console.error(redact(error.stack || String(error)));
  process.exitCode = 1;
} finally {
  await browser.close();
}
