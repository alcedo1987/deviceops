import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { accountPasswordPath, fillPassword } from "./account-security-flow.mjs";
import { ops, preview, whoami } from "./phase1-fixtures.mjs";

const fixture = JSON.parse(process.env.DEVICEOPS_STEP4_CHROME_FIXTURE ?? "null");
const password = process.env.DEVICEOPS_STEP4_CHROME_PASSWORD;
assert.ok(fixture && password, "requires the isolated Step 4 Go fixture");
for (const origin of [fixture.adminOrigin, fixture.memberOrigin]) {
  assert.match(origin, /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/u);
}
assert.notEqual(fixture.adminOrigin, fixture.memberOrigin);

const rbac = ops + "/rbac";
const memberPath = `${rbac}/members/${fixture.member}`;
const threads = ops + "/jarvis/agent/threads";
const capabilities = ops + "/jarvis/capabilities";
const authorityEvents = ops + "/auth/authority-events";
const href = (view, params = {}) => preview + "?" + new URLSearchParams({ view, ...params });
const roleName = "Step 4 合成设备岗位";
const operationPolicyManage = "operation.review_policy.manage";
const step5BusinessAction = action => (action.startsWith("operation.") && action !== operationPolicyManage) ||
  action === "agent.action_draft.approve";
const rolePage = href("people", { tab: "roles" });
const membersPage = href("people", { tab: "members" });
let externalRequests = 0;
let cspViolations = 0;
const errors = [];
const button = (scope, name) => scope.getByRole("button", { name, exact: true });
const heading = (page, name) => page.getByRole("heading", { name, exact: true });
const checkbox = (page, action) => page.getByRole("checkbox", { name: new RegExp(`^${action.replaceAll(".", "\\.")}(?:\\s|$)`, "u") });

const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  headless: true,
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
    "--disable-features=MediaRouter,OptimizationHints,AutofillServerCommunication", "--disable-default-apps",
    "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});

async function open(origin) {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, serviceWorkers: "block" });
  await context.route("**/*", route => {
    if (new URL(route.request().url()).origin === origin) return route.continue();
    externalRequests++;
    return route.abort();
  });
  const page = await context.newPage();
  page.setDefaultTimeout(12_000);
  await page.exposeBinding("recordStep4CSPViolation", () => { cspViolations++; });
  await page.addInitScript(() => {
    addEventListener("securitypolicyviolation", () => window.recordStep4CSPViolation());
  });
  page.on("pageerror", error => errors.push(error.message));
  return { origin, context, page };
}

function observe(page, path, method = "GET") {
  const pending = page.waitForResponse(response => new URL(response.url()).pathname === path && response.request().method() === method);
  pending.catch(() => {});
  return pending;
}

async function api(page, path, status, method = "GET", payload) {
  assert.ok(path.startsWith(ops + "/"));
  const reply = await page.evaluate(async ({ path, method, payload }) => {
    const response = await fetch(path, { method, credentials: "same-origin", redirect: "error", cache: "no-store",
      ...(payload === undefined ? {} : { headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
        body: JSON.stringify(payload) }) });
    return { status: response.status, cache: response.headers.get("cache-control"), payload: await response.json().catch(() => null) };
  }, { path, method, payload });
  assert.equal(reply.status, status, `${method} ${path}: ${reply.payload?.error ?? ""}`);
  assert.equal(reply.cache, "no-store", path);
  return reply.payload;
}

async function login({ page, origin }, username, path) {
  await page.goto(origin + "/login?redirect=" + encodeURIComponent(path));
  await page.locator('input[name="username"]').fill(username);
  await fillPassword(page.locator('input[name="password"]'), password);
  const identityResponse = observe(page, whoami);
  await button(page, "登录").click();
  assert.equal((await identityResponse).status(), 200);
  const identity = await api(page, whoami, 200);
  assert.equal(identity.username, username);
  assert.match(identity.authz_version, /^[1-9]\d*$/u);
  assert.match(identity.capabilities_sha256, /^[0-9a-f]{64}$/u);
  return identity;
}

async function save(page, dialog, label, path, method, status) {
  const next = observe(page, path, method);
  await button(dialog, label).click();
  const response = await next;
  assert.equal(response.status(), status, `${method} ${path}`);
  const result = await response.json();
  assert.equal(result.result, "ok");
  await dialog.waitFor({ state: "hidden" });
  return result;
}

async function createScopedRole({ origin, page }) {
  const roles = await api(page, `${rbac}/roles?page_size=100`, 200);
  const protectedRole = roles.items.find(item => item.builtin_key === "superadmin");
  assert.ok(protectedRole);
  assert.ok(protectedRole.actions.includes(operationPolicyManage));
  assert.ok(!protectedRole.actions.some(step5BusinessAction));
  await page.getByRole("button", { name: /superadmin/u }).filter({ hasText: protectedRole.name }).click();
  const detail = page.getByRole("region", { name: "角色详情", exact: true });
  await detail.getByText("系统内置 · 受保护", { exact: false }).waitFor();
  assert.equal(await button(page, "编辑角色").isVisible(), false);
  assert.equal(await button(page, "退役角色").isVisible(), false);

  await button(page, "新建角色").click();
  const dialog = page.getByRole("dialog", { name: "新建角色", exact: true });
  await dialog.getByLabel("角色名称", { exact: true }).fill(roleName);
  for (const action of ["agent.action_draft.approve", "operation.reboot.review.decide", operationPolicyManage]) {
    assert.equal(await checkbox(dialog, action).isEnabled(), true);
  }
  const request = checkbox(dialog, "ota.apply.request");
  const approve = checkbox(dialog, "ota.apply.approve");
  await request.check();
  if (await approve.isEnabled()) {
    await approve.check();
    assert.equal(await button(dialog, "保存").isDisabled(), true, "dual OTA duties must be blocked in the role editor");
    await approve.uncheck();
  }
  await request.uncheck();
  for (const action of ["device.read", "device.monitor.read", "agent.thread.read", "agent.thread.write"]) {
    await checkbox(dialog, action).check();
  }
  const receipt = await save(page, dialog, "保存", `${rbac}/roles`, "POST", 201);
  await heading(page, roleName).waitFor();
  await page.goto(origin + membersPage);
  return receipt.subject_ref;
}

async function openBindings(page) {
  const row = page.getByRole("row").filter({ hasText: fixture.member });
  await button(row, "角色与范围").click();
  return page.getByRole("dialog", { name: "角色与设备范围", exact: true });
}

async function bindRole(page, roleID) {
  const bindings = await openBindings(page);
  await button(bindings, "添加设备权限授予").click();
  const add = page.getByRole("dialog", { name: "添加设备权限授予", exact: true });
  await add.getByRole("combobox").filter({ has: page.getByRole("option", { name: roleName, exact: true }) }).selectOption(roleID);
  const scope = add.getByRole("combobox").filter({ has: page.getByRole("option", { name: "设备组织节点", exact: true }) });
  assert.equal(await scope.inputValue(), "device_node");
  const treeRow = id => add.locator(`[data-organization-row="${id}"]`);
  for (const id of [fixture.projectRoot, fixture.parentNode]) {
    const branch = treeRow(id);
    if (await branch.getAttribute("aria-expanded") === "false") {
      await branch.locator(":scope > .shared-org-row [data-org-toggle]").click();
    }
  }
  await treeRow(fixture.node).locator(":scope > .shared-org-row [data-org-choose]").click();
  await add.getByRole("checkbox", { name: /确认将/u }).check();
  const saved = await save(page, add, "确认授予", memberPath + "/bindings", "POST", 201);
  return saved.subject_ref;
}

async function setEmergency(page, enabled) {
  const command = enabled ? "开启紧急只读" : "解除紧急只读";
  await button(page, command).click();
  const dialog = page.getByRole("dialog").filter({ has: button(page, enabled ? "确认开启" : "确认解除") });
  await save(page, dialog, enabled ? "确认开启" : "确认解除", `${rbac}/emergency-read-only`, "PUT", 200);
}

async function trackAuthorityEvents(page) {
  await page.addInitScript(() => {
    const NativeEventSource = EventSource;
    window.fixtureAuthorityVersions = [];
    window.EventSource = class extends NativeEventSource {
      constructor(url, options) {
        super(url, options);
        if (new URL(url, location.href).pathname !== "/api/v1/ops/auth/authority-events") return;
        window.fixtureEventSource = this;
        this.addEventListener("authority", event => window.fixtureAuthorityVersions.push(JSON.parse(event.data).authz_version));
      }
    };
  });
}

async function openWithDisconnectedEvents() {
  const fallback = await open(fixture.memberOrigin);
  await trackAuthorityEvents(fallback.page);
  const locked = await login(fallback, fixture.member, href("agent"));
  assert.equal(locked.emergency_read_only, true);
  await fallback.page.waitForFunction(() => window.fixtureEventSource?.readyState === EventSource.OPEN);
  await fallback.page.evaluate(() => window.fixtureEventSource.close());
  return fallback;
}

async function previewRemoval(page, bindings, binding) {
  const before = await api(page, whoami, 200);
  const auditPath = rbac + "/audit?page_size=1";
  const auditBefore = await api(page, auditPath, 200);
  await button(bindings, "调整全部绑定").click();
  const dialog = page.getByRole("dialog", { name: "调整全部绑定", exact: true });
  await button(dialog, "移除绑定").click();
  assert.equal(await button(dialog, "确认变更").isDisabled(), true);
  const next = observe(page, memberPath + "/assignment/preview", "POST");
  await button(dialog, "预览变更").click();
  const response = await next;
  assert.equal(response.status(), 200);
  assert.equal(response.request().headers()["idempotency-key"], undefined);
  const candidate = await response.json();
  assert.equal(candidate.authz_version, before.authz_version);
  assert.match(candidate.input_sha256, /^[0-9a-f]{64}$/u);
  assert.equal(candidate.removed.length, 1);
  await dialog.getByRole("heading", { name: "授权变更预览", exact: true }).waitFor();
  assert.equal(await button(dialog, "确认变更").isEnabled(), true);
  assert.equal((await api(page, whoami, 200)).authz_version, before.authz_version);
  assert.equal((await api(page, auditPath, 200)).total, auditBefore.total);
  assert.deepEqual((await api(page, memberPath + "/bindings", 200)).items.map(value => value.id), [binding]);
  await button(dialog, "取消").click();
  await dialog.waitFor({ state: "hidden" });
}

const admin = await open(fixture.adminOrigin);
const member = await open(fixture.memberOrigin);
try {
  await trackAuthorityEvents(member.page);
  const adminIdentity = await login(admin, fixture.admin, rolePage);
  assert.ok(adminIdentity.actions.includes(operationPolicyManage));
  assert.ok(!adminIdentity.actions.some(step5BusinessAction));
  const role = await createScopedRole(admin);
  const binding = await bindRole(admin.page, role);
  const bindingList = await api(admin.page, memberPath + "/bindings", 200);
  assert.deepEqual(bindingList.items.map(item => [item.id, item.role_id, item.selector, item.node_id]),
    [[binding, role, "device_node", fixture.node]]);

  const stream = member.page.waitForRequest(request => new URL(request.url()).pathname === authorityEvents);
  stream.catch(() => {});
  const allowed = await login(member, fixture.member, href("agent"));
  await stream;
  assert.equal(allowed.role, "viewer", "custom RBAC actions never change the compatibility role");
  assert.ok(allowed.actions.includes("agent.thread.write"));
  assert.ok(!allowed.actions.some(step5BusinessAction));
  assert.ok(!allowed.actions.includes(operationPolicyManage));
  const jarvis = await api(member.page, capabilities, 200);
  assert.ok(jarvis.actions.includes("agent.thread.write"));
  assert.ok(!jarvis.actions.includes("release.read"));
  await heading(member.page, "Agent 控制台").waitFor();
  await button(member.page, "新建会话").waitFor();
  assert.equal(await member.page.getByRole("link", { name: "升级与下发", exact: true }).count(), 0);
  assert.equal(await member.page.getByRole("link", { name: "人员组织与权限", exact: true }).count(), 0);
  const deniedPage = await member.context.request.get(member.origin + rolePage, { maxRedirects: 0 });
  assert.equal(deniedPage.status(), 403);
  await deniedPage.dispose();
  const devices = await api(member.page, ops + "/devices", 200);
  assert.deepEqual(devices.devices.map(item => item.id ?? item.device_id), [fixture.allowedDevice]);
  await api(member.page, ops + "/devices/" + fixture.hiddenDevice, 404);
  const stats = await api(member.page, ops + "/devices/" + fixture.allowedDevice + "/stats", 200);
  assert.ok(stats && typeof stats === "object");
  const network = ops + "/devices/" + fixture.allowedDevice + "/terminal/network";
  await api(member.page, network, 200);

  await admin.page.goto(admin.origin + rolePage);
  await member.page.bringToFront();
  await setEmergency(admin.page, true);
  await api(member.page, threads, 403, "POST", { title: "should remain blocked under emergency read-only" });
  await button(member.page, "新建会话").waitFor({ state: "hidden", timeout: 4500 });
  await heading(member.page, "Agent 控制台").waitFor();
  const locked = await api(member.page, whoami, 200);
  assert.ok(locked.emergency_read_only);
  assert.ok(!locked.actions.includes("agent.thread.write"));
  assert.ok(!(await api(admin.page, whoami, 200)).actions.includes(operationPolicyManage));
  await member.page.waitForFunction(version => window.fixtureAuthorityVersions.includes(version), locked.authz_version);
  await api(member.page, ops + "/devices/" + fixture.allowedDevice + "/stats", 200);
  await api(member.page, network, 200);

  const fallback = await openWithDisconnectedEvents();
  await fallback.page.bringToFront();
  await setEmergency(admin.page, false);
  await button(fallback.page, "新建会话").waitFor({ timeout: 7500 });
  assert.equal(await fallback.page.evaluate(() => window.fixtureEventSource.readyState), 2);
  await fallback.context.close();
  await button(member.page, "新建会话").waitFor();
  await admin.page.goto(admin.origin + membersPage);
  const bindings = await openBindings(admin.page);
  await previewRemoval(admin.page, bindings, binding);
  await button(bindings.getByRole("row").filter({ hasText: roleName }), "撤销授予").click();
  const remove = admin.page.getByRole("dialog", { name: "撤销成员设备授予", exact: true });
  await member.page.bringToFront();
  await save(admin.page, remove, "确认撤销", memberPath + "/bindings/" + binding, "DELETE", 200);
  await api(member.page, threads, 403);
  await api(member.page, ops + "/devices", 403);
  await api(member.page, network, 403);
  await heading(member.page, "Agent 控制台").waitFor({ state: "hidden", timeout: 4500 });
  assert.equal(await member.page.getByRole("link", { name: "设备管理", exact: true }).count(), 0);

  const identity = await api(member.page, whoami, 200);
  assert.deepEqual(identity.actions, ["account.password.change", "account.session.read", "account.session.revoke"]);
  assert.ok(BigInt(identity.authz_version) > BigInt(allowed.authz_version));
  await member.page.waitForFunction(version => window.fixtureAuthorityVersions.includes(version), identity.authz_version);
  await member.page.goto(member.origin + href("profile"));
  await button(member.page, "修改口令").click();
  const passwordDialog = member.page.getByRole("dialog", { name: "修改口令", exact: true });
  await fillPassword(passwordDialog.getByLabel("当前口令", { exact: true }), password);
  await fillPassword(passwordDialog.getByLabel("新口令", { exact: true }), password + "-updated");
  await fillPassword(passwordDialog.getByLabel("确认新口令", { exact: true }), password + "-updated");
  const rotate = observe(member.page, accountPasswordPath, "POST");
  await button(passwordDialog, "保存口令").click();
  assert.equal((await rotate).status(), 200);
  await passwordDialog.waitFor({ state: "hidden" });
  await button(member.page.getByRole("list", { name: "登录会话", exact: true }), "退出会话").click();
  await button(member.page.getByRole("dialog", { name: "退出当前会话", exact: true }), "确认退出").click();
  await member.page.waitForURL(url => url.pathname === "/login");
  const expired = await member.context.request.get(member.origin + whoami, { maxRedirects: 0 });
  assert.equal(expired.status(), 401);
  await expired.dispose();

  assert.equal(externalRequests, 0);
  assert.equal(cspViolations, 0);
  assert.deepEqual(errors, []);
  console.log("RBAC_STEP4_PEOPLE_CHROME_PASS external_requests=0 csp_violations=0 cross_instance=1 sse_disconnect_poll=1 role_created=1 scoped_binding=1 emergency=1 revoked=1 protected=1 operation_actions_unlocked=1 no_default_operation_grants=1 ota_sod=1 preview_without_mutation=1 account_self=1");
} catch (error) {
  for (const state of [admin, member]) {
    if (state.page.isClosed()) continue;
    console.log("RBAC Step 4 browser diagnostics", new URL(state.page.url()).pathname,
      "headings", await state.page.getByRole("heading").allTextContents(),
      "alerts", await state.page.getByRole("alert").allTextContents(),
      "tree", await state.page.getByRole("treeitem").allTextContents());
  }
  console.log("RBAC Step 4 page errors", errors);
  throw error;
} finally {
  await browser.close();
}
