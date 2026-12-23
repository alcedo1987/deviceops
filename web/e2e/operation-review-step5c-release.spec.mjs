import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const fixture = JSON.parse(process.env.DEVICEOPS_STEP5C_RELEASE_FIXTURE ?? "null");
const password = process.env.DEVICEOPS_STEP5C_RELEASE_PASSWORD;
assert.ok(fixture && password);
assert.notEqual(fixture.maker, fixture.reviewer);
for (const origin of [fixture.maker, fixture.reviewer]) assert.match(origin, /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/u);
const consoleRoot = "/dashboard/recovery-preview";
const approval = consoleRoot + "?view=operations&tab=approvals";
const operationPath = "/api/v1/ops/operation-requests";
const policyPath = "/api/v1/ops/operation-review/policy";
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH,
  headless: true,
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run", "--no-proxy-server",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
let outside = 0, violations = 0;
async function login(origin, user, next = consoleRoot + "?view=profile") {
  const context = await browser.newContext({ serviceWorkers: "block" });
  await context.route("**/*", route => {
    if (new URL(route.request().url()).origin === origin) return route.continue();
    outside++;
    return route.abort();
  });
  const page = await context.newPage();
  await page.exposeFunction("countCSP", () => { violations++; });
  await page.addInitScript(() => document.addEventListener("securitypolicyviolation", () => window.countCSP()));
  await page.goto(origin + "/login?redirect=" + encodeURIComponent(next));
  await page.locator('input[name="username"]').fill(user);
  await page.locator('input[name="password"]').fill(password);
  await page.locator('button[type="submit"]').click();
  await page.waitForURL(url => url.pathname === consoleRoot);
  return page;
}
const button = (scope, name) => scope.getByRole("button", { name, exact: true });
const testid = (scope, name) => scope.getByTestId(name);
const releaseURL = (task, batch) => consoleRoot + "?view=release&tab=software&task_id=" + task + (batch ? "&batch_id=" + batch : "");

async function api(page, path, method = "GET", data, expected = 200) {
  const result = await page.evaluate(async ({ path, method, data }) => {
    const r = await fetch(path, { method, mode: "same-origin", credentials: "same-origin", redirect: "error",
      ...(data ? { headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() }, body: JSON.stringify(data) } : {}) });
    return { code: r.status, body: await r.json() };
  }, { path, method, data });
  assert.equal(result.code, expected, JSON.stringify(result.body));
  return result.body;
}
async function applyMode(admin, mode, rules = []) {
  const base = await api(admin, policyPath);
  const defaults = base.defaults.map(row => row.kind === "software_release" ? { ...row, mode } : row);
  return api(admin, policyPath, "PUT", { expected_policy_version: base.policy_version, expected_authz_version: base.authz_version,
    defaults, rules, protection_sets: [], reason: "isolated Release browser mode fixture" });
}
async function post(page, path, status, action) {
  const reply = page.waitForResponse(response => new URL(response.url()).pathname === path && response.request().method() === "POST");
  await action();
  const response = await reply;
  const body = await response.json();
  assert.equal(response.status(), status, `${path}: ${JSON.stringify(body)}`);
  return body;
}
async function issue(page, data, mode, verb = "start") {
  await page.goto(fixture.maker + releaseURL(data.task));
  const detail = await api(page, "/api/v1/ops/releases/" + data.task);
  assert.ok(detail.allowed_actions?.includes("review_plan"), "missing review-plan affordance");
  assert.equal(detail.task.status, verb === "start" ? "draft" : "paused");
  try {
    await button(page, verb === "start" ? "启动" : "恢复").click({ timeout: 8000 });
  } catch (error) {
    const diagnostic = await page.locator("body").innerText();
    throw new Error(`Release ${verb} unavailable; ${diagnostic.slice(-1200)}`, { cause: error });
  }
  const dialog = page.getByRole("dialog");
  await testid(dialog, "operation-mode").waitFor();
  assert.equal(await testid(dialog, "operation-mode").getAttribute("data-mode"), mode);
  if (await dialog.getByLabel("输入任务名称").count()) await dialog.getByLabel("输入任务名称").fill(data.name);
  const result = await post(page, operationPath, 202, () => testid(dialog, "operation-submit").click());
  assert.equal(result.state, ({ self_confirm: "awaiting_confirmation", direct: "queued", dual_review: "awaiting_review" })[mode]);
  if (mode === "self_confirm") {
    await dialog.getByLabel("确认说明").fill("合成自确认");
    const confirmed = await post(page, operationPath + "/" + result.request_id + "/confirm", 202,
      () => testid(dialog, "operation-confirm").click());
    assert.equal(confirmed.request_id, result.request_id);
    assert.equal(confirmed.state, "queued");
  }
  if (mode === "dual_review") await testid(page, "operation-request-link").waitFor();
  return result;
}
async function approve(page, id, targetCount, label) {
  await page.goto(fixture.reviewer + approval);
  await testid(page, "operation-approvals-assigned").click();
  await testid(page, "operation-request-" + id).click();
  const drawer = testid(page, "operation-approval-drawer");
  await drawer.getByRole("heading", { name: "冻结目标（" + targetCount + "）", exact: true }).waitFor();
  await drawer.getByText(label).waitFor();
  await testid(drawer, "operation-approval-reason").fill("合成发布复核，通过");
  const result = await post(page, operationPath + "/" + id + "/decision", 202,
    () => testid(drawer, "operation-approval-approve").click());
  assert.equal(result.request_id, id);
  assert.equal(result.state, "queued");
}
async function issueAgent(maker, checker, mode) {
  const c = fixture.agent[mode];
  await maker.goto(fixture.maker + consoleRoot + "?view=agent&id=" + c.thread);
  const card = testid(maker, "agent-operation-card");
  await testid(card, "operation-mode").waitFor();
  assert.equal(await testid(card, "operation-mode").getAttribute("data-mode"), mode);
  const result = await post(maker, operationPath, 202, () => testid(card, "operation-submit").click());
  assert.equal(result.state, ({ self_confirm: "awaiting_confirmation", direct: "queued", dual_review: "awaiting_review" })[mode]);
  if (mode === "self_confirm") {
    await card.getByLabel("确认说明").fill("合成 Agent 自确认");
    const confirmed = await post(maker, operationPath + "/" + result.request_id + "/confirm", 202,
      () => testid(card, "operation-confirm").click());
    assert.equal(confirmed.request_id, result.request_id);
    assert.equal(confirmed.state, "queued");
  } else if (mode === "dual_review") {
    await approve(checker, result.request_id, 1, /一次批准覆盖/);
  }
  await maker.reload();
  await testid(card, "operation-request-link").waitFor();
  assert.ok((await testid(card, "operation-request-link").getAttribute("href")).endsWith(result.request_id));
  assert.equal(await testid(card, "operation-submit").count(), 0);
}
try {
  const maker = await login(fixture.maker, "5b-maker");
  const checker = await login(fixture.reviewer, "5b-checker");
  const admin = await login(fixture.maker, "admin");
  await applyMode(admin, "direct");
  await issue(maker, fixture.direct, "direct");
  await issueAgent(maker, checker, "direct");
  await applyMode(admin, "self_confirm");
  await issue(maker, fixture.self, "self_confirm");
  await issueAgent(maker, checker, "self_confirm");
  await applyMode(admin, "dual_review");
  const planned = await issue(maker, fixture.plan, "dual_review");
  await approve(checker, planned.request_id, 3, /一次批准覆盖/);
  await issueAgent(maker, checker, "dual_review");
  await maker.goto(fixture.maker + releaseURL(fixture.plan.task, fixture.plan.batches[0]));
  await button(maker, "推进批次").click();
  const push = maker.getByRole("dialog");
  if (await push.getByLabel("输入任务名称").count()) await push.getByLabel("输入任务名称").fill(fixture.plan.name);
  const pushed = await post(maker, "/api/v1/ops/releases/" + fixture.plan.task + "/batches/" + fixture.plan.batches[0] + "/push",
    200, () => button(push, "确认推进批次").click());
  assert.equal(pushed.success_count, 1);
  await push.waitFor({ state: "detached" });
  await button(maker, "暂停").click();
  const pause = maker.getByRole("dialog");
  await pause.getByText(/止损无需复核/).waitFor();
  await post(maker, "/api/v1/ops/releases/" + fixture.plan.task + "/pause", 200, () => button(pause, "确认暂停").click());
  const resumed = await issue(maker, fixture.plan, "dual_review", "resume");
  assert.notEqual(resumed.request_id, planned.request_id);
  await approve(checker, resumed.request_id, 3, /一次批准覆盖/);
  await maker.goto(fixture.maker + releaseURL(fixture.attendance.task, fixture.attendance.batches[0]));
  await button(maker, "接管安装").click();
  const attend = maker.getByRole("dialog");
  await testid(attend, "operation-mode").waitFor();
  assert.equal(await testid(attend, "operation-mode").getAttribute("data-mode"), "dual_review");
  const guarded = await post(maker, operationPath, 202, () => testid(attend, "operation-submit").click());
  assert.equal(guarded.state, "awaiting_review");
  await approve(checker, guarded.request_id, 1, /单台值守安装独立审批/);
  assert.equal(outside, 0);
  assert.equal(violations, 0);
  console.log("OPERATION_REVIEW_STEP5C_RELEASE_CHROME_PASS release_direct=1 release_self=1 release_plan_once=1 release_resume=1 release_attendance=1 jarvis_release=3 external_requests=0 csp_violations=0");
} finally {
  await browser.close();
}
