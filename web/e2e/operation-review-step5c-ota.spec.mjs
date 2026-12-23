import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const fixture = JSON.parse(process.env.DEVICEOPS_STEP5C_OTA_FIXTURE ?? "null");
const password = process.env.DEVICEOPS_STEP5C_CHROME_PASSWORD;
assert.ok(fixture && password);
assert.notEqual(fixture.makerOrigin, fixture.reviewerOrigin);
for (const origin of [fixture.makerOrigin, fixture.reviewerOrigin]) {
  assert.match(origin, /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/u);
}

const ops = "/api/v1/ops";
const requests = ops + "/operation-requests";
const policyPath = ops + "/operation-review/policy";
const dashboard = "/dashboard/recovery-preview?";
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH, headless: true,
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
    "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
let externalRequests = 0;
let cspViolations = 0;
const modes = { direct: "执行", self_confirm: "确认", dual_review: "提交复核" };

async function login(origin, username) {
  const context = await browser.newContext({ serviceWorkers: "block" });
  await context.route("**/*", route => {
    if (new URL(route.request().url()).origin === origin) return route.continue();
    externalRequests++;
    return route.abort();
  });
  const page = await context.newPage();
  await page.exposeFunction("recordCSP", () => { cspViolations++; });
  await page.addInitScript(() => document.addEventListener("securitypolicyviolation", () => window.recordCSP()));
  await page.goto(origin + "/login?redirect=" + encodeURIComponent(dashboard + "view=profile"));
  await page.locator('input[name="username"]').fill(username);
  await page.locator('input[name="password"]').fill(password);
  await page.locator('button[type="submit"]').click();
  await page.waitForURL(url => url.pathname !== "/login");
  assert.equal(new URL(page.url()).origin, origin);
  return page;
}

async function respond(page, path, expected, action, method = "POST") {
  const seen = page.waitForResponse(r => new URL(r.url()).pathname === path && r.request().method() === method);
  await action();
  const result = await seen;
  assert.equal(result.status(), expected, await result.text());
  assert.equal(result.headers()["cache-control"], "no-store");
  return result.json();
}

async function publishMode(admin, mode) {
  const result = await admin.evaluate(async ({ policyPath, mode }) => {
    const current = await (await fetch(policyPath, { credentials: "same-origin" })).json();
    const defaults = current.defaults.map(row => row.kind === "ota_upgrade" ? { ...row, mode } : row);
    const answer = await fetch(policyPath, { method: "PUT", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify({ expected_policy_version: current.policy_version, expected_authz_version: current.authz_version,
        reason: "Synthetic Chrome OTA policy", defaults, rules: current.rules ?? [], protection_sets: current.protection_sets ?? [] }),
    });
    return { status: answer.status, body: await answer.json() };
  }, { policyPath, mode });
  assert.equal(result.status, 200, JSON.stringify(result.body));
}

async function decide(reviewer, workID) {
  await reviewer.goto(fixture.reviewerOrigin + dashboard + "view=operations&tab=approvals&id=" + workID);
  const drawer = reviewer.getByTestId("operation-approval-drawer");
  await drawer.getByTestId("operation-approval-reason").fill("Synthetic cross-instance OTA approval");
  const receipt = await respond(reviewer, requests + "/" + workID + "/decision", 202,
    () => drawer.getByTestId("operation-approval-approve").click());
  assert.equal(receipt.request_id, workID);
  assert.equal(receipt.state, "queued");
}

async function handoff(maker, checker, root, mode) {
  const proof = root.getByTestId("operation-mode");
  await proof.waitFor();
  assert.equal(await proof.getAttribute("data-mode"), mode);
  assert.equal((await root.getByTestId("operation-submit").textContent()).trim(), modes[mode]);
  const receipt = await respond(maker, requests, 202, () => root.getByTestId("operation-submit").click());
  assert.match(receipt.request_id, /^[0-9a-f-]{36}$/u);
  assert.match(await root.getByTestId("operation-request-link").getAttribute("href"), new RegExp(receipt.request_id + "$"));
  if (mode === "dual_review") {
    assert.equal(receipt.state, "awaiting_review");
    await decide(checker, receipt.request_id);
  } else if (mode === "self_confirm") {
    assert.equal(receipt.state, "awaiting_confirmation");
    await root.getByLabel("确认说明").fill("Synthetic OTA confirmation");
    const confirmed = await respond(maker, requests + "/" + receipt.request_id + "/confirm", 202,
      () => root.getByTestId("operation-confirm").click());
    assert.equal(confirmed.state, "queued");
  } else {
    assert.equal(receipt.state, "queued");
  }
  return receipt.request_id;
}

async function nativeStage(maker, checker, scenario) {
  await maker.goto(fixture.makerOrigin + dashboard + "view=release&tab=ota");
  await maker.getByRole("button", { name: "以此制品新建任务", exact: true }).click();
  const form = maker.getByRole("dialog", { name: "新建 OTA 任务", exact: true });
  await form.getByLabel("设备 ID（每行一台）").fill(scenario.NativeDevice);
  await form.getByLabel("开始时间", { exact: true }).fill(fixture.start);
  await form.getByLabel("开始 UTC 偏移").fill("+00:00");
  await form.getByLabel("结束时间", { exact: true }).fill(fixture.end);
  await form.getByLabel("结束 UTC 偏移").fill("+00:00");
  await form.getByLabel("IANA 时区").fill("UTC");
  const preview = await respond(maker, ops + "/ota/jobs/preview", 200, () => form.getByRole("button", { name: "预检范围" }).click());
  assert.deepEqual(preview.targets.map(target => target.device_id), [scenario.NativeDevice]);
  await handoff(maker, checker, form, scenario.Mode);
}

async function jarvisStage(maker, checker, scenario) {
  await maker.goto(fixture.makerOrigin + dashboard + "view=agent&id=" + scenario.Thread);
  const card = maker.getByTestId("agent-operation-card");
  const id = await handoff(maker, checker, card, scenario.Mode);
  await maker.reload();
  await card.getByTestId("operation-request-link").waitFor();
  assert.match(await card.getByTestId("operation-request-link").getAttribute("href"), new RegExp(id + "$"));
  assert.equal(await card.getByTestId("operation-submit").count(), 0);
}

async function apply(maker, checker) {
  const detail = dashboard + "view=release&tab=ota&ota_task_id=" + fixture.phaseJob;
  await maker.goto(fixture.makerOrigin + detail);
  await maker.getByRole("button", { name: fixture.phaseDevice, exact: true }).click();
  await maker.getByRole("button", { name: "申请安装", exact: true }).click();
  const modal = maker.getByRole("dialog", { name: "申请安装", exact: true });
  const mode = modal.getByTestId("operation-mode");
  await mode.waitFor();
  assert.equal(await mode.getAttribute("data-mode"), "dual_review");
  const receipt = await respond(maker, requests, 202, () => modal.getByTestId("operation-submit").click());
  assert.equal(receipt.state, "awaiting_review");
  await checker.goto(fixture.reviewerOrigin + detail);
  const link = checker.getByRole("link", { name: "审批安装", exact: true });
  await link.waitFor();
  assert.match(await link.getAttribute("href"), new RegExp(receipt.request_id + "$"));
  await link.click();
  const drawer = checker.getByTestId("operation-approval-drawer");
  await drawer.getByTestId("operation-approval-reason").fill("Synthetic dual phase approval");
  const result = await respond(checker, requests + "/" + receipt.request_id + "/decision", 202,
    () => drawer.getByTestId("operation-approval-approve").click());
  assert.equal(result.state, "queued");
}

async function stopReadOnly(maker) {
  const detail = fixture.makerOrigin + dashboard + "view=release&tab=ota&ota_task_id=" + fixture.phaseJob;
  const whoami = fixture.makerOrigin + ops + "/auth/whoami";
  const job = fixture.makerOrigin + ops + "/ota/jobs/" + fixture.phaseJob;
  const stop = maker.getByRole("button", { name: "停止后续动作", exact: true });
  const heading = maker.getByRole("heading", { name: "OTA 任务详情", exact: true });
  const projection = url => maker.waitForResponse(response => response.url() === url && response.ok(), { timeout: 8000 });
  const captured = Promise.all([projection(whoami), projection(job)]);
  await maker.goto(detail);
  const [identity, row] = await Promise.all((await captured).map(response => response.json()));
  assert.ok(identity.actions.includes("ota.stop"));
  assert.equal(identity.emergency_read_only, false);
  assert.equal(row.job_id, fixture.phaseJob);
  await heading.waitFor({ timeout: 8000 });

  // Replay valid browser projections and isolate the stale stop affordance from the ledger.
  const headers = { "Cache-Control": "no-store" };
  await maker.route(job, route => route.fulfill({ headers, json: { ...row, can_stop: true } }));
  await maker.reload();
  await stop.waitFor({ timeout: 8000 });

  await maker.route(whoami, route => route.fulfill({ headers, json: { ...identity, emergency_read_only: true } }));
  await maker.reload();
  await maker.getByText("紧急只读已启用，业务操作暂时停用。", { exact: true }).waitFor({ timeout: 8000 });
  await heading.waitFor({ timeout: 8000 });
  assert.equal(await stop.count(), 0);

  await maker.unroute(whoami);
  await maker.reload();
  await stop.waitFor({ timeout: 8000 });
  await maker.unroute(job);
}

try {
  const maker = await login(fixture.makerOrigin, "5c-ota-maker");
  const checker = await login(fixture.reviewerOrigin, "5c-ota-checker");
  if (fixture.phaseJob) {
    await stopReadOnly(maker);
    await apply(maker, checker);
    assert.equal(externalRequests, 0);
    assert.equal(cspViolations, 0);
    console.log("OPERATION_REVIEW_STEP5C_OTA_PHASE_CHROME_PASS native_ota_apply=1 domain_approval=1 readonly_stop_hidden=1 external_requests=0 csp_violations=0");
  } else {
    const admin = await login(fixture.makerOrigin, "admin");
    for (const scenario of fixture.cases) {
      await publishMode(admin, scenario.Mode);
      await nativeStage(maker, checker, scenario);
      await jarvisStage(maker, checker, scenario);
    }
    assert.equal(externalRequests, 0);
    assert.equal(cspViolations, 0);
    console.log("OPERATION_REVIEW_STEP5C_OTA_CHROME_PASS native_ota=3 jarvis_ota=3 external_requests=0 csp_violations=0");
  }
} finally {
  await browser.close();
}
