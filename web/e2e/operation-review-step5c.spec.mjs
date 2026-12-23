import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const fixture = JSON.parse(process.env.DEVICEOPS_STEP5C_FIXTURE ?? "null");
const password = process.env.DEVICEOPS_STEP5C_CHROME_PASSWORD;
assert.ok(fixture && password);
assert.notEqual(fixture.makerOrigin, fixture.reviewerOrigin);
for (const origin of [fixture.makerOrigin, fixture.reviewerOrigin]) {
  assert.match(origin, /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/u);
}

const ops = "/api/v1/ops";
const requests = ops + "/operation-requests";
const policy = ops + "/operation-review/policy";
const dashboard = "/dashboard/recovery-preview?";
const policyPage = dashboard + "view=operations&tab=policy";
const approvalsPage = dashboard + "view=operations&tab=approvals";
const devicePage = dashboard + "view=devices&device_id_eq=" + encodeURIComponent(fixture.device);
const evidence = new Set();

const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH,
  headless: true,
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync",
    "--no-first-run", "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
let externalRequests = 0;
let cspViolations = 0;

async function openSession(origin, username, path) {
  const context = await browser.newContext({ serviceWorkers: "block" });
  await context.route("**/*", route => {
    if (new URL(route.request().url()).origin === origin) return route.continue();
    externalRequests++;
    return route.abort();
  });
  await context.exposeFunction("recordOperationTestCSP", () => { cspViolations++; });
  await context.addInitScript(() => document.addEventListener("securitypolicyviolation", () => window.recordOperationTestCSP()));
  const page = await context.newPage();
  page.setDefaultTimeout(12_000);
  await page.goto(origin + "/login?redirect=" + encodeURIComponent(path));
  await page.locator('input[name="username"]').fill(username);
  await page.locator('input[name="password"]').fill(password);
  await page.locator('button[type="submit"]').click();
  await page.waitForURL(url => url.pathname !== "/login");
  return { context, page, origin };
}

async function jsonRequest(page, path, expected, body, verb) {
  const out = await page.evaluate(async ({ path, body, verb }) => {
    const init = { method: verb ?? (body === undefined ? "GET" : "POST"), credentials: "same-origin" };
    if (body !== undefined) {
      init.headers = { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() };
      init.body = JSON.stringify(body);
    }
    const response = await fetch(path, init);
    return { status: response.status, cache: response.headers.get("cache-control"),
      value: response.status === 204 ? null : await response.text() };
  }, { path, body, verb });
  assert.equal(out.status, expected, path + " " + out.value);
  assert.equal(out.cache, "no-store", path);
  return out.value === null ? null : JSON.parse(out.value);
}

function control(page, action, id = "") {
  return jsonRequest(page, ops + "/__step5c_fixture/" + action + (id ? "?id=" + encodeURIComponent(id) : ""), 204, {});
}

function waitResponse(page, path, method) {
  const response = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === new URL(page.url()).origin && url.pathname === path && response.request().method() === method;
  });
  response.catch(() => {});
  return response;
}

async function eventually(message, probe, timeout = 12_000) {
  const until = Date.now() + timeout;
  do {
    const value = await probe();
    if (value) return value;
    await new Promise(resolve => setTimeout(resolve, 100));
  } while (Date.now() < until);
  throw new Error(message);
}

async function publishApi(page, mode, amend = () => {}) {
  const current = await jsonRequest(page, policy, 200);
  const body = {
    expected_policy_version: current.policy_version,
    expected_authz_version: current.authz_version,
    reason: "5C isolated browser fixture policy",
    defaults: current.defaults,
    rules: current.rules ?? [],
    protection_sets: current.protection_sets ?? [],
  };
  if (mode) body.defaults.find(d => d.kind === "reboot").mode = mode;
  amend(body);
  return jsonRequest(page, policy, 200, body, "PUT");
}

async function assertPolicyViews() {
  const restricted = await openSession(fixture.makerOrigin, "5b-hidden", policyPage);
  const { page } = restricted;
  await page.getByTestId("operation-review-policy").waitFor();
  await page.getByTestId("operation-policy-restricted-node").waitFor();
  await page.getByTestId("operation-policy-restricted-set").waitFor();
  const projected = await page.getByTestId("operation-review-policy").textContent();
  for (const hidden of [fixture.hiddenDevice, fixture.hiddenNode, fixture.hiddenSet, "5C Synthetic Hidden Device"]) {
    assert.ok(!projected.includes(hidden), "hidden fixture selector was visible on the policy-only page");
  }
  assert.equal(await page.getByTestId("operation-policy-device-search").count(), 0);
  assert.equal(await page.getByTestId("operation-policy-node-search").count(), 0);
  await page.getByTestId("operation-policy-synthetic-count").fill("5");
  await assertDualSimulation(page);
  await page.getByTestId("operation-policy-simulation-mode").selectOption("synthetic-node");
  await assertDualSimulation(page);

  // Restrictions are preserved by the real atomic PUT as the visible rule changes.
  await page.getByTestId("operation-policy-mode-reboot").selectOption("self_confirm");
  await page.getByTestId("operation-policy-reason").fill("5C policy-only visible baseline change");
  await page.getByTestId("operation-policy-review").click();
  await page.getByTestId("operation-policy-impact").waitFor();
  const put = waitResponse(page, policy, "PUT");
  await page.getByTestId("operation-policy-publish").click();
  const published = await put;
  assert.equal(published.status(), 200, await published.text());
  await restricted.context.close();
  evidence.add("policy_only=1");

  const byDevice = await openSession(fixture.reviewerOrigin, "5c-policy-device", policyPage);
  const devicePolicy = await jsonRequest(byDevice.page, policy, 200);
  assert.ok(devicePolicy.protection_sets.some(set => set.members?.some(member => member.device_id === fixture.hiddenDevice)));
  await byDevice.page.getByRole("listitem").filter({ hasText: fixture.hiddenDevice }).first().waitFor();
  await byDevice.page.getByTestId("operation-policy-restricted-node").waitFor();
  assert.equal(await byDevice.page.getByTestId("operation-policy-restricted-set").count(), 0);
  await byDevice.page.getByRole("button", { name: "选择保护设备", exact: true }).click();
  await byDevice.page.getByTestId("operation-policy-device-search").fill(fixture.hiddenDevice);
  await byDevice.page.getByTestId("operation-policy-device-search-submit").click();
  await byDevice.page.getByRole("button", { name: "5C Synthetic Hidden Device", exact: true }).waitFor();
  await byDevice.context.close();
  evidence.add("policy_device_read=1");

  const byNode = await openSession(fixture.reviewerOrigin, "5c-policy-node", policyPage);
  const nodePolicy = await jsonRequest(byNode.page, policy, 200);
  assert.ok(nodePolicy.rules.some(rule => rule.node_id === fixture.hiddenNode));
  const editNode = byNode.page.getByRole("button", { name: /^组织：/ });
  await editNode.click();
  await byNode.page.getByTestId("operation-policy-node-search").fill("restricted");
  await byNode.page.getByTestId("operation-policy-node-search-submit").click();
  await byNode.page.getByRole("button", { name: "restricted", exact: true }).waitFor();
  await byNode.page.getByTestId("operation-policy-restricted-set").waitFor();
  await byNode.context.close();

  const full = await openSession(fixture.reviewerOrigin, "5c-policy-full", policyPage);
  await full.page.getByTestId("operation-policy-simulation-mode").selectOption("real");
  await full.page.getByTestId("operation-policy-device-search").fill(fixture.hiddenDevice);
  await full.page.getByTestId("operation-policy-device-search-submit").click();
  await full.page.getByRole("button", { name: "5C Synthetic Hidden Device", exact: true }).click();
  await assertDualSimulation(full.page);
  await full.context.close();
  evidence.add("policy_org_read=1");
}

async function assertDualSimulation(page) {
  const response = waitResponse(page, policy + "/simulate", "POST");
  await page.getByTestId("operation-policy-simulate").click();
  const out = await response;
  assert.equal(out.status(), 200, await out.text());
  assert.equal((await out.json()).effective_mode, "dual_review");
  await page.getByTestId("operation-policy-simulation-result").getByText(/双人复核/).first().waitFor();
}

async function reboot(maker, expectedMode, { batch = false, confirm = true } = {}) {
  const { page, origin } = maker;
  await page.goto(origin + (batch ? dashboard + "view=devices" : devicePage));
  if (batch) {
    for (const id of [fixture.device, fixture.hiddenDevice]) {
      await page.getByRole("checkbox", { name: "选择设备 " + id, exact: true }).check();
    }
    await page.getByTestId("reboot-batch").click();
  } else {
    await page.getByTestId("reboot-device").click();
  }
  const mode = page.getByTestId("operation-mode");
  await mode.waitFor();
  assert.equal(await mode.getAttribute("data-mode"), expectedMode);
  const labels = { direct: "执行", self_confirm: "确认", dual_review: "提交复核" };
  const action = page.getByTestId("operation-submit");
  assert.equal(await action.textContent(), labels[expectedMode]);
  const submit = waitResponse(page, requests, "POST");
  await action.click();
  const response = await submit;
  assert.equal(response.status(), 202, await response.text());
  const receipt = await response.json();
  assert.match(receipt.request_id, /^[0-9a-f-]{36}$/);
  if (expectedMode === "self_confirm") {
    assert.equal(receipt.state, "awaiting_confirmation");
    if (confirm) {
      await page.getByLabel("确认说明", { exact: true }).fill("5C native reboot confirmation");
      const completing = waitResponse(page, requests + "/" + receipt.request_id + "/confirm", "POST");
      await page.getByTestId("operation-confirm").click();
      const completed = await completing;
      assert.equal(completed.status(), 202, await completed.text());
      assert.equal((await completed.json()).state, "queued");
    }
  } else {
    assert.equal(receipt.state, expectedMode === "direct" ? "queued" : "awaiting_review");
  }
  await page.getByTestId("operation-request-link").waitFor();
  assert.match(await page.getByTestId("operation-request-link").getAttribute("href"), new RegExp(receipt.request_id));
  return receipt;
}

async function openAssigned(page, receipt, actorDevice = fixture.device) {
  const tab = page.getByTestId("operation-approvals-assigned");
  if (await tab.getAttribute("aria-pressed") !== "true") await tab.click();
  const row = page.getByTestId("operation-request-" + receipt.request_id);
  await row.click();
  const drawer = page.getByTestId("operation-approval-drawer");
  await drawer.getByText(actorDevice, { exact: true }).waitFor();
  await drawer.getByText(/由另一位有权限的同事审批/).waitFor();
  await drawer.getByText(/标准 30 分钟/).waitFor();
  return drawer;
}

async function decide(page, drawer, receipt, action) {
  const suffix = action === "withdraw" ? "withdraw" : "decision";
  await drawer.getByTestId("operation-approval-reason").fill("5C isolated browser " + action);
  const submitted = waitResponse(page, requests + "/" + receipt.request_id + "/" + suffix, "POST");
  await drawer.getByTestId("operation-approval-" + action).click();
  const response = await submitted;
  assert.equal(response.status(), 202, await response.text());
  return response.json();
}

async function withdraw(maker, receipt) {
  await maker.page.goto(maker.origin + approvalsPage + "&id=" + receipt.request_id);
  const drawer = maker.page.getByTestId("operation-approval-drawer");
  await drawer.getByText(fixture.device, { exact: true }).waitFor();
  assert.equal((await decide(maker.page, drawer, receipt, "withdraw")).state, "withdrawn");
}

async function assertRebootsAndEvents() {
  const admin = await openSession(fixture.makerOrigin, "admin", policyPage);
  const maker = await openSession(fixture.makerOrigin, "5b-maker", devicePage);
  const checker = await openSession(fixture.reviewerOrigin, "5b-checker", approvalsPage);
  const { page } = checker;
  await page.getByTestId("operation-approvals-assigned").waitFor();

  await publishApi(admin.page, "direct");
  const direct = await reboot(maker, "direct");
  await control(maker.page, "settle", direct.request_id);
  await publishApi(admin.page, "self_confirm");
  const self = await reboot(maker, "self_confirm");
  await control(maker.page, "settle", self.request_id);
  await publishApi(admin.page, "dual_review");
  const dual = await reboot(maker, "dual_review");
  let drawer = await openAssigned(page, dual);

  const path = requests + "/" + dual.request_id;
  const detail = await jsonRequest(page, path, 200);
  const stale = { decision: "approve", expected_revision: String(BigInt(detail.revision) + 99n),
    snapshot_sha256: detail.snapshot_sha256, reason: "5C synthetic stale approval" };
  const forbidden = await jsonRequest(maker.page, path + "/decision", 403, stale);
  assert.equal(forbidden.code ?? forbidden.error?.code ?? forbidden.error, "OPERATION_SELF_APPROVAL_FORBIDDEN");
  evidence.add("self_approval_403=1");
  const conflict = await jsonRequest(page, path + "/decision", 409, stale);
  assert.equal(conflict.code ?? conflict.error?.code ?? conflict.error, "OPERATION_CONFLICT");
  evidence.add("stale_409=1");

  // Same-origin tabs must broadcast the real received high watermark.
  const mirror = await checker.context.newPage();
  await mirror.goto(checker.origin + approvalsPage);
  await mirror.evaluate(() => {
    window.observedOperationSignals = [];
    const NativeChannel = BroadcastChannel;
    window.testOperationChannel = new NativeChannel("deviceops-authority");
    window.testOperationChannel.onmessage = event => window.observedOperationSignals.push(event.data);
  });
  const accepted = await decide(page, drawer, dual, "approve");
  assert.equal(accepted.state, "queued");
  await control(page, "claim", dual.request_id);
  await control(page, "settle", dual.request_id);
  evidence.add("native_reboot=3");
  evidence.add("cross_instance=1");
  evidence.add("claim_race=1");

  // An already-open checker tab must temporarily remove mutation controls
  // when it loses only its real authority stream, and recover on reconnect.
  const withdrawn = await reboot(maker, "dual_review", { batch: true });
  drawer = await openAssigned(page, withdrawn);
  await drawer.getByText(fixture.hiddenDevice, { exact: true }).waitFor();
  evidence.add("native_reboot_batch=1");
  await mirror.getByTestId("operation-request-" + withdrawn.request_id).waitFor();
  const refusedStream = page.waitForResponse(response => response.status() === 503 &&
    new URL(response.url()).pathname === ops + "/auth/authority-events");
  refusedStream.catch(() => {});
  await control(admin.page, "disconnect-stream");
  await page.getByText(/实时连接正在恢复，待办操作暂停/).waitFor();
  assert.equal(await drawer.getByTestId("operation-approval-approve").count(), 0);
  assert.equal((await refusedStream).status(), 503);
  await control(admin.page, "reconnect-stream");
  await drawer.getByTestId("operation-approval-approve").waitFor();
  evidence.add("reconnect=1");
  const broadcastSignals = await mirror.evaluate(() => window.observedOperationSignals);
  assert.ok(broadcastSignals.some(value => typeof value?.operation_event_version === "string"));
  evidence.add("broadcast_channel=1");
  await mirror.close();
  await withdraw(maker, withdrawn);
  await drawer.getByText("已撤回", { exact: true }).waitFor();
  assert.equal(await drawer.getByTestId("operation-approval-approve").count(), 0);
  await drawer.getByTestId("operation-approval-close").click();
  await page.getByTestId("operation-request-" + withdrawn.request_id).waitFor({ state: "hidden" });
  evidence.add("withdraw=1");

  const readOnly = await reboot(maker, "dual_review");
  drawer = await openAssigned(page, readOnly);
  await control(admin.page, "read-only");
  await page.getByText(/紧急只读已启用，(?:复核操作暂停|业务操作暂时停用)/).first().waitFor();
  await drawer.waitFor({ state: "detached" });
  assert.equal(await page.getByText(fixture.device, { exact: true }).count(), 0);
  assert.equal(await page.getByTestId("operation-approval-approve").count(), 0);
  await control(admin.page, "writable");
  await drawer.waitFor({ state: "detached" });
  await page.getByTestId("operation-request-" + readOnly.request_id).waitFor({ state: "hidden" });
  const recovered = await reboot(maker, "dual_review");
  await openAssigned(page, recovered);
  await withdraw(maker, recovered);
  await checker.page.goto(checker.origin + approvalsPage);
  evidence.add("emergency=1");

  const expiring = await openSession(fixture.makerOrigin, "5b-maker", devicePage);
  await control(expiring.page, "short-session");
  const expired = await reboot(expiring, "dual_review");
  drawer = await openAssigned(page, expired);
  const deadline = Date.parse((await jsonRequest(page, requests + "/" + expired.request_id, 200)).review_expires_at);
  assert.ok(deadline > Date.now() && deadline - Date.now() < 12_000, "initiator session should shorten the review window");
  await eventually("fixture deadline did not elapse", () => Date.now() >= deadline + 100, 14_000);
  await control(admin.page, "sweep");
  assert.equal((await jsonRequest(page, requests + "/" + expired.request_id, 200)).state, "expired");
  await drawer.waitFor({ state: "detached" });
  await expiring.context.close();
  evidence.add("expiry=1");

  await publishApi(admin.page, "self_confirm");
  const tightening = await reboot(maker, "self_confirm", { confirm: false });
  await maker.page.getByTestId("operation-request-link").click();
  const former = maker.page.getByTestId("operation-approval-drawer");
  await former.getByText(fixture.device, { exact: true }).waitFor();
  await former.getByTestId("operation-approval-confirm").waitFor();
  await publishApi(admin.page, "dual_review");
  await former.waitFor({ state: "detached" });
  assert.equal(await maker.page.getByText(fixture.device, { exact: true }).count(), 0);
  const tightened = await jsonRequest(maker.page, requests + "/" + tightening.request_id + "/confirm", 409, {
    expected_revision: tightening.revision, snapshot_sha256: tightening.snapshot_sha256,
    reason: "5C stale confirmation after policy tightening",
  });
  assert.equal(tightened.state, "invalidated");
  evidence.add("policy_tightening=1");

  const protectedRequest = await reboot(maker, "dual_review");
  drawer = await openAssigned(page, protectedRequest);
  const member = await jsonRequest(admin.page, policy + "/protection-sets?device_id=" + encodeURIComponent(fixture.device), 200);
  await publishApi(admin.page, "dual_review", body => body.protection_sets[0].members.push(member));
  await drawer.waitFor({ state: "detached" });
  assert.equal(await page.getByText(fixture.device, { exact: true }).count(), 0);
  const denied = await jsonRequest(page, requests + "/" + protectedRequest.request_id + "/decision", 409, {
    decision: "approve", expected_revision: protectedRequest.revision,
    snapshot_sha256: protectedRequest.snapshot_sha256, reason: "must not restore a revoked UI form",
  });
  assert.equal(denied.state, "invalidated");
  evidence.add("protected_invalidation=1");

  const moved = await reboot(maker, "dual_review");
  drawer = await openAssigned(page, moved);
  await control(admin.page, "move");
  await drawer.waitFor({ state: "detached" });
  assert.equal(await page.getByText(fixture.device, { exact: true }).count(), 0);
  evidence.add("node_invalidation=1");
  await admin.context.close();
  await maker.context.close();
  await checker.context.close();
}

try {
  const failures = [];
  for (const check of [assertPolicyViews, assertRebootsAndEvents]) {
    try {
      await check();
    } catch (error) {
      failures.push(error);
    }
  }
  assert.equal(externalRequests, 0);
  assert.equal(cspViolations, 0);
  evidence.add("external_requests=0");
  evidence.add("csp_violations=0");
  if (failures.length) throw new AggregateError(failures, "operation review browser scenario failed");
} finally {
  if (evidence.size) console.log("OPERATION_REVIEW_STEP5C_CHROME " + [...evidence].sort().join(" "));
  await browser.close();
}
