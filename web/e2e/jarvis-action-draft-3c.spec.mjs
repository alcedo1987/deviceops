import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chromium } from "playwright-core";
import { login } from "./phase1-flows.mjs";
import { governance, preview, roles, whoami } from "./phase1-fixtures.mjs";

const fixture = JSON.parse(process.env.DEVICEOPS_DRAFT_3C_CHROME_FIXTURE ?? "null");
const password = process.env.DEVICEOPS_DRAFT_3C_CHROME_PASSWORD;
const controlKey = process.env.DEVICEOPS_DRAFT_3C_CHROME_CONTROL;
assert.ok(fixture && password && controlKey, "requires the isolated 3C Go fixture");
for (const origin of [fixture.origin, fixture.controlOrigin]) {
  assert.match(origin, /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/u);
}

const chrome = process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const browser = await chromium.launch({ executablePath: chrome, headless: true,
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync",
    "--disable-features=MediaRouter,OptimizationHints,AutofillServerCommunication",
    "--no-first-run", "--no-proxy-server", "--disable-default-apps",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost"] });
const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, serviceWorkers: "block" });
const page = await context.newPage();
page.setDefaultTimeout(12_000);

let external = 0;
let csp = 0;
const consoleMessages = [];
const confirmRequests = [];
const proofs = new Set();
const collection = id => governance + "/agent/threads/" + id + "/action-drafts";
const href = (view, id) => preview + "?" + new URLSearchParams({ view, ...(id && { id }) });
const by = (name, scope = page) => scope.getByTestId("draft-" + name);
const row = id => page.locator(`[data-testid="draft-row"][data-draft-id="${id}"]`);
const keyPattern = /^[A-Za-z0-9._:-]{1,128}$/u;
const sum = value => createHash("sha256").update(value).digest("hex");
const reason = "离线合成验收𠮷";

await context.route("**/*", route => {
  if (new URL(route.request().url()).origin === fixture.origin) return route.continue();
  external++;
  return route.abort();
});
await page.exposeBinding("recordDraftFixtureCSPViolation", () => { csp++; });
await page.addInitScript(() => {
  addEventListener("securitypolicyviolation", () => window.recordDraftFixtureCSPViolation());
  const now = Date.now.bind(Date);
  Date.now = () => now() + 10 * 60_000;
});
page.on("console", message => consoleMessages.push(message.text()));
page.on("pageerror", error => consoleMessages.push(error.message));
page.on("response", response => {
  const { pathname } = new URL(response.url());
  if (pathname.includes("/action-drafts/") && pathname.endsWith("/preview")) {
    const proof = response.headers()["x-jarvis-preview-proof"];
    if (proof) proofs.add(proof);
  }
});
page.on("request", request => {
  const { pathname } = new URL(request.url());
  if (request.method() !== "POST" || !pathname.endsWith("/confirm") || !pathname.includes("/action-drafts/")) return;
  const body = request.postDataJSON();
  confirmRequests.push({ pathname, key: request.headers()["idempotency-key"], reason: body.reason, checked: body.confirmed });
});

async function control(path) {
  const response = await fetch(fixture.controlOrigin + path, {
    method: "POST", headers: { "X-3C-Fixture": controlKey }, redirect: "error", signal: AbortSignal.timeout(25_000),
  });
  assert.equal(response.status, 200, path);
  return response.json();
}

async function poll(description, predicate) {
  const deadline = performance.now() + 12_000;
  do {
    if (await predicate()) return;
    await new Promise(resolve => setTimeout(resolve, 50));
  } while (performance.now() < deadline);
  assert.fail(description);
}

function waitResponse(path, method = "GET", timeout) {
  const pending = page.waitForResponse(response => new URL(response.url()).pathname === path &&
    response.request().method() === method, { timeout });
  pending.catch(() => {});
  return pending;
}

async function readResponse(response, expected) {
  assert.equal(response.status(), expected, new URL(response.url()).pathname);
  assert.match(response.headers()["cache-control"] ?? "", /(?:^|,)\s*no-store(?:,|$)/u);
  return response.json();
}

async function goToThread(id) {
  const pending = waitResponse(collection(id));
  await page.goto(fixture.origin + href("agent", id));
  const result = await readResponse(await pending, 200);
  assert.match(result.server_time, /Z$/u);
  return result;
}

async function refresh(id) {
  const pending = waitResponse(collection(id));
  await by("refresh").click();
  const result = await readResponse(await pending, 200);
  assert.match(result.server_time, /Z$/u);
  return result;
}

async function create(id, target, status = 201) {
  if (!await by("target").isVisible()) await by("open-create").click();
  await by("target").fill(target);
  await by("description").fill("起草受控重启");
  const pending = waitResponse(collection(id), "POST");
  await by("create").click();
  const response = await pending;
  assert.match(response.request().headers()["idempotency-key"] ?? "", keyPattern);
  assert.equal(response.request().postDataJSON().target_id, target);
  const result = await readResponse(response, status);
  if (status === 201) {
    assert.equal(result.state, "DRAFTED");
    await row(result.draft_id).waitFor();
  }
  return result;
}

async function openVerified(thread, draft) {
  const path = collection(thread) + "/" + draft.draft_id + "/preview";
  let response;
  for (let attempt = 0; attempt < 3; attempt++) {
    const pending = waitResponse(path, "GET", 3500);
    await by("preview", row(draft.draft_id)).click();
    try {
      response = await pending;
      await by("verified", by("drawer")).waitFor({ timeout: 3500 });
      break;
    } catch (error) {
      if (error.name !== "TimeoutError" || attempt === 2) throw error;
      // A concurrent authority event can discard an uncommitted, read-only
      // preview. Reopen the current Draft after the new projection arrives.
      response = null;
    }
  }
  assert.equal(response.status(), 200);
  const bytes = await response.body();
  const headers = response.headers();
  assert.equal(sum(bytes), draft.snapshot_sha256);
  assert.equal(headers["x-jarvis-snapshot-sha256"], draft.snapshot_sha256);
  const original = JSON.parse(bytes.toString("utf8"));
  assert.equal(sum(Buffer.from(original.proposal_base64, "base64")), draft.proposal_sha256);
  assert.equal(headers["x-jarvis-proposal-sha256"], draft.proposal_sha256);
  assert.equal(original.proposal_sha256, draft.proposal_sha256);
  assert.equal(original.parameters.force, false);
  assert.equal(original.target.device_id, fixture.device);
  const proof = headers["x-jarvis-preview-proof"];
  assert.ok(proof, "missing fixture proof");
  const drawer = by("drawer");
  await drawer.waitFor();
  await by("verified", drawer).waitFor();
  await drawer.getByText(draft.snapshot_sha256, { exact: true }).waitFor();
  await drawer.getByText(draft.proposal_sha256, { exact: true }).waitFor();
  assert.ok((await drawer.innerText()).includes(fixture.deviceName), "wrong target in the verified drawer");
  assert.equal(await drawer.locator("a[download]").count(), 0, "browser exposed the original download");
  await by("confirm-clock").waitFor();
  assert.equal(Date.parse(original.proposal_expires_at) - Date.parse(original.frozen_at), 7 * 60_000);
  assert.equal(Date.parse(original.expires_at) - Date.parse(original.frozen_at), 5 * 60_000);
  await assertNoProofPersistence();
  return original;
}

async function assertNoProofPersistence() {
  const surfaces = await page.evaluate(() => [location.href, document.documentElement.outerHTML,
    JSON.stringify({ ...localStorage }), JSON.stringify({ ...sessionStorage })]);
  assert.ok([...proofs].every(proof => surfaces.every(value => !value.includes(proof))),
    "preview proof escaped into URL, DOM, or persistent storage");
}

async function assertPreconfirm() {
  const { planner, ...effects } = await control("/ledgers");
  assert.deepEqual(effects, { jobs: 0, dispatches: 0, receipts: 0, legacy: 0 });
  return planner;
}

async function selectThread(id, title) {
  const pending = waitResponse(collection(id));
  await page.locator(".agent-thread-button").filter({ has: page.getByText(title, { exact: true }) }).click();
  await page.waitForURL(url => url.searchParams.get("id") === id);
  return readResponse(await pending, 200);
}

async function fillConfirmation() {
  await by("confirm-check").check();
  await by("confirm-reason").fill(reason);
  await poll("verified, explicit confirmation is enabled", () => by("confirm").isEnabled());
}

async function confirmBeforeRevocation(thread, draft, path) {
  const sent = () => confirmRequests.some(request => request.pathname === path);
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      await openVerified(thread, draft);
      await fillConfirmation();
      await by("confirm").click({ timeout: 3000 });
      await poll("confirmation starts a POST or its drawer clears", async () => sent() || !await by("drawer").isVisible());
    } catch (error) {
      if (sent()) return;
      if (error.name !== "TimeoutError" || await by("drawer").isVisible() || attempt === 2) throw error;
    }
    if (sent()) return;
    // A version event can clear an unsubmitted form. Reopen and verify the
    // current draft only while the previous gesture has produced no POST.
  }
  assert.fail("confirmation drawer cleared before any revocation test POST");
}

try {
  const identity = await login({ context, page, origin: fixture.origin, password, role: { ...roles.operator,
    requiredActions: ["agent.thread.write", "device.read", "device.reboot"],
    forbiddenActions: ["agent.action_draft.create", "governance.recovery.write"] },
    fixture: { users: { operator: fixture.operator } } }, href("agent", fixture.threadA));
  assert.equal(identity.role, "viewer", "the synthetic actor obtains authority through custom roles");
  assert.equal(await by("open-create").count(), 0);
  const forbidden = await context.request.get(fixture.origin + collection(fixture.threadA), {
    headers: { "Sec-Fetch-Site": "same-origin" }, maxRedirects: 0,
  });
  assert.equal((await readResponse(forbidden, 403)).error, "DRAFT_FORBIDDEN");
  await forbidden.dispose();

  await control("/open-pilot");
  await page.goto(fixture.origin + href("canary"));
  await page.getByRole("heading", { name: "Canary 评审", exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: "创建评审计划", exact: true }).count(), 0,
    "restricted Draft pilot broadened the legacy governance UI");
  await page.goto(fixture.origin + href("recovery"));
  await page.getByRole("heading", { name: "恢复事件中心", exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: "创建恢复提案", exact: true }).count(), 0,
    "the Draft pilot must not grant native Recovery writes");
  const archived = await goToThread(fixture.archived);
  assert.equal(archived.capabilities.read, true);
  assert.equal(archived.capabilities.create, false);
  assert.equal(await by("open-create").count(), 0, "archived thread showed a write entry");
  const opened = await goToThread(fixture.threadA);
  assert.equal(opened.capabilities.create, true);
  assert.equal(opened.capabilities.preview, true);
  assert.equal(opened.capabilities.confirm, false);
  await by("open-create").waitFor();
  assert.equal((await create(fixture.threadA, fixture.unready, 409)).error, "DEVICE_NOT_READY");
  await by("message").filter({ hasText: "DEVICE_NOT_READY" }).waitFor();
  assert.equal(await assertPreconfirm(), 0);
  const draft = await create(fixture.threadA, fixture.device);
  await selectThread(fixture.threadB, fixture.threadBName);
  await selectThread(fixture.threadA, fixture.threadAName);
  await openVerified(fixture.threadA, draft);
  await page.getByText("当前环境仅支持预览，交接未开启", { exact: true }).first().waitFor();
  assert.equal(await by("confirm").isDisabled(), true);
  assert.equal(confirmRequests.length, 0);
  assert.equal(await assertPreconfirm(), 1);

  // Go back through the existing SPA history entry while the drawer is open.
  let pending = waitResponse(collection(fixture.threadB));
  await page.goBack();
  await page.waitForURL(url => url.searchParams.get("id") === fixture.threadB);
  assert.equal((await readResponse(await pending, 200)).drafts.length, 0);
  await by("drawer").waitFor({ state: "hidden" });
  assert.equal(await row(draft.draft_id).count(), 0);
  pending = waitResponse(collection(fixture.threadA));
  await page.goForward();
  await readResponse(await pending, 200);
  assert.equal(await by("drawer").count(), 0, "switching back restored an old proof drawer");

  await control("/enable-handoff");
  assert.equal((await refresh(fixture.threadA)).capabilities.confirm, true);
  const confirmPath = collection(fixture.threadA) + "/" + draft.draft_id + "/confirm";
  const previewPath = collection(fixture.threadA) + "/" + draft.draft_id + "/preview";
  await control("/tamper-next-preview");
  const tampered = waitResponse(previewPath);
  await by("preview", row(draft.draft_id)).click();
  const tamperedResponse = await tampered;
  assert.equal(tamperedResponse.status(), 200);
  assert.equal(tamperedResponse.headers()["x-jarvis-snapshot-sha256"], draft.snapshot_sha256);
  assert.notEqual(sum(await tamperedResponse.body()), draft.snapshot_sha256, "tamper fixture returned the frozen bytes");
  await by("message").filter({ hasText: "原件、双摘要或来源无法核对" }).waitFor();
  assert.equal(await by("drawer").count(), 0, "tampered bytes opened the confirmation drawer");
  await openVerified(fixture.threadA, draft);
  assert.equal(await by("confirm").isDisabled(), true, "explicit confirmation was not required");
  assert.equal(await by("drawer").getByTestId("operation-mode").getAttribute("data-mode"), "direct");
  await fillConfirmation();
  assert.equal(await assertPreconfirm(), 1);
  assert.equal(confirmRequests.length, 0, "confirmation escaped before the explicit click");

  // Abort a real browser request before delivery. A fresh GET must say
  // DRAFTED and the only retry must reuse the key on another explicit click.
  await page.route(fixture.origin + confirmPath, route => route.abort("internetdisconnected"), { times: 1 });
  const disconnected = page.waitForEvent("requestfailed", request => new URL(request.url()).pathname === confirmPath);
  disconnected.catch(() => {});
  await by("confirm").click();
  await disconnected;
  const readback = waitResponse(collection(fixture.threadA) + "/" + draft.draft_id);
  await by("reconcile").click();
  const read = await readResponse(await readback, 200);
  assert.equal(read.state, "DRAFTED");
  assert.match(read.server_time, /Z$/u);
  assert.equal(confirmRequests.length, 1, "UI silently retried after a dropped connection");
  assert.match(confirmRequests[0].key ?? "", keyPattern);
  assert.equal(await assertPreconfirm(), 1);
  const retry = waitResponse(confirmPath, "POST");
  await by("confirm-retry").click();
  const receipt = await readResponse(await retry, 202);
  assert.equal(receipt.state, "DISPATCHED");
  assert.equal(receipt.draft_id, draft.draft_id);
  assert.equal(Date.parse(receipt.dispatch_expires_at) - Date.parse(receipt.queued_at), 120_000);
  assert.deepEqual(confirmRequests, Array.from({ length: 2 }, () => ({
    pathname: confirmPath, key: confirmRequests[0].key, reason, checked: true,
  })), "retry changed the reason, decision, or idempotency key");
  await by("claim-clock").waitFor();
  const claimClock = await by("claim-clock").innerText();
  assert.match(claimClock, /设备领取窗/u);
  assert.match(claimClock, /入队起最长 2 分钟/u);
  assert.match(claimClock, /T0\+7 分钟/u);
  assert.match(claimClock, /不承诺设备已收到/u);
  await assertNoProofPersistence();
  assert.deepEqual(await control("/ledgers"), { jobs: 1, dispatches: 1, receipts: 1, legacy: 0, planner: 1 });

  await control("/claim");
  const awaiting = (await refresh(fixture.threadA)).drafts.find(item => item.draft_id === draft.draft_id);
  assert.equal(awaiting.state, "UNKNOWN_NEEDS_RECONCILE");
  assert.equal(awaiting.dispatch_state, "SCHEDULED");
  assert.equal(awaiting.dispatch_expires_at, receipt.dispatch_expires_at);
  await poll("browser renders the authoritative unknown state", async () =>
    (await by("status", row(draft.draft_id)).innerText()).includes("UNKNOWN_NEEDS_RECONCILE"));
  assert.equal(await by("confirm").count(), 0);
  await control("/verify");
  const settled = (await refresh(fixture.threadA)).drafts.find(item => item.draft_id === draft.draft_id);
  assert.equal(settled.state, "SETTLED");
  assert.equal(settled.dispatch_state, "VERIFIED");
  assert.equal(settled.recovery_job_id, receipt.recovery_job_id);
  assert.equal(settled.command_id, receipt.command_id);
  await poll("browser renders the signed settled state", async () =>
    (await by("status", row(draft.draft_id)).innerText()).includes("SETTLED"));

  // A lightweight same-origin browser document shares the real Cookie
  // but has no live operation form to abort its requests on version change.
  const replay = await context.newPage();
  await replay.exposeBinding("recordDraftFixtureCSPViolation", () => { csp++; });
  await replay.addInitScript(() =>
    addEventListener("securitypolicyviolation", () => window.recordDraftFixtureCSPViolation()));
  await replay.goto(fixture.origin + whoami);
  await page.bringToFront();
  await selectThread(fixture.threadB, fixture.threadBName);
  const revokedDraft = await create(fixture.threadB, fixture.device);
  // Hold the real browser gesture until the DB revocation wins. The
  // version stream may clear the drawer and abort its fetch before delivery.
  const revokedPath = collection(fixture.threadB) + "/" + revokedDraft.draft_id + "/confirm";
  let recordDenial, rejectDenial, sessionRefresh;
  const denied = new Promise((resolve, reject) => { recordDenial = resolve; rejectDenial = reject; });
  denied.catch(() => {});
  await page.route(fixture.origin + revokedPath, async route => {
    try {
      sessionRefresh = waitResponse(whoami);
      await control("/withdraw-pilot");
      const headers = await route.request().allHeaders();
      assert.equal(headers.origin, fixture.origin);
      const response = await replay.evaluate(async ({ path, body, key }) => {
        const answer = await fetch(path, { method: "POST", mode: "same-origin", credentials: "same-origin", redirect: "error",
          headers: { "Content-Type": "application/json", "Idempotency-Key": key }, body });
        return { status: answer.status, cache: answer.headers.get("cache-control"), body: await answer.json() };
      }, { path: revokedPath, body: route.request().postData(), key: headers["idempotency-key"] });
      assert.equal(response.status, 404, response.body.error);
      assert.match(response.cache ?? "", /\bno-store\b/u);
      recordDenial(response.body);
      await route.fulfill({ status: response.status, headers: { "Cache-Control": response.cache },
        json: response.body }).catch(() => {});
    } catch (error) {
      rejectDenial(error);
      await route.abort().catch(() => {});
    }
  }, { times: 1 });
  await confirmBeforeRevocation(fixture.threadB, revokedDraft, revokedPath);
  assert.equal((await denied).error, "DRAFT_NOT_FOUND");
  const accessCheck = await replay.evaluate(async path => {
    const answer = await fetch(path, { mode: "same-origin", credentials: "same-origin", redirect: "error" });
    return { status: answer.status, body: await answer.json() };
  }, collection(fixture.threadB));
  assert.equal(accessCheck.status, 403);
  assert.equal(accessCheck.body.error, "DRAFT_FORBIDDEN");
  await replay.close();
  assert.equal((await sessionRefresh).status(), 200);
  await by("drawer").waitFor({ state: "hidden" });
  await poll("withdrawn pilot has no active controls", async () => !await by("open-create").isVisible());
  await assertNoProofPersistence();
  assert.equal(confirmRequests.length, 3);
  assert.deepEqual(await control("/ledgers"), { jobs: 1, dispatches: 1, receipts: 1, legacy: 0, planner: 2 });
  const leaks = consoleMessages.filter(value => [...proofs].some(proof => value.includes(proof))).length;
  assert.equal(external, 0, "browser attempted out-of-origin HTTP");
  assert.equal(csp, 0, "browser reported a content-security-policy violation");
  assert.equal(leaks, 0, "browser console or page exception leaked a preview proof");
  console.log("JARVIS_DRAFT_3C_CHROME external_requests=0 csp_violations=0 preview_proof_console_leaks=0 preconfirm_domain_writes=0 pilot_open_withdraw=1 unreadiness=1 preview_only=1 raw_dual_sha=1 tampered_preview_denied=1 thread_switch=1 denied_writes=1 same_key_retry=1 jarvis_direct=1 queued_window=1 mtls_claim=1 signed_settled=1");
} finally {
  await context.close();
  await browser.close();
}
