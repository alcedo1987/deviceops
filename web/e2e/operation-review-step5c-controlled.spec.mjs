import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const fixture = JSON.parse(process.env.DEVICEOPS_STEP5C_CONTROLLED_FIXTURE ?? "null");
const password = process.env.DEVICEOPS_STEP5C_CHROME_PASSWORD;
assert.ok(fixture && password);
assert.notEqual(fixture.makerOrigin, fixture.reviewerOrigin);
for (const origin of [fixture.makerOrigin, fixture.reviewerOrigin]) {
  assert.match(origin, /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/u);
}

const ops = "/api/v1/ops";
const policyPath = ops + "/operation-review/policy";
const requests = ops + "/operation-requests";
const dashboard = "/dashboard/recovery-preview?";
const approval = id => dashboard + "view=operations&tab=approvals&id=" + id;
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH, headless: true,
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
    "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
let externalRequests = 0;
let cspViolations = 0;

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

async function submit(page, path, expected, click) {
  const pending = page.waitForResponse(r => new URL(r.url()).pathname === path && r.request().method() === "POST");
  await click();
  const response = await pending;
  assert.equal(response.status(), expected, await response.text());
  assert.match(response.headers()["cache-control"], /\bno-store\b/);
  return response.json();
}

async function publishMode(admin, mode) {
  const result = await admin.evaluate(async ({ policyPath, mode }) => {
    const base = await (await fetch(policyPath)).json();
    const current = base.defaults.map(row => row.kind === "reboot" ? { ...row, mode } : row);
    const response = await fetch(policyPath, { method: "PUT", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify({ expected_policy_version: base.policy_version, expected_authz_version: base.authz_version,
        reason: "Synthetic Chrome controlled reboot policy", defaults: current, rules: base.rules ?? [], protection_sets: base.protection_sets ?? [] }),
    });
    return { status: response.status, body: await response.json() };
  }, { policyPath, mode });
  assert.equal(result.status, 200, JSON.stringify(result.body));
}

async function prepare(maker, scenario) {
  await maker.goto(fixture.makerOrigin + dashboard + "view=agent&id=" + scenario.thread);
  await maker.getByTestId("draft-open-create").click();
  await maker.getByTestId("draft-target").fill(scenario.device);
  await maker.getByTestId("draft-description").fill("起草受控重启");
  const source = ops + "/jarvis/agent/threads/" + scenario.thread + "/action-drafts";
  const draft = await submit(maker, source, 201, () => maker.getByTestId("draft-create").click());
  await maker.getByTestId("draft-row").filter({ hasText: scenario.device }).getByTestId("draft-preview").click();
  const drawer = maker.getByTestId("draft-drawer");
  await drawer.getByTestId("draft-verified").waitFor();
  assert.equal(await drawer.getByTestId("operation-mode").getAttribute("data-mode"), scenario.mode);
  await drawer.getByTestId("draft-confirm-check").check();
  await drawer.getByTestId("draft-confirm-reason").fill("Synthetic approved controlled reboot");
  const receipt = await submit(maker, source + "/" + draft.draft_id + "/confirm", 202,
    () => drawer.getByTestId("draft-confirm").click());
  assert.match(receipt.request_id, /^[0-9a-f-]{36}$/u);
  return receipt;
}

try {
  const maker = await login(fixture.makerOrigin, "5c-draft-maker");
  const checker = await login(fixture.reviewerOrigin, "5c-draft-checker");
  const admin = await login(fixture.makerOrigin, "admin");
  for (const scenario of fixture.cases) {
    await publishMode(admin, scenario.mode);
    const out = await prepare(maker, scenario);
    const dual = scenario.mode === "dual_review";
    assert.equal(out.state, dual ? "AWAITING_APPROVAL" : "AWAITING_CONFIRMATION");
    const page = dual ? checker : maker;
    await page.goto((dual ? fixture.reviewerOrigin : fixture.makerOrigin) + approval(out.request_id));
    const drawer = page.getByTestId("operation-approval-drawer");
    await drawer.getByTestId("operation-approval-reason").fill("Synthetic decision for verified controlled reboot");
    const action = dual ? "approve" : "confirm";
    const endpoint = dual ? "decision" : "confirm";
    const result = await submit(page, requests + "/" + out.request_id + "/" + endpoint, 202,
      () => drawer.getByTestId("operation-approval-" + action).click());
    assert.equal(result.state, "queued");
  }
  assert.equal(externalRequests, 0);
  assert.equal(cspViolations, 0);
  console.log("OPERATION_REVIEW_STEP5C_CONTROLLED_CHROME_PASS jarvis_self_confirm=1 jarvis_dual_review=1 external_requests=0 csp_violations=0");
} finally {
  await browser.close();
}
