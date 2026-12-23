import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const fixture = JSON.parse(process.env.DEVICEOPS_STEP5B_FIXTURE ?? "null");
const password = process.env.DEVICEOPS_STEP5B_CHROME_PASSWORD;
assert.ok(fixture && password);
assert.notEqual(fixture.makerOrigin, fixture.reviewerOrigin);
for (const origin of [fixture.makerOrigin, fixture.reviewerOrigin]) {
  assert.match(origin, /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/u);
}
const requests = "/api/v1/ops/operation-requests";
const preview = "/dashboard/recovery-preview?view=profile";
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH,
  headless: true,
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync",
    "--no-first-run", "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
let externalRequests = 0;
let cspViolations = 0;

async function login(origin, username) {
  const ctx = await browser.newContext({ serviceWorkers: "block" });
  await ctx.route("**/*", route => {
    if (new URL(route.request().url()).origin === origin) return route.continue();
    externalRequests++;
    return route.abort();
  });
  const page = await ctx.newPage();
  await page.exposeFunction("recordCSP", () => { cspViolations++; });
  await page.addInitScript(() => document.addEventListener("securitypolicyviolation", () => window.recordCSP()));
  await page.goto(origin + "/login?redirect=" + encodeURIComponent(preview));
  await page.locator('input[name="username"]').fill(username);
  await page.locator('input[name="password"]').fill(password);
  await page.locator('button[type="submit"]').click();
  await page.waitForURL(url => url.pathname !== "/login");
  assert.equal(new URL(page.url()).origin, origin);
  return page;
}

async function api(page, url, expected, body, method) {
  const out = await page.evaluate(async ({ url, body, method }) => {
    const request = { method: method || (body === undefined ? "GET" : "POST"), credentials: "same-origin" };
    if (body !== undefined) {
      request.headers = { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() };
      request.body = JSON.stringify(body);
    }
    const response = await fetch(url, request);
    return { status: response.status, cache: response.headers.get("cache-control"), body: await response.json() };
  }, { url, body, method });
  assert.equal(out.status, expected, JSON.stringify(out.body));
  assert.equal(out.cache, "no-store");
  return out.body;
}

try {
  const maker = await login(fixture.makerOrigin, "5b-maker");
  const checker = await login(fixture.reviewerOrigin, "5b-checker");
  const admin = await login(fixture.makerOrigin, "admin");
  const policyPath = "/api/v1/ops/operation-review/policy";
  const original = await api(admin, policyPath, 200);
  const rebootPolicy = structuredClone(original.defaults);
  rebootPolicy.find(d => d.kind === "reboot").mode = "dual_review";
  await api(admin, policyPath, 200, {
    expected_policy_version: original.policy_version, expected_authz_version: original.authz_version,
    reason: "synthetic policy for browser", defaults: rebootPolicy, rules: [], protection_sets: [],
  }, "PUT");
  const native = await api(maker, "/api/v1/ops/devices/" + fixture.device + "/reboot", 202, {});
  assert.equal(native.state, "awaiting_review");
  const work = requests + "/" + native.request_id;
  const review = await api(checker, work, 200);
  assert.equal(review.request_id, native.request_id);
  assert.deepEqual(review.allowed_actions, ["approve", "reject"]);
  assert.deepEqual((await api(checker, work + "/targets", 200)).device_ids, [fixture.device]);
  const decision = { decision: "approve", expected_revision: review.revision,
    snapshot_sha256: review.snapshot_sha256, reason: "synthetic cross-instance review" };
  const forbidden = await api(maker, work + "/decision", 403, { ...decision, expected_revision: "999" });
  assert.equal(forbidden.code ?? forbidden.error?.code ?? forbidden.error, "OPERATION_SELF_APPROVAL_FORBIDDEN");
  const queued = await api(checker, work + "/decision", 202, decision);
  assert.equal(queued.request_id, native.request_id);
  assert.equal(queued.state, "queued");
  assert.equal(externalRequests, 0);
  assert.equal(cspViolations, 0);
  console.log("OPERATION_REVIEW_STEP5B_CHROME_PASS external_requests=0 csp_violations=0 native_to_unified=1 cross_instance=1 self_approval_403=1");
} finally {
  await browser.close();
}
