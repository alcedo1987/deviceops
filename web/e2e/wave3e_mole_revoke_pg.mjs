import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const origin = process.env.DEVICEOPS_WAVE3E_BROWSER_ORIGIN;
const id = process.env.DEVICEOPS_WAVE3E_BROWSER_DEVICE;
const cookieName = process.env.DEVICEOPS_WAVE3E_BROWSER_COOKIE_NAME;
const token = readFileSync(0, "utf8");
const projectID = process.env.DEVICEOPS_WAVE3E_BROWSER_PROJECT;
const eastNode = process.env.DEVICEOPS_WAVE3E_BROWSER_EAST_NODE;
const otherNode = process.env.DEVICEOPS_WAVE3E_BROWSER_OTHER_NODE;
assert.match(origin ?? "", /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/);
assert.match(id ?? "", /^wave3e-mole-[a-z]+$/);
if (!/^[0-9a-f]{64}$/.test(token)) throw new Error("Invalid synthetic browser credential");
assert.match(cookieName ?? "", /^[a-z_0-9]+$/);
assert.match(projectID ?? "", /^wave3e-mole-[a-z]+$/);
for (const node of [eastNode, otherNode]) assert.match(node ?? "", /^[a-f0-9]{64}$/);
const nodeScope = node_id => ({ project_id: projectID, node_id, descendants: false });
const modules = process.env.DEVICEOPS_RBAC_NODE_MODULES;
const require = createRequire(modules ? resolve(modules, "../package.json") : import.meta.url);
const { chromium } = require("playwright-core");
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
    "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
const external = [], errors = [];
const whoami = "/api/v1/ops/auth/whoami";
const mole = "/api/v1/ops/devices/" + id + "/mole";

try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, serviceWorkers: "block" });
  await context.addCookies([{ url: origin, name: cookieName, value: token, httpOnly: true, sameSite: "Strict" }]);
  await context.route("**/*", route => {
    if (new URL(route.request().url()).origin === origin) return route.continue();
    external.push(new URL(route.request().url()).origin);
    return route.abort();
  });
  const page = await context.newPage();
  page.setDefaultTimeout(9000);
  page.on("pageerror", error => errors.push(error.message));
  const observe = path => page.waitForResponse(response => new URL(response.url()).pathname === path);
  const firstAuthority = observe(whoami);
  const firstTelemetry = observe(mole);
  await page.goto(origin + "/dashboard/recovery-preview?view=devices&tab=running&device_id=" + id);
  const start = await firstAuthority;
  assert.equal(start.status(), 200);
  const oldIdentity = await start.json();
  assert.ok(oldIdentity.actions.includes("mole.read"));
  assert.equal(oldIdentity.scopes["mole.read"].global, false);
  assert.deepEqual(oldIdentity.scopes["mole.read"].nodes, [eastNode, otherNode].sort().map(nodeScope));
  const sample = await firstTelemetry;
  assert.equal(sample.status(), 200);
  assert.equal((await sample.json()).health.score, 77);
  const score = page.getByRole("img", { name: "综合健康度 77 分", exact: true });
  await score.waitFor();

  const failed = page.waitForEvent("requestfailed", { predicate: req => new URL(req.url()).pathname === mole });
  await page.getByRole("button", { name: "刷新运行状态", exact: true }).click();
  const commit = await page.request.post(origin + "/__wave3e/revoke-fixture-scope", { timeout: 10_000 });
  assert.equal(commit.status(), 204);
  const refreshed = observe(whoami);
  await page.evaluate(() => dispatchEvent(new Event("focus")));
  const response = await refreshed;
  assert.equal(response.status(), 200);
  const currentIdentity = await response.json();
  assert.ok(BigInt(currentIdentity.authz_version) > BigInt(oldIdentity.authz_version));
  assert.ok(currentIdentity.actions.includes("mole.read"));
  assert.equal(currentIdentity.scopes["mole.read"].global, false);
  assert.deepEqual(currentIdentity.scopes["mole.read"].nodes, [nodeScope(otherNode)]);
  await failed;
  await page.getByText("设备不可见或已不存在。", { exact: true }).waitFor();
  assert.equal(await score.count(), 0);
  assert.equal(await page.getByText("MoleFixturePrivateProcessAlias", { exact: true }).count(), 0);
  assert.deepEqual(external, []);
  assert.deepEqual(errors, []);
  console.log("WAVE3E_MOLE_BROWSER_SCOPE_REVOCATION_PASS actual_pg=true pending_http_aborted=true stale_score_visible=false external=0");
} finally {
  await browser.close();
}
