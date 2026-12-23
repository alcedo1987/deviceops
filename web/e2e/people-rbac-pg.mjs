import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const origin = process.env.DEVICEOPS_W3B_CHROME_ORIGIN;
assert.match(origin ?? "", /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/);
const { DEVICEOPS_W3B_CHROME_PASSWORD: password, DEVICEOPS_W3B_CHROME_ADMIN: admin,
  DEVICEOPS_W3B_CHROME_PEER: peer, DEVICEOPS_W3B_CHROME_MEMBER: member,
  DEVICEOPS_W3B_CHROME_MEMBER_NAME: memberName } = process.env;
assert.ok(password && admin === "admin" && [peer, memberName].every(value => /^fixture-w3b-chrome-[a-z]+$/.test(value ?? "")));
assert.equal(member, memberName + "-中文 空格/% ");
const memberPath = "/members/~" + Buffer.from(member, "utf8").toString("base64url");
const moleOnly = process.env.DEVICEOPS_W3B_CHROME_MOLE_ONLY === "1";
const moduleRoot = process.env.DEVICEOPS_RBAC_NODE_MODULES;
const require = createRequire(moduleRoot ? resolve(moduleRoot, "../package.json") : import.meta.url);
const { chromium } = require("playwright-core");
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
    "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
const roles = "/dashboard/recovery-preview?view=people&tab=roles";
const members = "/dashboard/recovery-preview?view=people&tab=members";
const devices = "/dashboard/recovery-preview?view=devices";
const api = "/api/v1/ops/rbac";
const whoami = "/api/v1/ops/auth/whoami";
const legacyUsers = "/api/v1/ops/catalog/users";
const roleName = "浏览器合成审查角色";
const orgName = "浏览器合成人员部门";
const unrelated = [], errors = [];
const control = (page, name) => page.getByRole("button", { name, exact: true });
const heading = (page, name) => page.getByRole("heading", { name, exact: true });
const observe = (page, path, method = "GET") => page.waitForResponse(response =>
  new URL(response.url()).pathname === path && response.request().method() === method);

async function newPage() {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, serviceWorkers: "block" });
  // No API responses are intercepted or replaced. The route filter only
  // blocks requests leaving this httptest loopback origin.
  await context.route("**/*", route => {
    const url = new URL(route.request().url());
    if (url.origin === origin) return route.continue();
    unrelated.push(url.origin);
    return route.abort();
  });
  const page = await context.newPage();
  page.setDefaultTimeout(9000);
  page.on("pageerror", error => errors.push(error.message));
  return page;
}

async function login(page, actor, destination) {
  await page.goto(origin + "/login?redirect=" + encodeURIComponent(destination));
  await page.locator('input[name="username"]').fill(actor);
  await page.locator('input[name="password"]').fill(password);
  const identityResponse = observe(page, whoami);
  await control(page, "登录").click();
  const response = await identityResponse;
  assert.equal(response.status(), 200);
  assert.equal(response.headers()["cache-control"], "no-store");
  const identity = await response.json();
  assert.equal(identity.username, actor);
  assert.equal(identity.rbac_management_enabled, !moleOnly);
  assert.ok(identity.actions.includes("mole.read"));
  if (!moleOnly) {
    for (const action of ["membership.manage", "org.read", "rbac.audit.read", "role.manage"]) {
      assert.ok(identity.actions.includes(action), action);
    }
  }
  assert.match(identity.authz_version, /^[1-9]\d*$/);
  assert.match(identity.capabilities_sha256, /^[0-9a-f]{64}$/);
  return identity;
}

async function createRole(page) {
  await control(page, "新建角色").click();
  const dialog = page.getByRole("dialog", { name: "新建角色" });
  await dialog.getByLabel("角色名称").fill(roleName);
  await dialog.getByRole("checkbox", { name: /^device\.read(?:\s|$)/u }).check();
  assert.ok(await dialog.getByRole("checkbox", { name: "agent.action_draft.approve", exact: true }).isDisabled());
  const reply = observe(page, api + "/roles", "POST");
  await control(dialog, "保存").click();
  const result = await reply;
  assert.equal(result.status(), 201);
  assert.equal((await result.json()).result, "ok");
  await dialog.waitFor({ state: "hidden" });
  await heading(page, roleName).waitFor();
}

async function scopedMembership(page) {
  await page.goto(origin + members);
  await control(page, "新建部门").click();
  const create = page.getByRole("dialog", { name: "新建部门" });
  await create.getByLabel("部门名称").fill(orgName);
  const created = observe(page, api + "/org-units", "POST");
  await control(create, "保存").click();
  const response = await created;
  assert.equal(response.status(), 201);
  const { subject_ref: dept } = await response.json();
  assert.match(dept, /^[0-9a-f-]{36}$/);
  await create.waitFor({ state: "hidden" });

  const memberRow = page.getByRole("row").filter({ hasText: memberName });
  await control(memberRow, "调整部门").click();
  const assign = page.getByRole("dialog", { name: "调整所属部门" });
  await control(assign, orgName).click();
  const assigned = observe(page, api + memberPath, "PUT");
  await control(assign, "保存").click();
  const assignedResponse = await assigned;
  assert.equal(assignedResponse.status(), 200);
  assert.equal((await assignedResponse.json()).subject_ref, member);
  await assign.waitFor({ state: "hidden" });

  const scoped = observe(page, api + "/org-units/" + dept + "/members");
  await control(page, orgName).click();
  const fetched = await scoped;
  assert.equal(fetched.status(), 200);
  const scopedData = await fetched.json();
  assert.equal(scopedData.total, 1);
  assert.deepEqual(scopedData.items.map(item => [item.user_id, item.username]), [[member, memberName]]);
  await page.getByText("1 位成员", { exact: true }).waitFor();
  assert.equal(await page.getByRole("row").filter({ hasText: peer }).count(), 0);

  const bindings = observe(page, api + memberPath + "/bindings");
  await control(memberRow, "角色与范围").click();
  const bindingResponse = await bindings;
  assert.equal(bindingResponse.status(), 200);
  const assignedBindings = await bindingResponse.json();
  assert.deepEqual(assignedBindings.items, [], "department membership must not implicitly grant device roles");
}

async function verifyMoleOnlyPeople(primary) {
  const peopleRequests = [];
  primary.on("request", request => {
    if (new URL(request.url()).pathname.startsWith(api + "/")) peopleRequests.push(request.method());
  });
  await login(primary, admin, devices);
  await heading(primary, "设备管理").waitFor();
  assert.equal(await primary.getByRole("link", { name: "人员组织与权限", exact: true }).count(), 0);
  const denied = await primary.context().request.get(origin + members, { maxRedirects: 0 });
  assert.equal(denied.status(), 403);
  const accounts = await primary.evaluate(async path => {
    const response = await fetch(path, { credentials: "same-origin", cache: "no-store", redirect: "error" });
    return { status: response.status, cache: response.headers.get("cache-control"), body: await response.json() };
  }, legacyUsers);
  assert.equal(accounts.status, 200);
  assert.equal(accounts.cache, "no-store");
  assert.ok(accounts.body.users.some(row => row.username === memberName));
  assert.deepEqual(peopleRequests, []);
  assert.deepEqual(unrelated, []);
  assert.deepEqual(errors, []);
  console.log(JSON.stringify({ result: "PASS", actualWhoami: true, moleInventory: true, disabledPeoplePage: true,
    accountsAPIStatus: accounts.status, rbacRequests: peopleRequests.length, external: unrelated.length }));
}

async function verifyLivePeople(primary) {
  const initial = await login(primary, admin, roles);
  await createRole(primary);
  await scopedMembership(primary);
  await primary.goto(origin + roles);
  await control(primary, "新建角色").click();
  const stale = primary.getByRole("dialog", { name: "新建角色" });
  await stale.getByLabel("角色名称").fill("未提交的合成草稿");

  const secondary = await newPage();
  const secondIdentity = await login(secondary, admin, roles);
  const setEmergency = async (enabled, version) => secondary.evaluate(async ({ enabled, version }) => (await fetch(
    "/api/v1/ops/rbac/emergency-read-only", {
      method: "PUT", credentials: "same-origin", redirect: "error", cache: "no-store",
      headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify({ enabled, expected_authz_version: version }),
    })).status, { enabled, version });
  assert.equal(await setEmergency(true, secondIdentity.authz_version), 200);

  const change = observe(primary, whoami);
  await primary.bringToFront();
  await primary.evaluate(() => dispatchEvent(new Event("focus")));
  const fresh = await change;
  assert.equal(fresh.status(), 200);
  const downgraded = await fresh.json();
  assert.equal(downgraded.emergency_read_only, true);
  assert.ok(BigInt(downgraded.authz_version) > BigInt(initial.authz_version));
  assert.notEqual(downgraded.capabilities_sha256, initial.capabilities_sha256);
  await stale.waitFor({ state: "hidden" });
  const createButton = control(primary, "新建角色");
  assert.ok(!await createButton.isVisible() || !await createButton.isEnabled());
  const denied = await primary.evaluate(async version => {
    const response = await fetch("/api/v1/ops/rbac/roles", {
      method: "POST", credentials: "same-origin", redirect: "error", cache: "no-store",
      headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify({ name: "被拒绝的合成写入", actions: ["device.read"], expected_authz_version: version }),
    });
    return [response.status, (await response.json()).error];
  }, downgraded.authz_version);
  assert.deepEqual(denied, [503, "RBAC_EMERGENCY_READ_ONLY"]);
  assert.equal(await setEmergency(false, downgraded.authz_version), 200);
  assert.deepEqual(unrelated, []);
  assert.deepEqual(errors, []);
  console.log(JSON.stringify({ result: "PASS", actualWhoami: true, roleCreated: true, scopedMemberCount: 1,
    encodedMemberRoute: true, explicitBindingsOnly: true,
    authorityRefreshUnmountedDraft: true, forbiddenWriteStatus: denied[0], external: unrelated.length }));
}

try {
  const primary = await newPage();
  if (moleOnly) await verifyMoleOnlyPeople(primary);
  else await verifyLivePeople(primary);
} finally {
  await browser.close();
}
