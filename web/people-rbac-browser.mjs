import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const moduleRoot = process.env.DEVICEOPS_RBAC_NODE_MODULES;
const require = createRequire(moduleRoot ? resolve(moduleRoot, "../package.json") : import.meta.url);
const { chromium } = require("playwright-core");
const chrome = process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const origin = "http://127.0.0.1:44777"; // Fully intercepted by Playwright, no listener.
const view = "/dashboard/recovery-preview";
const api = "/api/v1/ops/rbac";
const whoami = "/api/v1/ops/auth/whoami";
const legacyUsers = "/api/v1/ops/catalog/users";
const artifacts = new URL("./dist/recovery_preview/", import.meta.url);
const [html, js, css] = await Promise.all(["index.html", "app.js", "app.css"].map(name => readFile(new URL(name, artifacts), "utf8")));
const boot = html.replace("</head>", '<meta name="deviceops-unified" content="1"><meta name="deviceops-global" content="1">' +
  '<meta name="deviceops-admin" content="1"><meta name="deviceops-management" content="1"></head>');
const department = "10000000-0000-4000-8000-000000000001";
const otherDepartment = "10000000-0000-4000-8000-000000000002";
const createdDepartment = "10000000-0000-4000-8000-000000000003";
const builtin = "20000000-0000-4000-8000-000000000001";
const custom = "20000000-0000-4000-8000-000000000002";
const copy = "20000000-0000-4000-8000-000000000003";
const binding = "30000000-0000-4000-8000-000000000001";
const deviceNode = "a".repeat(64);
const deviceProject = "fixture-devices";
const member = "fixture-member";
const initialVersion = "9007199254740993";
const scopedVersion = "9007199254740994";
const full = ["membership.manage", "org.read", "rbac.audit.read", "role.manage"];
const legacy = { user_id: "fixture-admin", username: "合成管理员", role: "admin", scope_mode: "global", label_grants: [] };
const actionCatalogue = [
  { action: "device.read", resource_kind: "device", custom_assignable: true },
  { action: "role.manage", resource_kind: "global", custom_assignable: false },
];
const builtInRole = { id: builtin, name: "系统管理员", builtin_key: "admin", revision: "1",
  actions: ["device.read", "role.manage"], binding_count: 1 };
const customRole = { id: custom, name: "合成值守角色", builtin_key: "", revision: "1", actions: ["device.read"], binding_count: 0 };
const departmentRow = (id, name) => ({ id, name, parent_id: "", revision: "1", has_children: false, member_count: 0 });

const browser = await chromium.launch({
  executablePath: chrome,
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
    "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});

async function run(width) {
  const context = await browser.newContext({ viewport: { width, height: 900 }, serviceWorkers: "block" });
  const unexpected = [], outside = [], failures = [], writes = [], seenReads = [];
  let feature = true, mole = false, marker = true, authority = initialVersion, capabilities = full;
  let organizations = [departmentRow(department, "合成研发部门"), departmentRow(otherDepartment, "合成值守部门")];
  let people = [
    { user_id: member, username: "合成助手", org_unit_id: "", role: "operator", scope_mode: "restricted", disabled: false },
    { user_id: "fixture-unrelated", username: "合成其他人员", org_unit_id: otherDepartment, role: "viewer", scope_mode: "restricted", disabled: false },
  ];
  const roles = [builtInRole, customRole];
  let defaults = [], bindings = [], flakyCreate = true, releaseRead, staleRequest;
  const json = (route, value, status = 200) => route.fulfill({ status, json: value, headers: { "Cache-Control": "no-store" } });
  function paged(url, data, field = "items") {
    const page = Number(url.searchParams.get("page") || "1");
    const size = Number(url.searchParams.get("page_size") || "20");
    return { [field]: data.slice((page - 1) * size, page * size), total: data.length, page, page_size: size };
  }
  function output(route, url, rows) { return json(route, paged(url, rows)); }

  await context.route("**/*", async route => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    if (url.origin !== origin) { outside.push(url.origin); return route.abort(); }
    if (req.method() === "GET") {
      seenReads.push(path);
      if (path === view) return route.fulfill({ contentType: "text/html; charset=utf-8", body: boot });
      if (path === view + "/app.js") return route.fulfill({ contentType: "text/javascript; charset=utf-8", body: js });
      if (path === view + "/app.css") return route.fulfill({ contentType: "text/css; charset=utf-8", body: css });
      if (path === whoami) return json(route, feature || mole ? { ...legacy, authz_version: authority,
        capabilities: [...(feature ? capabilities : []), ...(mole ? ["mole.read"] : [])].sort(),
        capabilities_sha256: (authority === initialVersion ? "b" : "c").repeat(64),
        ...(marker ? { rbac_management_enabled: feature } : {}) } : legacy);
      if (path === legacyUsers) return route.fulfill({
        json: { users: [{ username: "合成旧账号", role: "viewer", scope_mode: "restricted", label_grants: [] }], total: 1 },
        headers: { "Cache-Control": "no-store", "X-DeviceOps-Management-Write": "1" },
      });
      if (path === api + "/org-units") return output(route, url,
        organizations.filter(unit => unit.parent_id === (url.searchParams.get("parent_id") || "")));
      if (path === api + "/members" || path === api + "/org-units/" + department + "/members") {
        const query = url.searchParams.get("q") ?? "";
        if (query === "hold-fixture") {
          staleRequest = req.url();
          await new Promise(resolveRead => { releaseRead = resolveRead; });
          return output(route, url, [{ ...people[0], username: "旧授权缓存不应出现" }]).catch(() => {});
        }
        const rows = path.endsWith(department + "/members") ?
          people.filter(person => person.org_unit_id === department) : people;
        return output(route, url, rows.filter(person => !query || person.username.includes(query)));
      }
      if (path === api + "/roles") return output(route, url, roles);
      if (path.startsWith(api + "/roles/")) {
        const role = roles.find(item => path.endsWith(item.id));
        return json(route, role ?? {}, role ? 200 : 404);
      }
      if (path === api + "/actions") return output(route, url, actionCatalogue);
      if (path === api + "/org-units/" + department + "/defaults") return output(route, url, defaults);
      if (path === api + "/members/" + member + "/bindings") return output(route, url, bindings);
      if (path === api + "/audit") return output(route, url, [{ id: "1", occurred_at: "2026-11-29T00:00:00Z",
        actor_user_id: legacy.user_id, operation: "rbac.org.create", subject_ref: createdDepartment,
        request_id: "40000000-0000-4000-8000-000000000001", policy_version: authority,
        before_state: null, after_state: null }]);
      if (path === "/api/v1/ops/catalog/organization-tree") {
        return json(route, { ...paged(url, [{ id: deviceNode, parent_id: null, project_id: deviceProject,
          name: "合成设备组织", kind: "project", dimensions: ["region"], path: [], device_count: 2,
          has_children: false, policy_bindable: true, selectable: true }], "nodes"), ancestors: [] });
      }
    } else {
      const method = req.method();
      const headers = await req.allHeaders();
      const key = headers["idempotency-key"];
      assert.match(key || "", /^[0-9a-f-]{36}$/);
      assert.equal(new URL(req.frame().url()).origin, origin);
      const body = req.postDataJSON();
      assert.equal(body.expected_authz_version, authority);
      writes.push({ path, method, key, body });
      const receipt = (id, status = 200) => json(route, { subject_ref: id, authz_version: authority, result: "ok" }, status);
      if (path === api + "/org-units" && method === "POST") {
        if (flakyCreate) { flakyCreate = false; return json(route, {}, 503); }
        assert.deepEqual(body, { name: "合成新部门", parent_id: "", expected_authz_version: authority });
        organizations.push(departmentRow(createdDepartment, body.name));
        return receipt(createdDepartment, 201);
      }
      if (path === api + "/members/" + member && method === "PUT") {
        assert.deepEqual(body, { org_unit_id: department, expected_org_unit_id: "", expected_authz_version: authority });
        people = people.map(row => row.user_id === member ? { ...row, org_unit_id: department } : row);
        return receipt(member);
      }
      if (path === api + "/roles" && method === "POST") {
        assert.deepEqual(body, { name: "系统管理员（副本）", actions: ["device.read"], expected_authz_version: authority });
        roles.push({ ...customRole, id: copy, name: body.name });
        return receipt(copy, 201);
      }
      if (path === api + "/org-units/" + department + "/defaults" && method === "PUT") {
        assert.deepEqual(body, { expected_revision: "1", expected_authz_version: authority,
          defaults: [{ role_id: custom, project_id: deviceProject, node_id: deviceNode, descendants: true }] });
        defaults = body.defaults;
        return receipt(department);
      }
      if (path === api + "/members/" + member + "/bindings" && method === "POST") {
        assert.deepEqual(body, { expected_authz_version: authority, role_id: custom, project_id: deviceProject,
          node_id: deviceNode, descendants: false, selector: "device_node" });
        bindings.push({ id: binding, user_id: member, ...defaults[0], descendants: false, selector: "device_node" });
        return receipt(binding, 201);
      }
    }
    unexpected.push(req.method() + " " + path);
    return json(route, {}, 404);
  });

  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  page.on("requestfailed", req => failures.push(req.url()));
  page.setDefaultTimeout(6000);
  const go = name => page.goto(origin + view + "?view=people&tab=" + name);
  const button = (name, root = page) => root.getByRole("button", { name, exact: true });
  const dialog = name => page.getByRole("dialog", { name });
  const exactText = text => page.getByText(text, { exact: true });
  const noOverflow = async () => assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);

  try {
    await go("members");
    await exactText("合成助手").waitFor();
    await button("新建部门").click();
    const create = dialog("新建部门");
    await create.getByLabel("部门名称").fill("合成新部门");
    await button("保存", create).click();
    await create.getByText("人员权限服务暂不可用。").waitFor();
    await button("保存", create).click();
    await create.waitFor({ state: "hidden" });
    await button("合成新部门").waitFor();
    assert.equal(writes[0].key, writes[1].key);
    assert.deepEqual(writes[0].body, writes[1].body);
    await noOverflow();

    const initialRow = page.getByRole("row").filter({ hasText: "合成助手" });
    await button("调整部门", initialRow).click();
    const move = dialog("调整所属部门");
    await button("合成研发部门", move).click();
    await button("保存", move).click();
    await move.waitFor({ state: "hidden" });
    await button("合成研发部门").click();
    await exactText("合成助手").waitFor();
    assert.equal(await exactText("合成其他人员").count(), 0);
    await exactText("权限变更审计").click();
    await exactText("rbac.org.create").waitFor();

    await go("roles");
    await button("系统管理员").click();
    await button("复制角色").click();
    const roleCopy = dialog("复制角色");
    const roleManage = roleCopy.getByRole("checkbox", { name: /role.manage/ });
    assert.ok(await roleManage.isDisabled());
    assert.ok(!await roleManage.isChecked());
    await button("保存", roleCopy).click();
    await roleCopy.waitFor({ state: "hidden" });
    await page.getByRole("heading", { name: "系统管理员（副本）", exact: true }).waitFor();
    await noOverflow();

    await go("policies");
    await button("合成研发部门").click();
    await button("编辑默认建议").click();
    const suggestion = dialog("编辑部门默认建议");
    await suggestion.getByLabel("建议角色").selectOption(custom);
    await button("合成设备组织", suggestion).click();
    await suggestion.getByText("包含后代设备组织").click();
    await button("加入建议", suggestion).click();
    await button("保存默认建议", suggestion).click();
    await suggestion.waitFor({ state: "hidden" });
    assert.equal(bindings.length, 0);
    await exactText("默认建议已保存。成员实际权限未改变。").waitFor();
    await noOverflow();

    await go("members");
    await button("角色与范围", page.getByRole("row").filter({ hasText: "合成助手" })).click();
    const parent = dialog("角色与设备范围");
    await button("添加设备权限授予", parent).click();
    const grant = dialog("添加设备权限授予");
    await grant.getByLabel("自定义角色").selectOption(custom);
    await button("合成设备组织", grant).click();
    assert.ok(await button("确认授予", grant).isDisabled());
    await grant.getByText("确认将单个角色和所选设备组织范围授予 合成助手").click();
    await button("确认授予", grant).click();
    await grant.waitFor({ state: "hidden" });
    await button("撤销授予", parent).waitFor();
    await button("关闭", parent).click();

    await page.getByRole("searchbox", { name: "搜索人员账号" }).fill("hold-fixture");
    await button("搜索").click();
    for (let i = 0; !releaseRead && i < 40; i++) await new Promise(resolve => setTimeout(resolve, 25));
    assert.ok(releaseRead, "old request reached the pending synthetic response");
    const didAbort = page.waitForEvent("requestfailed", { predicate: req => req.url() === staleRequest });
    authority = scopedVersion;
    capabilities = [];
    await page.evaluate(() => dispatchEvent(new Event("focus")));
    await exactText("当前会话无人员部门读取权限。").waitFor();
    await didAbort;
    releaseRead();
    assert.equal(await exactText("旧授权缓存不应出现").count(), 0);
    assert.ok(failures.includes(staleRequest), "old scoped request was aborted");
    await noOverflow();

    capabilities = full;
    mole = true;
    await go("members");
    await exactText("合成助手").waitFor();
    await button("新建部门").waitFor();

    mole = false;
    marker = false;
    await go("members");
    await exactText("合成助手").waitFor();
    await button("新建部门").waitFor();

    feature = false;
    mole = true;
    marker = true;
    const moleOnly = seenReads.length;
    await go("members");
    await page.getByRole("heading", { name: "人员组织与权限", exact: true }).waitFor();
    await exactText("合成旧账号").waitFor();
    await button("创建用户").waitFor();
    assert.equal(await button("新建部门").count(), 0);
    await go("roles");
    await page.getByRole("heading", { name: /系统内置/ }).waitFor();
    await go("policies");
    await exactText("当前环境尚未启用部门默认授权。").waitFor();
    assert.ok(seenReads.slice(moleOnly).includes(legacyUsers));
    assert.ok(!seenReads.slice(moleOnly).some(path => path.startsWith(api)));

    mole = false;
    const before = seenReads.length;
    await go("roles");
    await page.getByRole("heading", { name: /系统内置/ }).waitFor();
    assert.ok(seenReads.slice(before).includes(whoami));
    assert.ok(!seenReads.slice(before).some(path => path.startsWith(api)));
    assert.deepEqual(outside, []);
    assert.deepEqual(unexpected, []);
    assert.deepEqual(errors, []);
    assert.ok(writes.length >= 6);
    console.log(JSON.stringify({ width, result: "PASS", writes: writes.length, staleReadAborted: true,
      bothEnabled: true, markerlessRBAC: true, moleOnlyAccountUI: true,
      legacyFallbackWithoutNewCalls: true, outside: outside.length }));
  } finally {
    releaseRead?.();
    await context.close();
  }
}
try {
  for (const width of [1440, 390]) await run(width);
} finally {
  await browser.close();
}
