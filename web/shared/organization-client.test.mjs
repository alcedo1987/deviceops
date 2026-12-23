import assert from "node:assert/strict";
import test from "node:test";
import { canSelectOrganizationNode, deviceOrganizationBreadcrumbs, deviceOrganizationText, devicePageURL, devicePlatformLabel, loadOrganizationDevices,
  loadOrganizationNodes, normalizeDevicePlatform, organizationTreeURL, searchOrganizationForest } from "./organization-client.mjs";

const rootID = "0".repeat(64);
const childID = "1".repeat(64);
const root = { id: rootID, parent_id: null, project_id: "maintenance", name: "项目",
  kind: "project", dimensions: ["region"], path: [], selectable: false, has_children: true, device_count: 1 };
const child = { ...root, id: childID, parent_id: rootID, name: "华东", kind: "organization",
  path: [{ key: "region", value: "华东" }], has_children: false, selectable: true };
const device = { id: "device-001", name: "终端", organization_path: child.path, organization_project_id: root.project_id };

test("organization URLs only send implemented B-1 read filters", () => {
  assert.equal(organizationTreeURL({ parentId: rootID, projectId: "维护", query: " 华东 ", page: 2, pageSize: 20, includeUnassigned: true }),
    "/api/v1/ops/catalog/organization-tree?page=2&page_size=20&project_id=%E7%BB%B4%E6%8A%A4&parent_id=" + rootID + "&q=%E5%8D%8E%E4%B8%9C");
  assert.throws(() => organizationTreeURL({ parentId: "/elsewhere" }), /组织无效/);
  assert.throws(() => organizationTreeURL({ query: "华".repeat(90) }), /256 字节/);
  assert.throws(() => organizationTreeURL({ query: "a\u0000b" }), /控制字符/);
});

test("device picker maps pager, stable node, platform, status and keyword to B-1 query", () => {
  assert.equal(devicePageURL({ orgNodeId: childID, platform: "windows", status: "online", keyword: "term&1", page: 3, pageSize: 50 }),
    "/api/v1/ops/devices?page=3&page_size=50&org_node_id=" + childID + "&platform=windows&status=online&keyword=term%261");
  assert.equal(devicePageURL(), "/api/v1/ops/devices?page=1&page_size=10");
  assert.equal(devicePageURL({ platform: "unknown" }), "/api/v1/ops/devices?page=1&page_size=10&platform=unknown");
  assert.throws(() => devicePageURL({ platform: "unsupported" }), /平台无效/);
  assert.throws(() => devicePageURL({ orgNodeId: "invalid" }), /组织无效/);
});

test("platform labels recognize current and legacy device-agent values", () => {
  for (const [reported, id, label] of [
    [" WIN ", "windows", "Windows"], ["windows", "windows", "Windows"],
    ["darwin", "macos", "macOS"], ["mac", "macos", "macOS"], ["macOS", "macos", "macOS"],
    ["linux", "linux", "Linux"], ["and", "android", "Android"], ["android", "android", "Android"],
    [null, "", "未上报"], ["unknown", "", "未上报"], ["__proto__", "", "未上报"],
  ]) {
    assert.equal(normalizeDevicePlatform(reported), id, `canonical platform for ${reported}`);
    assert.equal(devicePlatformLabel(reported), label, `display platform for ${reported}`);
  }
});

test("device pages filter and return canonical platforms without changing wire rows", async () => {
  for (const [reported, canonical] of [["win", "windows"], ["darwin", "macos"]]) {
    const raw = Object.freeze({ ...device, platform: reported });
    const page = await loadOrganizationDevices({ platform: reported }, undefined, async url => {
      assert.match(url, new RegExp(`&platform=${canonical}$`));
      return { result: { page: 1, page_size: 10, total: 1, devices: [raw] } };
    });
    assert.deepEqual(page.items, [{ ...raw, platform: canonical }]);
    assert.equal(raw.platform, reported);
  }
});

test("search only connects the ancestors and nodes returned by this scoped query", () => {
  assert.deepEqual(searchOrganizationForest([child], [root]), [{ node: root, children: [{ node: child, children: [] }] }]);
  assert.deepEqual(searchOrganizationForest([child], []), [{ node: child, children: [] }]);
  assert.equal(canSelectOrganizationNode(root), false);
  assert.equal(canSelectOrganizationNode({ ...root, selectable: true }, { allowProjectRoot: false }), false);
  assert.equal(canSelectOrganizationNode(child, { selectable: (node, purpose) => node.kind === "organization" && purpose === "filter", purpose: "filter" }), true);
  assert.equal(canSelectOrganizationNode(child, { selectable: () => false }), false);
});

test("organization reads forward the abort signal, preserve 403, and reject invalid pages", async () => {
  const signal = new AbortController().signal;
  const body = { page: 1, page_size: 10, total: 1, nodes: [child], ancestors: [root] };
  const expected = { page: 1, pageSize: 10, total: 1, items: [child], ancestors: [root] };
  assert.deepEqual(await loadOrganizationNodes({ query: "华东" }, signal, async (url, actualSignal) => {
    assert.equal(actualSignal, signal);
    assert.match(url, /^\/api\/v1\/ops\/catalog\/organization-tree\?/);
    return { result: body };
  }), expected);
  await assert.rejects(loadOrganizationNodes({ page: 2 }, signal, async () => ({ result: body })), /分页响应/);
  await assert.rejects(loadOrganizationNodes({}, signal, async () => ({ result: { ...body, ancestors: [null] } })), /组织路径/);
  const forbidden = Object.assign(new Error("范围无权"), { status: 403 });
  await assert.rejects(loadOrganizationNodes({}, signal, async () => { throw forbidden; }), forbidden);
});

test("device paths distinguish missing data, ungrouped membership, and ambiguous scope", async () => {
  const { items } = await loadOrganizationDevices({}, undefined,
    async () => ({ result: { page: 1, page_size: 10, total: 1, devices: [device] } }));
  assert.equal(deviceOrganizationText(items[0]), "华东");
  assert.equal(deviceOrganizationText({ ...device, organization_path: [] }), "当前项目未归组");
  assert.equal(deviceOrganizationText({ ...device, organization_path: [], organization_project_id: "" }), "未上报");
  assert.equal(deviceOrganizationText({ ...device, organization_path: [], organization_candidates: [child] }), "多条可见组织路径");
  await assert.rejects(loadOrganizationDevices({}, undefined,
    async () => ({ result: { page: 1, page_size: 10, total: 2, devices: [device, device] } })), /分页响应/);
});

test("list breadcrumbs use page-scoped project names and only returned memberships", () => {
  const projectNames = { maintenance: "医院线", retail: "门店线", other: "其它项目" };
  const membership = { project_id: "maintenance", path: [...child.path, { key: "site", value: "门诊楼" }] };
  const second = { project_id: "retail", path: [{ key: "city", value: "杭州" }] };
  const ungrouped = { project_id: "other", path: [] };
  const listed = { organization_path: [], organization_candidates: [membership, second, ungrouped, null] };
  assert.deepEqual(deviceOrganizationBreadcrumbs(listed, projectNames), ["医院线 / 华东 / 门诊楼", "门店线 / 杭州"]);
  assert.deepEqual(deviceOrganizationBreadcrumbs({ ...listed, ...device }, projectNames), ["医院线 / 华东"]);
  assert.deepEqual(deviceOrganizationBreadcrumbs(device), ["华东"]);
  assert.deepEqual(deviceOrganizationBreadcrumbs({ ...device, organization_path: [] }, projectNames),
    ["医院线 / 当前项目未归组"]);
  assert.deepEqual(deviceOrganizationBreadcrumbs({ organization_path: [] }, projectNames), ["未上报"]);
});
