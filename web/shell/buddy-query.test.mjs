import assert from "node:assert/strict";
import { test } from "node:test";
import { devicePageURL } from "../shared/organization-client.mjs";
import { askBuddy, buddyNavigation, buddyOrganizationLabel, buddyRemoteIntent } from "./buddy-query.mjs";
import { parseConsoleRoute } from "./route.mjs";

const node = "a".repeat(64);
const filter = (field, value, op = "eq") => ({ field, op, value });

test("server device conditions map to the native list and API without inheriting stale search", () => {
  const conditions = [filter("status", "online"), filter("platform", "unknown"), filter("org_node_id", node, "prefix"),
    filter("project_id", "p1"), filter("name", "Terminal 1"), filter("device_id", "DEV-001")];
  const route = parseConsoleRoute(buddyNavigation("devices", conditions));
  assert.equal(route.view, "devices");
  assert.deepEqual(route.params, { status: "online", platform: "unknown", org_node_id: node, project_id: "p1",
    name_eq: "Terminal 1", device_id_eq: "DEV-001" });
  const url = new URL(devicePageURL({ orgNodeId: node, platform: "unknown", status: "online", projectId: "p1",
    nameEq: "Terminal 1", deviceIdEq: "DEV-001" }), "https://localhost");
  assert.equal(url.pathname, "/api/v1/ops/devices");
  for (const [key, value] of Object.entries(route.params)) assert.equal(url.searchParams.get(key), value);
  assert.equal(url.searchParams.get("page"), "1");
  assert.equal(url.searchParams.has("keyword"), false);
  assert.deepEqual(parseConsoleRoute(buddyNavigation("devices", [filter("name", "台", "contains")])).params, { name_contains: "台" });
});

test("the adapter rejects unknown targets or conflicting filters and retains fixed remote scope", () => {
  assert.equal(buddyNavigation("https://example.invalid"), null);
  assert.equal(buddyNavigation("__proto__"), null);
  assert.equal(buddyNavigation("devices", [filter("credential", "secret")]), null);
  assert.equal(buddyNavigation("devices", [filter("status", "offline"), filter("status", "online")]), null);
  assert.equal(buddyNavigation("files", [filter("status", "online")]), null);
  assert.deepEqual(buddyRemoteIntent([filter("platform", "android"), filter("org_node_id", node, "prefix"),
    filter("project_id", "p1"), filter("status", "online")]), { platform: "android", orgNodeId: node, projectId: "p1" });
  assert.equal(buddyRemoteIntent([filter("status", "offline")]), null);
  assert.equal(buddyRemoteIntent([filter("platform", "unknown")]), null);
  assert.equal(buddyRemoteIntent([filter("platform", "android"), filter("platform", "windows")]), null);
  assert.deepEqual(buddyRemoteIntent([filter("platform", "macos"), filter("name", "Terminal 1"), filter("device_id", "DEV-001")]),
    { platform: "macos", nameEq: "Terminal 1", deviceIdEq: "DEV-001" });
  assert.deepEqual(buddyRemoteIntent([filter("name", "柜台", "contains")]), { nameContains: "柜台" });
});

test("a single organization selection resubmits original text and only stable IDs", async () => {
  const organization = { project_id: "p1", org_node_id: node, org_path: ["东区", "一号线"] };
  const query = { input: "列出东区的设备", editing: true };
  const signal = new AbortController().signal;
  let method = async (path, sentSignal, payload) => {
    assert.equal(path, "/api/v1/ops/jarvis/buddy/query");
    assert.equal(sentSignal, signal);
    assert.deepEqual(payload, query);
    return { result: { delivery: "clarify", message: "请选择组织。", options: [organization] } };
  };
  assert.deepEqual((await askBuddy(query, signal, method)).options, [organization]);
  method = async (_path, _signal, payload) => {
    assert.deepEqual(payload, { ...query, organization: { project_id: "p1", org_node_id: node } });
    return { result: { delivery: "suggest_button", message: "0 台设备。", result: { totals: { device_count: 0 } } } };
  };
  assert.equal((await askBuddy({ ...query, organization }, signal, method)).result.totals.device_count, 0);
  await assert.rejects(askBuddy(query, signal, async () => {
    throw Object.assign(new Error("unavailable"), { status: 503 });
  }), { status: 503 });
});

test("project root clarification uses its display name when it has no ancestor path", async () => {
  const root = { project_id: "p1", org_node_id: node, project_name: "合成项目" };
  const send = options => async () => ({ result: { delivery: "clarify", message: "请选择组织。", options } });
  const signal = new AbortController().signal;
  const ask = async options => (await askBuddy({ input: "有多少台在线设备", editing: false }, signal, send(options))).options;
  assert.deepEqual(await ask([root]), [root]);
  assert.equal(buddyOrganizationLabel(root), "合成项目");
  assert.equal(buddyOrganizationLabel({ ...root, org_path: ["东区", "一号线"] }), "合成项目 · 东区 / 一号线");
  await assert.rejects(ask([{ ...root, project_name: "", org_path: [] }]), /无法核验/);
});
