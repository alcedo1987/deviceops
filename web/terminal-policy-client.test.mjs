import assert from "node:assert/strict";
import test from "node:test";
import { changeTerminalPolicy, listTerminalPolicies, policyReasonError, readDeviceTerminalPolicies, readTerminalPolicy }
  from "./terminal-policy-client.mjs";

const id = "48ac3750-2ed1-4330-8824-cd1b8b759067";
const node = "a".repeat(64);
const revision = "9007199254740995";
const wirePull = { id, revision, name: "合成规则", platform: "windows", org_node_id: node, path: "D:\\DeviceOps\\Test",
  extensions: ["*.log"], max_mb: 15, retention_hours: 24, enabled: true };
const scope = { page: 1, pageSize: 10 };
const json = (body, status = 200) => Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
const page = (key, rows) => ({ [key]: rows, page: 1, page_size: 10, total: rows.length });

test("策略列表映射 snake_case 并保持超出 JS 安全整数的 revision", async t => {
  const signal = new AbortController().signal;
  t.mock.method(globalThis, "fetch", async (path, options) => {
    assert.equal(path, "/api/v1/ops/catalog/terminal-file-pull-policies?page=1&page_size=10&q=%E5%90%88%E6%88%90");
    assert.equal(options.method, "GET");
    assert.equal(options.mode, "same-origin");
    assert.equal(options.credentials, "same-origin");
    assert.equal(options.redirect, "error");
    assert.equal(options.cache, "no-store");
    assert.equal(options.signal, signal);
    return json(page("items", [wirePull]));
  });
  const result = await listTerminalPolicies("pull", { ...scope, q: " 合成 " }, signal);
  assert.equal(result.total, 1);
  assert.deepEqual(result.items[0], { id, revision, name: "合成规则", platform: "Windows", nodeId: node, path: wirePull.path,
    extensions: wirePull.extensions, maxMB: 15, retentionHours: 24, enabled: true });
});

test("更新和软删使用精确目标、原字符串版本和正文原因", async t => {
  const sent = [];
  const fetchMock = t.mock.method(globalThis, "fetch", async (path, options) => {
    sent.push({ path, method: options.method, body: JSON.parse(options.body) });
    if (options.method === "DELETE") return new Response(null, { status: 204, headers: { "Cache-Control": "no-store" } });
    return json({ ...wirePull, org_node_id: null, revision: "9007199254740996" });
  });
  const previous = { id, revision };
  const record = { ...previous, name: wirePull.name, platform: "Windows", nodeId: "", path: wirePull.path,
    extensions: wirePull.extensions, maxMB: 15, retentionHours: 24, enabled: true };
  await changeTerminalPolicy("pull", { previous, record, reason: " 合成测试 " });
  await changeTerminalPolicy("pull", { previous, record: null, reason: " 清除测试 " });
  assert.deepEqual(sent, [
    { path: "/api/v1/ops/catalog/terminal-file-pull-policies?id=" + id, method: "PUT", body: { revision, reason: "合成测试",
      item: { name: record.name, enabled: true, platform: "windows", org_node_id: null, path: record.path,
        extensions: ["*.log"], max_mb: 15, retention_hours: 24 } } },
    { path: "/api/v1/ops/catalog/terminal-file-pull-policies?id=" + id, method: "DELETE", body: { revision, reason: "清除测试" } },
  ]);
  await assert.rejects(changeTerminalPolicy("pull", { previous: { id, revision: 1 }, record: null, reason: "测试" }), /有效版本/);
  assert.equal(fetchMock.mock.callCount(), 2);
});

test("模板新增仅发可写资料，定义补读按 key，启用字典分页独立", async t => {
  const def = { key: "screen_brightness", name: "亮度", revision: "1", enabled: true, builtin: true,
    control_type: "range", default_value: 70, min_value: 0, max_value: 100, options: [],
    platforms: ["windows", "linux"], min_agent_version: "1.20.0" };
  t.mock.method(globalThis, "fetch", async (path, options) => {
    if (options.method === "POST") {
      assert.equal(path, "/api/v1/ops/catalog/terminal-parameter-templates");
      assert.deepEqual(JSON.parse(options.body), { reason: "验证模板", item: { name: "合成", enabled: true, values: { screen_brightness: 0 } } });
      return json({ id, name: "合成", revision: "1", enabled: true, values: { screen_brightness: 0 },
        platforms: ["linux"], min_agent_version: "1.20.0" }, 201);
    }
    if (path.endsWith("?key=screen_brightness")) return json(def);
    assert.equal(path, "/api/v1/ops/catalog/terminal-parameter-definitions?page=1&page_size=10&enabled=true");
    return json(page("items", [def]));
  });
  assert.equal((await readTerminalPolicy("params", def.key)).defaultValue, 70);
  assert.equal((await listTerminalPolicies("params", { ...scope, enabled: true })).total, 1);
  const result = await changeTerminalPolicy("templates", { reason: "验证模板",
    record: { id, revision, platforms: ["Linux"], minVersion: "1.20.0", name: "合成", enabled: true, values: { screen_brightness: 0 } } });
  assert.deepEqual(result.platforms, ["Linux"]);
});

test("冲突保留业务错误分类并使用固定文案，不透传服务端明细", async t => {
  t.mock.method(globalThis, "fetch", async () => json({ error: "TERMINAL_POLICY_REVISION_CONFLICT", message: "内部细节" }, 409));
  await assert.rejects(readTerminalPolicy("pull", id), { code: "TERMINAL_POLICY_REVISION_CONFLICT", status: 409 });
  await assert.rejects(readTerminalPolicy("pull", "../internal"), /策略记录无效/);
  assert.equal(policyReasonError(" 合成测试 "), "");
  assert.equal(policyReasonError("😀".repeat(280)), "");
  assert.match(policyReasonError("😀".repeat(281)), /280/);
  assert.match(policyReasonError("   "), /修改原因/);
});

test("设备投影仅发送设备和分页，响应不带路径、组织和未声明字段", async t => {
  t.mock.method(globalThis, "fetch", async (path, options) => {
    assert.equal(path, "/api/v1/ops/devices/%E5%90%88%E6%88%90:1/terminal-file-pull-policies?page=1&page_size=10");
    assert.equal(options.method, "GET");
    return json(page("policies", [{ ...wirePull, comparable_path: "隐藏路径", org_project_id: "隐藏组织" }]));
  });
  assert.deepEqual(await readDeviceTerminalPolicies("合成:1", { ...scope, q: "忽略", path: "测试" }),
    { items: [{ id, revision, name: "合成规则", extensions: ["*.log"], maxMB: 15, retentionHours: 24 }], total: 1 });
});

test("分页拒绝无 no-store、非规范 revision 及重复记录", async t => {
  let response = () => Response.json(page("items", [wirePull]));
  t.mock.method(globalThis, "fetch", async () => response());
  await assert.rejects(listTerminalPolicies("pull", scope), /响应无法核对/);
  response = () => json(page("items", [{ ...wirePull, revision: "01" }]));
  await assert.rejects(listTerminalPolicies("pull", scope), /记录无法核对/);
  response = () => json(page("items", [wirePull, wirePull]));
  await assert.rejects(listTerminalPolicies("pull", scope), /重复/);
});
