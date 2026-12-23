import assert from "node:assert/strict";
import test from "node:test";
import { inspectShadowScope, readDeviceShadowRules, readShadowEvent, readShadowEvents, shadowRulePayload, shadowRuleScope,
  shadowScopeSubmission } from "./shadow-data.mjs";

const root = { id: "root", project_id: "fixture", kind: "project", path: [], name: "合成项目", selectable: true };
const label = (key, value) => ({ key, value });
const node = (id, ancestor, key = "terminal", value = "A") => ({ ...root, kind: "organization", id,
  path: [label("zone", ancestor), label(key, value)], name: value });
const selected = node("selected", "东区");
const sibling = node("sibling", "西区");

test("B-7 rule targets preserve all three server shapes and validate name and window", () => {
  const global = { project_id: "", label_key: "", label_value: "" };
  const project = { project_id: "fixture", label_key: "", label_value: "" };
  const leaf = { project_id: "fixture", label_key: "terminal", label_value: "A" };
  assert.deepEqual(shadowRuleScope(null), global);
  assert.deepEqual(shadowRuleScope(root), project);
  assert.deepEqual(shadowRuleScope(selected), leaf);
  assert.equal(shadowRuleScope({ ...selected, selectable: false }), null);
  assert.equal(shadowRuleScope({ ...selected, path: [] }), null);
  const values = { name: " 观测规则 ", predicate: "DEVICE_ERROR", window_seconds: 60, enabled: true };
  assert.deepEqual(shadowRulePayload(values, leaf), { ...leaf, ...values, name: "观测规则" });
  assert.equal(shadowRulePayload({ ...values, window_seconds: 59 }, leaf), null);
  assert.equal(shadowRulePayload({ ...values, name: "规".repeat(43) }, leaf), null);
  assert.equal(shadowRulePayload({ ...values, predicate: "UNKNOWN" }, leaf), null);
  assert.equal(shadowRulePayload(values, { ...leaf, label_value: "" }), null);
  assert.equal(shadowRulePayload(values, { ...leaf, project_id: "" }), null);
});

test("duplicate same-project terminal pair requires explicit confirmation across all matching pages", async () => {
  const signal = new AbortController().signal;
  const fuzzy = Array.from({ length: 48 }, (_, i) => node(`fuzzy${i}`, `fuzzy${i}`, "terminal", "AA"));
  const wrongKey = node("wrong-key", "南区", "building");
  const calls = [];
  const complete = await inspectShadowScope(selected, signal, async (query, activeSignal) => {
    assert.equal(activeSignal, signal);
    calls.push(query);
    return { items: query.page === 1 ? [selected, wrongKey, ...fuzzy] : [sibling], total: 51, ancestors: [root] };
  });
  assert.deepEqual(calls, [1, 2].map(page => ({ projectId: "fixture", query: "A", page, pageSize: 50 })));
  assert.equal(complete.label, "合成项目 / 东区 / A");
  assert.deepEqual(complete.paths, ["合成项目 / 东区 / A", "合成项目 / 西区 / A"]);
  assert.equal(shadowScopeSubmission(complete, complete, false), false);
  assert.equal(shadowScopeSubmission(complete, complete, true), true);
  const nowSingle = await inspectShadowScope(selected, signal, async () => ({ items: [selected], total: 1, ancestors: [root] }));
  assert.equal(shadowScopeSubmission(complete, nowSingle, true), false, "changed branch set invalidates old confirmation");
  assert.equal(shadowScopeSubmission(nowSingle, nowSingle, false), true);
});

test("project root/global do not scan, and failed or inconsistent ancestry never preflights", async () => {
  const controller = new AbortController();
  const signal = controller.signal;
  const unexpected = () => assert.fail("whole project scope has no terminal label scan");
  assert.deepEqual((await inspectShadowScope(null, signal, unexpected)).paths, []);
  assert.equal((await inspectShadowScope(root, signal, unexpected)).label, root.name);
  await assert.rejects(inspectShadowScope(selected, signal, async () => ({ items: [sibling], total: 1, ancestors: [root] })), /原选组织已变化/);
  await assert.rejects(inspectShadowScope(selected, signal, async () => ({ items: [selected], total: 2, ancestors: [root] })), /组织树已变化/);
  await assert.rejects(inspectShadowScope(selected, signal, async () => ({ items: [selected], total: 1, ancestors: [] })), /原选组织已变化/);
  controller.abort();
  await assert.rejects(inspectShadowScope(selected, signal, unexpected), { name: "AbortError" });
});

test("shadow reads preserve bounded offset and restrict rule options to the selected device API", async t => {
  const uuid = "11111111-1111-4111-8111-111111111111";
  const rule = { id: uuid, name: "规则 A" };
  const event = { id: uuid, device_id: "合成:01", rule_id: uuid, state: "ACTIONABLE", revision: 2 };
  const responses = [{ events: [event], offset: 52 }, event, { rules: [rule], offset: 0 }];
  const fetch = t.mock.method(globalThis, "fetch", async () => new Response(JSON.stringify(responses.shift()), { headers: { "Cache-Control": "no-store" } }));
  const signal = new AbortController().signal;
  await assert.rejects(readShadowEvents(10001, signal), /页码无效/);
  await assert.rejects(readShadowEvent("invalid-id", signal), /ID 无效/);
  await assert.rejects(readDeviceShadowRules({ targetId: "", page: 1, pageSize: 10 }, signal), /目标设备/);
  assert.deepEqual(await readShadowEvents(52, signal), { items: [event], hasNext: false });
  assert.deepEqual(await readShadowEvent(uuid, signal), event);
  const evaluation = await readDeviceShadowRules({ targetId: event.device_id, page: 1, pageSize: 10 }, signal);
  assert.deepEqual(evaluation.items, [rule]);
  const url = path => new URL(path, "https://fixture.invalid");
  const requests = fetch.mock.calls.map(({ arguments: [path, options] }) => ({ url: url(path), options }));
  assert.equal(requests[0].url.searchParams.get("offset"), "52");
  assert.equal(requests[1].url.pathname, `/api/v1/ops/jarvis/shadow/events/${uuid}`);
  assert.equal(requests[2].url.pathname, "/api/v1/ops/jarvis/shadow/device-rules");
  assert.equal(requests[2].url.searchParams.get("device_id"), event.device_id);
  assert.ok(requests.every(({ options }) => options.signal === signal && options.credentials === "same-origin" && options.cache === "no-store"));
});
