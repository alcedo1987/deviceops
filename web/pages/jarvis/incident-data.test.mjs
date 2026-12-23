import assert from "node:assert/strict";
import test from "node:test";
import { incidentSource, incidentWriteNotice, readIncident, readIncidentChoices,
  readIncidents, writeIncident, writeIncidentLinks } from "./incident-data.mjs";

const id = index => "aaaaaaaa-aaaa-4aaa-8aaa-" + String(index).padStart(12, "0");
const incident = { id: id(1), device_id: "fixture-device", title: "合成事件", revision: 3 };
const signal = new AbortController().signal;

test("incident list and detail validate pagination, exact refs and device-scoped log projections", async () => {
  assert.deepEqual(await readIncidents({ offset: 100, query: "终端" }, signal, async (path, bound) => {
    assert.equal(path, "/incidents?offset=100&q=%E7%BB%88%E7%AB%AF");
    assert.equal(bound, signal);
    return { incidents: [incident], offset: 100 };
  }), [incident]);
  const detail = { incident, device: { id: incident.device_id }, diagnostic_logs: [{ device_id: incident.device_id }] };
  assert.equal(await readIncident(incident.id, signal, async path => {
    assert.equal(path, "/incidents/" + incident.id);
    return detail;
  }), detail);
  await assert.rejects(readIncident(incident.id, signal, async () => ({ ...detail,
    diagnostic_logs: [{ device_id: "outside" }],
  })), /关联投影无法核对/);
});

test("incident create and compare-and-set linking use only visible same-device references", async () => {
  const choices = await readIncidentChoices(incident.device_id, signal, async (path, key) => key === "plans"
    ? [{ id: id(2), target_ids: [incident.device_id] }, { id: id(3), target_ids: ["outside"] }]
    : [{ id: id(key === "jobs" ? 4 : 5), device_id: incident.device_id }, { id: id(3), device_id: "outside" }]);
  assert.deepEqual(choices.canary_id.map(row => row.id), [id(2)]);
  assert.deepEqual(choices.recovery_id.map(row => row.id), [id(4)]);
  assert.deepEqual(choices.shadow_id.map(row => row.id), [id(5)]);
  await writeIncident({ device: { id: incident.device_id }, title: " 合成事件 ", summary: "" }, signal, async (path, bound, payload) => {
    assert.equal(path, "/incidents");
    assert.equal(bound, signal);
    assert.deepEqual(payload, { device_id: incident.device_id, title: "合成事件", summary: "" });
    return incident;
  });
  const links = { canary_id: id(2), recovery_id: id(4), shadow_id: "" };
  await writeIncidentLinks(incident, links, choices, signal, async (path, bound, body, method) => {
    assert.equal(path, "/incidents/" + incident.id + "/links");
    assert.equal(bound, signal);
    assert.equal(method, "PUT");
    assert.deepEqual(body, { revision: 3, ...links });
    return { ...incident, revision: 4, canary_id: id(2), recovery_id: id(4) };
  });
  await assert.rejects(writeIncidentLinks(incident, { ...links, canary_id: id(3) }, choices, signal,
    async () => assert.fail("outside candidate reached transport")), /可见候选/);
});

test("incident sources and unresolved writes rely on real projection and guide reconciliation", () => {
  assert.equal(incidentSource({ created_by: "fixture-actor" }), "人工登记");
  assert.equal(incidentSource({}), "未记录");
  assert.match(incidentWriteNotice({ status: 409 }), /刷新核对/);
  assert.match(incidentWriteNotice(new TypeError("offline")), /结果暂无法确认/);
});
