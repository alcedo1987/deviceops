import { test } from "node:test";
import assert from "node:assert/strict";
import {
  confirmDesktop, deviceLink, initiateDesktop, listLabelValues, readManagementLink, taskLink, updateDeviceLabel,
} from "./management-client.mjs";

test("controlled values are verified against the selected key before a manual label write", async t => {
  const controller = new AbortController();
  const replies = [
    { key: "业务", values: ["甲"], total: 1 },
    { key: "业务", values: ["甲"], total: 1 },
    { key: "空字典", values: null, total: 0 },
    { ok: true },
  ];
  const requests = [];
  t.mock.method(globalThis, "fetch", async (path, options) => {
    assert.equal(options.signal, controller.signal);
    assert.equal(options.credentials, "same-origin");
    requests.push([path, options.method, options.body]);
    return Response.json(replies.shift(), { headers: { "Cache-Control": "no-store" } });
  });
  assert.deepEqual(await listLabelValues("业务", controller.signal), ["甲"]);
  await assert.rejects(listLabelValues("另一个键", controller.signal), /候选值无法核对/);
  assert.deepEqual(await listLabelValues("空字典", controller.signal), []);
  await updateDeviceLabel("device-1", { key: "业务", value: "甲", source: "manual" }, controller.signal);
  const valuePath = key => "/api/v1/ops/catalog/label-values?" + new URLSearchParams({ key });
  assert.deepEqual(requests, [
    [valuePath("业务"), "GET", undefined],
    [valuePath("另一个键"), "GET", undefined],
    [valuePath("空字典"), "GET", undefined],
    ["/api/v1/ops/grouping/devices/device-1/labels", "POST", '{"key":"业务","value":"甲","source":"manual"}'],
  ]);
});

test("management deep links are bound to exact view and object references", () => {
  const get = (url, view) => readManagementLink(url.slice(url.indexOf("?")), view);
  assert.equal(get(taskLink("task-1", "batch-1"), "tasks").kind, "batch");
  assert.equal(get(deviceLink("终端:55"), "devices").device, "终端:55");
  for (const query of [
    "?view=tasks&batch_id=batch-1", "?view=tasks&task_id=..", "?view=tasks&task_id=one&task_id=two",
    "?view=tasks&device_id=dev-1", "?view=tasks&task_id=task%2Fone",
  ]) assert.equal(readManagementLink(query, "tasks"), null);
  assert.equal(readManagementLink("?view=devices&device_id=dev%255Cone", "devices"), null);
});

test("desktop confirm accepts only the local single-nonce bridge", async t => {
  let href = "https://example.invalid/remote-desktop/connect?grant=" + "a".repeat(64);
  t.mock.method(globalThis, "fetch", async (path, options) => {
    assert.equal(path, "/api/v1/ops/remote-desktop/sessions/session-1/confirm");
    assert.equal(options.mode, "same-origin");
    assert.equal(options.credentials, "same-origin");
    assert.equal(options.redirect, "error");
    assert.deepEqual(JSON.parse(options.body), { challenge_id: "b".repeat(64) });
    return Response.json({ status: "active", session_id: "session-1", connect_url: href }, { headers: { "Cache-Control": "no-store" } });
  });
  const ref = { session: "session-1", challenge: "b".repeat(64), until: Date.now() + 120_000 };
  await assert.rejects(confirmDesktop(ref), /交接链接无法验证/);
  href = "/remote-desktop/connect?grant=" + "a".repeat(64);
  assert.equal(await confirmDesktop(ref), href);
});

test("desktop takeover is opt-in and requires a preflight offer", async t => {
  const token = "b".repeat(64);
  const bodies = [];
  t.mock.method(globalThis, "fetch", async (path, options) => {
    bodies.push(JSON.parse(options.body));
    if (path.endsWith("/sessions")) {
      return Response.json({ status: "pending", session_id: "session-1", challenge_id: token,
        expires_in_seconds: 120, takeover_available: true, device: { id: "DEV:01", name: "Fixture" } },
      { headers: { "Cache-Control": "no-store" } });
    }
    return Response.json({ status: "active", session_id: "session-1",
      connect_url: "/remote-desktop/connect?grant=" + "a".repeat(64) }, { headers: { "Cache-Control": "no-store" } });
  });
  const challenge = await initiateDesktop("DEV:01");
  assert.equal(challenge.device.name, "Fixture");
  await confirmDesktop(challenge);
  await confirmDesktop(challenge, undefined, { takeover: true });
  await confirmDesktop({ ...challenge, takeoverAvailable: false }, undefined, { takeover: true });
  await assert.rejects(confirmDesktop({ ...challenge, until: Date.now() - 1 }), { code: "CHALLENGE_INVALID" });
  assert.deepEqual(bodies, [{ device_id: "DEV:01", entry: "dashboard" },
    { challenge_id: token }, { challenge_id: token, takeover: true }, { challenge_id: token }]);
});

test("native preflight carries only the explicit Agent selection reference", async t => {
  const thread = "11111111-1111-4111-8111-111111111111";
  const requests = [];
  t.mock.method(globalThis, "fetch", async (path, options) => {
    assert.equal(path, "/api/v1/ops/remote-desktop/sessions");
    requests.push(JSON.parse(options.body));
    return Response.json({status: "pending", session_id: "session-1", challenge_id: "b".repeat(64),
      expires_in_seconds: 120, device: {id: "DEV:01"}}, {headers: {"Cache-Control": "no-store"}});
  });
  await initiateDesktop("DEV:01", undefined, {selection: {thread_id: thread, ordinal: 4, unrecognized: "sentinel"}});
  await assert.rejects(initiateDesktop("DEV:01", undefined, {selection: {thread_id: thread, ordinal: 0}}), /轮次无效/);
  assert.deepEqual(requests, [{device_id: "DEV:01", entry: "dashboard", selection: {thread_id: thread, ordinal: 4}}]);
});
