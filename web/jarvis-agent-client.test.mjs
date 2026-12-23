import assert from "node:assert/strict";
import test from "node:test";
import {createJarvisAgentClient, isJarvisAgentTerminal, isJarvisAgentUUID} from "./jarvis-agent-client.mjs";

const threads = "/api/v1/ops/jarvis/agent/threads";
const threadId = "b8132e25-d40a-4f87-9ed4-f83f59daaa19";
const otherThread = "2fd0dbd1-08aa-4ced-a857-076b35d0ba6e";
const runId = "3567606a-82d8-415b-9e39-bf2f75e70c4f";
const otherRun = "c4df5a9f-4b5b-40e0-ad95-21730261d223";
const requestId = "087f9d86-50a6-465b-953a-b024367540d4";
const proposalId = "993357d0-7e54-47e4-9bb3-6adf35c005e9";
const threadPath = threads + "/" + threadId;
const runPath = threadPath + "/runs/" + runId;
const timestamp = "2026-11-28T09:00:00.123456789Z";
const literal = "<b>合成消息</b>";

function thread(extra = {}) {
  return {id: threadId, title: "合成会话", revision: 2, created_at: timestamp, updated_at: timestamp,
    archived: false, manageable: true, ...extra};
}

function run(extra = {}) {
  return {run_id: runId, thread_id: threadId, state: "INVESTIGATING", intent: "read_only", stage: 2, revision: 2,
    last_event_id: runId + ":2", deadline: timestamp, created_at: timestamp, updated_at: timestamp, ...extra};
}

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {status, headers: {"Content-Type": "application/json", "Cache-Control": "no-store", ...headers}});
}

function frame(seq, type, payload, id = runId) {
  return `id: ${id}:${seq}\nevent: ${type}\ndata: ${JSON.stringify({v: 1, run_id: id, seq, ...payload})}\n\n`;
}

function stream(text) {
  const bytes = new TextEncoder().encode(text);
  return new Response(new ReadableStream({start(controller) {
    // Separate characters, CRLF boundaries, and JSON records across chunks.
    for (let i = 0; i < bytes.length; i += 11) controller.enqueue(bytes.subarray(i, i + 11));
    controller.close();
  }}), {headers: {"Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store, no-transform"}});
}

function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return {promise, resolve};
}

function clientFixture(t, fetchImpl, options = {}) {
  const client = createJarvisAgentClient({fetchImpl, reconnectDelay: async () => {}, ...options});
  client.setContext({sessionVersion: 1, threadId, runId, canWrite: true});
  t.after(() => client.dispose());
  return client;
}

test("list and detail use authoritative Go counts/cursors and project only bounded same-origin data", async t => {
  const client = clientFixture(t, async (path, options) => {
    assert.equal(options.credentials, "same-origin");
    assert.equal(options.mode, "same-origin");
    assert.equal(options.redirect, "error");
    assert.equal(options.cache, "no-store");
    assert.equal(options.headers.Accept, "application/json");
    assert.equal(Object.hasOwn(options.headers, "Authorization"), false);
    if (path === threads + "?bucket=archived&q=%E5%90%88%E6%88%90&cursor=cGFnZQ&limit=10") {
      return json({items: [thread({archived: true})], counts: {active: 3, archived: 4}, next_cursor: "bmV4dA"});
    }
    assert.equal(path, threadPath + "?limit=20");
    return json(thread({latest_run: run({checkpoint: {stage: 2, revision: 2, created_at: timestamp, node_state: "sentinel"},
      governance: {recovery_id: proposalId, interrupt_revision: 2, unexpected: "sentinel"}}), private_field: "sentinel",
    messages: [{run_id: runId, sender: "assistant", ordinal: 2, body: literal, created_at: timestamp}], device_ids: ["合成终端"]}));
  });
  const page = await client.listThreads({bucket: "archived", q: " 合成 ", cursor: "cGFnZQ", limit: 10});
  assert.deepEqual(page.counts, {active: 3, archived: 4});
  assert.equal(page.next_cursor, "bmV4dA");
  const current = await client.getThread();
  assert.equal(current.messages[0].body, literal);
  assert.deepEqual(current.device_ids, ["合成终端"]);
  assert.deepEqual(current.latest_run.governance, {recovery_id: proposalId, interrupt_revision: 2});
  assert.equal(JSON.stringify(current).includes("sentinel"), false);
  assert.equal(isJarvisAgentTerminal("HOLD"), false);
  assert.equal(isJarvisAgentUUID("00000000-0000-0000-0000-000000000000"), false);
});

test("wire mutations carry exact UUID and revision without inventing server state", async t => {
  const calls = [];
  const client = clientFixture(t, async (path, {method, body}) => {
    const data = JSON.parse(body);
    calls.push([method, path, data]);
    if (path === threads) return json(thread(), 201);
    if (path.endsWith("/turns")) return json({thread_id: threadId, run_id: runId, state: "QUEUED", last_event_id: runId + ":1"}, 202);
    if (path.endsWith("/cancel")) return json(run({state: "CANCELLED"}));
    return json(thread({archived: !path.endsWith("/restore")}));
  });
  await client.createThread({title: "合成会话", requestId});
  const accepted = await client.startTurn({expectedRevision: 2, text: literal, deviceId: "合成终端", intent: "draft_recovery", requestId});
  assert.equal(accepted.state, "QUEUED");
  assert.equal(Object.hasOwn(accepted, "revision"), false);
  await client.cancelRun({expectedRevision: 3});
  await client.archiveThread({expectedRevision: 4});
  await client.restoreThread({expectedRevision: 5});
  await client.deleteThread({expectedRevision: 6});
  assert.deepEqual(calls, [
    ["POST", threads, {request_id: requestId, title: "合成会话"}],
    ["POST", threadPath + "/turns", {request_id: requestId, expected_revision: 2, text: literal, intent: "draft_recovery", device_id: "合成终端"}],
    ["POST", runPath + "/cancel", {expected_revision: 3}],
    ["POST", threadPath + "/archive", {expected_revision: 4}],
    ["POST", threadPath + "/restore", {expected_revision: 5}],
    ["DELETE", threadPath, {expected_revision: 6}],
  ]);
});

test("disabled, viewer and invalid-object requests fail before network", async t => {
  const client = clientFixture(t, async () => assert.fail("unexpected fetch"));
  client.setContext({sessionVersion: 1, threadId, runId, canWrite: false});
  for (const call of [
    client.createThread({requestId}), client.startTurn({text: "只读", expectedRevision: 2, requestId}),
    client.archiveThread({expectedRevision: 2}), client.restoreThread({expectedRevision: 2}),
    client.deleteThread({expectedRevision: 2}), client.cancelRun({expectedRevision: 2}),
  ]) await assert.rejects(call, {status: 403});
  await assert.rejects(client.getThread("00000000-0000-0000-0000-000000000000"), {status: 400});
  await assert.rejects(client.getThread("https://example.invalid/"), {status: 400});
  await assert.rejects(client.getRun(threadId, otherRun), {name: "AbortError"});
  client.setContext({sessionVersion: 2, enabled: false});
  await assert.rejects(client.listThreads(), {name: "AbortError"});
});

test("feedback uses one same-origin PUT and projects only the authoritative value", async t => {
  let response = json({value: "helpful"});
  const calls = [];
  const client = clientFixture(t, async (path, options) => {
    assert.equal(path, threadPath + "/turns/3/feedback");
    assert.equal(options.method, "PUT");
    assert.equal(options.credentials, "same-origin");
    assert.equal(options.mode, "same-origin");
    assert.equal(options.redirect, "error");
    assert.equal(options.cache, "no-store");
    assert.equal(options.headers["Content-Type"], "application/json");
    assert.equal(Object.hasOwn(options.headers, "Authorization"), false);
    calls.push(JSON.parse(options.body));
    return response;
  });
  assert.equal(await client.submitFeedback({ordinal: 3, value: "helpful"}), "helpful");
  response = json({error: "CONFLICT", value: "helpful"}, 409);
  assert.equal(await client.submitFeedback({ordinal: 3, value: "not_helpful"}), "helpful");
  assert.deepEqual(calls, [{value: "helpful"}, {value: "not_helpful"}]);
  for (const bad of [json({value: "not_helpful"}), json({value: "helpful", extra: "private"}),
    json({error: "CONFLICT", value: "invented"}, 409), json({error: "CONFLICT", value: "helpful"}, 409),
    json({error: "MALFORMED", value: "not_helpful"}, 409), json({value: "helpful"}, 200, {"Cache-Control": "public"})]) {
    response = bad;
    await assert.rejects(client.submitFeedback({ordinal: 3, value: "helpful"}), {code: "INVALID_RESPONSE"});
  }
});

test("feedback 403 and 404 are local and invalid or read-only submissions never fetch", async t => {
  const denied = [];
  let status = 403;
  let requests = 0;
  const client = clientFixture(t, async (path, options) => {
    requests++;
    if (options.method === "PUT") return json({error: status === 403 ? "FORBIDDEN" : "NOT_FOUND"}, status);
    return json(thread());
  }, {onAccessFailure: code => denied.push(code)});
  for (const deniedStatus of [403, 404]) {
    status = deniedStatus;
    await assert.rejects(client.submitFeedback({ordinal: 3, value: "helpful"}), {status: deniedStatus});
    assert.equal((await client.getThread()).id, threadId);
  }
  assert.deepEqual(denied, []);
  await assert.rejects(client.submitFeedback({ordinal: 0, value: "helpful"}), {status: 400});
  await assert.rejects(client.submitFeedback({ordinal: 3, value: "free text"}), {status: 400});
  await assert.rejects(client.submitFeedback({threadId: otherThread, ordinal: 3, value: "helpful"}), {name: "AbortError"});
  client.setContext({sessionVersion: 1, threadId, canWrite: false});
  await assert.rejects(client.submitFeedback({ordinal: 3, value: "helpful"}), {status: 403});
  assert.equal(requests, 4);
});

test("feedback completion cannot cross a thread or session context change", async t => {
  const response = deferred();
  const client = clientFixture(t, async () => response.promise);
  const pending = client.submitFeedback({ordinal: 3, value: "helpful"});
  client.setContext({sessionVersion: 2, threadId: otherThread, canWrite: true});
  response.resolve(json({value: "helpful"}));
  await assert.rejects(pending, {name: "AbortError"});
});

test("8 KiB write limit counts UTF-8 and a draft intent needs an authorized-device reference", async t => {
  const client = clientFixture(t, async () => assert.fail("unexpected fetch"));
  await assert.rejects(client.startTurn({text: "温".repeat(2731), expectedRevision: 2, requestId}), {status: 400});
  await assert.rejects(client.startTurn({text: "合成请求", expectedRevision: 2, intent: "draft_recovery", requestId}), {status: 400});
  await assert.rejects(client.startTurn({text: "合成请求", expectedRevision: 2, deviceId: "a/b", requestId}), {status: 400});
  await assert.rejects(client.startTurn({text: "含\u2028分隔符", expectedRevision: 2, requestId}), {status: 400});
});

test("409 reads current thread, run and page without repeating mutations or mutating the draft", async t => {
  const routes = [];
  const client = clientFixture(t, async (path, options) => {
    routes.push([options.method, path]);
    if (options.method !== "GET") return json({error: "CONFLICT", message: "synthetic confidential string"}, 409);
    if (path.includes("cursor=")) return json({error: "CURSOR_RESET"}, 409);
    if (path === threadPath) return json(thread({revision: 7}));
    if (path === runPath) return json(run({revision: 6}));
    assert.equal(path, threads + "?bucket=active&limit=20");
    return json({items: [thread({revision: 7})], counts: {active: 1, archived: 0}});
  });
  const draft = Object.freeze({text: literal, expectedRevision: 2, requestId});
  await assert.rejects(client.startTurn(draft), error => error.status === 409 && error.code === "CONFLICT" &&
    error.readback.revision === 7 && error.message.includes("变化") && !error.message.includes("confidential"));
  assert.equal(draft.text, literal);
  await assert.rejects(client.cancelRun({expectedRevision: 2}), error => error.status === 409 && error.readback.revision === 6);
  await assert.rejects(client.listThreads({cursor: "b2xk"}), error => error.code === "CURSOR_RESET" && error.readback.counts.active === 1);
  assert.deepEqual(routes, [["POST", threadPath + "/turns"], ["GET", threadPath],
    ["POST", runPath + "/cancel"], ["GET", runPath], ["GET", threads + "?bucket=active&cursor=b2xk&limit=20"],
    ["GET", threads + "?bucket=active&limit=20"]]);
});

test("account and object changes abort pending fetches and discard late success or denial", async t => {
  const pending = [deferred(), deferred()];
  const signals = [];
  const accessFailures = [];
  const client = clientFixture(t, (path, options) => {
    const index = signals.push(options.signal) - 1;
    return index < 2 ? pending[index].promise : json(thread({id: otherThread}));
  }, {onAccessFailure: status => accessFailures.push(status)});
  const oldThread = client.getThread();
  const oldRun = client.getRun();
  client.setContext({sessionVersion: 2, threadId: otherThread, runId: otherRun, canWrite: false});
  assert.ok(signals.every(signal => signal.aborted));
  pending[0].resolve(json(thread({title: "Previous account data"})));
  pending[1].resolve(json({error: "FORBIDDEN"}, 403));
  await assert.rejects(oldThread, {name: "AbortError"});
  await assert.rejects(oldRun, {name: "AbortError"});
  assert.deepEqual(accessFailures, []);
  assert.equal((await client.getThread()).id, otherThread);
});

test("stream is re-read on disconnect and resumes the last delivered sequence without duplicate messages", async t => {
  const calls = [];
  const state = {state: "INVESTIGATING", stage: 2, revision: 2};
  const step = {tool: "device_status", status: "OK", summary: "DEVICE_ONLINE", stage: 2};
  const simulate = [
    stream(": ready\r\n\r\n" + frame(1, "run", state) + frame(2, "step", step) + "id: partial"),
    json(run({state: "WAITING_GO", last_event_id: runId + ":4"})),
    stream(frame(2, "step", step) + frame(3, "message", {sender: "assistant", ordinal: 2, text: literal}) +
      frame(4, "action", {kind: "open_entity", entity_type: "recovery", id: proposalId, focus: "proposal"}) +
      frame(5, "terminal", {state: "COMPLETED", code: "VERIFIED_REVIEW_COMPLETE"})),
    json(run({state: "COMPLETED", stage: 5, last_event_id: runId + ":5"})),
  ];
  const client = clientFixture(t, async (path, options) => {
    calls.push([path, options.headers["Last-Event-ID"] ?? "", options.headers.Accept]);
    assert.ok(simulate.length, "too many requests");
    return simulate.shift();
  });
  const frames = [], snapshots = [];
  await client.watchRun({onEvent: event => frames.push(event), onReadback: (snapshot, meta) => snapshots.push([snapshot.state, meta.resetCursor]),
    onError: error => assert.fail(error.message)});
  assert.deepEqual(calls, [[runPath + "/stream", "", "text/event-stream"], [runPath, "", "application/json"],
    [runPath + "/stream", runId + ":2", "text/event-stream"], [runPath, "", "application/json"]]);
  assert.deepEqual(frames.map(frame => frame.seq), [1, 2, 3, 4, 5]);
  assert.equal(frames[2].payload.text, literal);
  assert.deepEqual(frames[3].payload, {kind: "open_entity", entity_type: "recovery", id: proposalId, focus: "proposal"});
  assert.deepEqual(snapshots, [["WAITING_GO", false], ["COMPLETED", false]]);
});

test("SSE 409 resets to the authoritative watermark and HOLD stays live", async t => {
  const cursorValues = [];
  const responses = [json({error: "CURSOR_RESET"}, 409), json(run()),
    stream(frame(3, "run", {state: "HOLD", stage: 4, revision: 3}) + frame(4, "terminal", {state: "CANCELLED", code: "CANCELLED"})),
    json(run({state: "CANCELLED", last_event_id: runId + ":4"}))];
  const client = clientFixture(t, async (path, options) => {
    if (path.endsWith("/stream")) cursorValues.push(options.headers["Last-Event-ID"]);
    assert.ok(responses.length);
    return responses.shift();
  });
  const statuses = [], reset = [];
  await client.watchRun({lastEventId: runId + ":100", onEvent: event => statuses.push(event.payload.state),
    onReadback: (_, meta) => reset.push(meta.resetCursor), onError: error => assert.fail(error.message)});
  assert.deepEqual(statuses, ["HOLD", "CANCELLED"]);
  assert.deepEqual(reset, [true, false]);
  assert.deepEqual(cursorValues, [runId + ":100", runId + ":2"]);
});

test("hide, unmount and superseding subscriptions close in-flight readers and suppress old callbacks", async t => {
  const cancelled = [];
  let opened = 0;
  const bodies = [];
  const client = clientFixture(t, async () => {
    opened++;
    const index = opened;
    const body = new ReadableStream({cancel() { cancelled.push(index); }});
    bodies.push(body);
    return new Response(body, {headers: {"Cache-Control": "no-store", "Content-Type": "text/event-stream"}});
  });
  const ready = async index => {
    while (!bodies[index]?.locked) await new Promise(resolve => setImmediate(resolve));
  };
  const callbacks = {onEvent: () => assert.fail("late event"), onReadback: () => assert.fail("late snapshot"),
    onError: () => assert.fail("late error")};
  const first = client.watchRun(callbacks);
  await ready(0);
  const newer = client.watchRun(callbacks);
  await ready(1);
  await first;
  client.setContext({sessionVersion: 1, threadId, runId, visible: false});
  await newer;
  await assert.rejects(client.listThreads(), {name: "AbortError"});
  client.setContext({sessionVersion: 2, threadId, runId});
  const afterShow = client.watchRun(callbacks);
  await ready(2);
  client.dispose();
  await afterShow;
  assert.deepEqual(cancelled, [1, 2, 3]);
});

test("malformed or oversized SSE frames never deliver a partial action", async t => {
  for (const fragment of [
    frame(1, "action", {kind: "open_entity", entity_type: "recovery", id: "//outside.invalid", focus: "detail"}),
    frame(1, "step", {tool: "device_status", status: "OK", summary: "DEVICE_ONLINE", stage: 2, raw_prompt: "sensitive fixture"}),
    frame(1, "terminal", {state: "HOLD", code: "AUTHORITY_LOST"}),
    "data: " + "a".repeat(9_000) + "\n\n",
  ]) {
    const client = clientFixture(t, async () => stream(fragment));
    const failures = [];
    await client.watchRun({onEvent: () => assert.fail("unexpected frame"), onReadback: () => assert.fail("unexpected readback"),
      onError: error => failures.push(error.code)});
    assert.deepEqual(failures, ["INVALID_EVENT"]);
  }
});

test("HTTP revocation aborts other same-generation requests and reports once without raw messages", async t => {
  const hanging = deferred();
  const failures = [];
  const client = clientFixture(t, async path => {
    if (path === threadPath + "?limit=20") return hanging.promise;
    return json({error: "FORBIDDEN", message: "sensitive fixture"}, 403);
  }, {onAccessFailure: status => failures.push(status)});
  const old = client.getThread();
  await assert.rejects(client.getRun(), error => error.status === 403 && !error.message.includes("sensitive"));
  hanging.resolve(json(thread()));
  await assert.rejects(old, {name: "AbortError"});
  await assert.rejects(client.listThreads(), {name: "AbortError"});
  assert.deepEqual(failures, [403]);
});

test("JSON fetch rejects cacheable or oversized responses and never exposes opaque error codes", async t => {
  const responses = [
    json(run(), 200, {"Cache-Control": "max-age=120"}),
    json(run({unreachable: "x".repeat(128 * 1024)})),
    json({error: "SECRET_FIXTURE_TOKEN", message: "sensitive fixture"}, 503),
  ];
  const client = clientFixture(t, async () => responses.shift());
  await assert.rejects(client.getRun(), {code: "INVALID_RESPONSE"});
  await assert.rejects(client.getRun(), {code: "RESPONSE_TOO_LARGE"});
  await assert.rejects(client.getRun(), {code: "HTTP_ERROR"});
});

const queryID = "42d86e35-d471-4f97-b002-4f6fc20ba771";
const queryFilter = {field: "status", op: "eq", value: "online"};
const organization = {project_id: "fixture-project", org_node_id: "2".repeat(64), project_name: "合成项目", org_path: ["合成组织"]};

function queryTurn(extra = {}) {
  return {id: queryID, ordinal: 3, turn_kind: "query", status: "completed", created_at: timestamp, completed_at: timestamp,
    user_input: "查询在线设备", dataset_id: "devices.current",
    normalized_query: {action: "aggregate", dataset_id: "devices.current", dataset_version: 1, filters: [queryFilter]},
    display: {conditions: [{...queryFilter, origin: "inherited"}], scope_snapshot: "sentinel"},
    result_payload: {query_id: requestId, dataset_id: "devices.current", dataset_version: 1, metric_version: 1,
      result_status: "READY", observed_at: timestamp, filters: [queryFilter], has_more: false, totals: {device_count: 2},
      columns: [{field: "platform", label: "系统平台"}, {field: "device_count", label: "设备数量"}],
      rows: [{platform: "windows", device_count: 1}, {platform: "unknown", device_count: 1, token: "sentinel"}]}, ...extra};
}

test("standard query turns, cursor, grouped totals and card-action wire are verified without exposing extra metadata", async t => {
  const requests = [];
  const client = clientFixture(t, async (path, opts) => {
    requests.push([path, opts.body ? JSON.parse(opts.body) : undefined]);
    return path.endsWith("/queries") ? json(queryTurn()) : json({items: [queryTurn()], next_before: 3});
  });
  const page = await client.getTurns(threadId, {before: 12, limit: 10});
  assert.equal(page.next_before, 3);
  assert.equal(page.items[0].display.conditions[0].origin, "inherited");
  assert.deepEqual(page.items[0].result_payload.rows[1], {platform: "unknown", device_count: 1});
  assert.equal(JSON.stringify(page).includes("sentinel"), false);
  assert.equal((await client.startQuery({text: "", requestId, parent_ordinal: 2, organization})).status, "completed");
  assert.deepEqual(requests, [
    [threadPath + "/turns?limit=10&before=12", undefined],
    [threadPath + "/queries", {text: "", intent: "query", request_id: requestId, parent_ordinal: 2,
      organization: {project_id: organization.project_id, org_node_id: organization.org_node_id}}],
  ]);
});

test("masked, pending and malformed data results cannot expose a card model", async t => {
  const source = queryTurn({masked: true});
  let response = json({items: [source]});
  const client = clientFixture(t, async () => response);
  assert.deepEqual((await client.getTurns()).items[0], {id: queryID, ordinal: 3, turn_kind: "query", status: "completed",
    created_at: timestamp, completed_at: timestamp, masked: true});
  response = json({id: queryID, ordinal: 3, turn_kind: "query", status: "pending", created_at: timestamp}, 202);
  assert.equal((await client.startQuery({text: "查询在线设备", requestId})).status, "pending");
  const invalid = queryTurn();
  invalid.result_payload.rows[1].device_count = 25;
  response = json({items: [invalid]});
  await assert.rejects(client.getTurns(), {code: "INVALID_RESPONSE"});
  response = json({items: [queryTurn({ordinal: 5}), queryTurn()]});
  await assert.rejects(client.getTurns(), {code: "INVALID_RESPONSE"});
});

test("viewer and malformed query actions fail before a write", async t => {
  const client = clientFixture(t, async () => assert.fail("unexpected request"));
  for (const bad of [
    {text: "", clear_field: "org_node_id"},
    {text: "", parent_ordinal: 1, clear_field: "invented"},
    {text: "", parent_ordinal: 1, clear_field: "status", requery: true},
    {text: "远控", intent: "remote_select", parent_ordinal: 1},
    {parent_ordinal: 1, option_id: "arbitrary:javascript"},
    {parent_ordinal: 1, option_id: "platform:unknown"},
    {option_id: "action:list"},
    {parent_ordinal: 1, option_id: "action:list", text: "列出设备"},
    {parent_ordinal: 1, option_id: "action:list", organization},
    {parent_ordinal: 1, option_id: "action:list", intent: "remote_select"},
  ]) await assert.rejects(client.startQuery({...bad, requestId}), {status: 400});
  client.setContext({sessionVersion: 1, threadId, canWrite: false});
  await assert.rejects(client.startQuery({text: "查数", requestId}), {status: 403});
});

const recommendation = {id: "unknown_platform_list", label: "查看未上报或其他设备"};

function explanationTurn(extra = {}) {
  return {id: queryID, ordinal: 3, turn_kind: "query", status: "completed", created_at: timestamp, completed_at: timestamp,
    user_input: "这些设备没有系统平台类型吗？", dataset_id: "devices.current", recommendation_active: true,
    feedback_allowed: true, feedback_value: "helpful",
    display: {message: "上一轮共统计 39 台。", explanation: {schema_version: 1, source_ordinal: 2,
      recommendations: [recommendation, {id: "device_list", label: "查看设备明细"}]}}, ...extra};
}

test("recommendation submission carries the parent ordinal and exact action without hidden requests", async t => {
  const calls = [];
  const client = clientFixture(t, async (path, request) => {
    calls.push([path, request.method, JSON.parse(request.body)]);
    return json({id: queryID, ordinal: 4, turn_kind: "query", status: "pending", created_at: timestamp, parent_ordinal: 3}, 202);
  });
  const input = {requestId, parent_ordinal: 3, recommendation_id: recommendation.id};
  const child = await client.startQuery(input);
  assert.equal(child.status, "pending");
  assert.equal(child.parent_ordinal, 3);
  for (const invalid of [
    {parent_ordinal: 0}, {parent_ordinal: null}, {text: " "}, {text: "合成输入"}, {intent: "remote_select"},
    {recommendation_id: null}, {recommendation_id: "restart"}, {clear_field: "status"}, {requery: true},
    {organization}, {option_id: "action:list"},
  ]) await assert.rejects(client.startQuery({...input, ...invalid}), {status: 400});
  client.setContext({sessionVersion: 1, threadId, canWrite: false});
  await assert.rejects(client.startQuery(input), {status: 403});
  assert.deepEqual(calls, [[threadPath + "/queries", "POST", {
    request_id: requestId, intent: "query", parent_ordinal: 3, recommendation_id: recommendation.id, text: "",
  }]]);
});

test("completed explanations project the same text and bounded controls in live and history", async t => {
  let current = explanationTurn();
  const client = clientFixture(t, async path => path.endsWith("/queries") ? json({...current, surface: {ignored: true}}) : json({items: [current]}));
  assert.deepEqual(await client.startQuery({text: current.user_input, requestId}), current);
  assert.deepEqual((await client.getTurns()).items[0], current);

  current = explanationTurn({recommendation_active: false, feedback_allowed: false});
  const [history] = (await client.getTurns()).items;
  assert.equal(history.recommendation_active, false);
  assert.deepEqual(history.display.explanation.recommendations, current.display.explanation.recommendations);
  assert.equal(history.feedback_allowed, false);
  assert.equal(history.feedback_value, undefined);

  current = explanationTurn({feedback_allowed: "true", feedback_value: "invented"});
  const [withoutFeedback] = (await client.getTurns()).items;
  assert.equal(withoutFeedback.feedback_allowed, undefined);
  assert.equal(withoutFeedback.feedback_value, undefined);

  current = explanationTurn({masked: true});
  const [masked] = (await client.getTurns()).items;
  assert.deepEqual(masked, {id: queryID, ordinal: 3, turn_kind: "query", status: "completed", created_at: timestamp,
    completed_at: timestamp, masked: true});
});

test("unsupported explanation versions keep plain text and malformed current versions conceal only that turn", async t => {
  const ordinary = queryTurn({id: otherRun, ordinal: 4});
  let current = explanationTurn({display: {message: "下一版说明。", explanation: {schema_version: 2, future: "ignored"}}});
  const client = clientFixture(t, async () => json({items: [current, ordinary]}));
  const [future] = (await client.getTurns()).items;
  assert.deepEqual(future.display, {message: "下一版说明。"});
  assert.equal(future.recommendation_active, undefined);
  assert.equal(future.feedback_allowed, undefined);
  assert.equal(future.feedback_value, undefined);

  const {message, explanation} = explanationTurn().display;
  for (const malformed of [
    explanationTurn({status: "pending"}), explanationTurn({normalized_query: ordinary.normalized_query}),
    explanationTurn({result_payload: ordinary.result_payload}), explanationTurn({observed_at: timestamp}),
    explanationTurn({display: {message, explanation: null}}), explanationTurn({display: {message, explanation, choices: []}}),
    explanationTurn({display: {message: "不".repeat(201), explanation}}),
    explanationTurn({display: {message: "🧪".repeat(161), explanation}}),
    explanationTurn({display: {message: "两\n段", explanation}}),
    explanationTurn({display: {message: "方\u202e向", explanation}}),
    ...[
      {...explanation, schema_version: "1"}, {...explanation, source_ordinal: 3}, {...explanation, source_ordinal: 0},
      {...explanation, recommendations: null}, {...explanation, recommendations: [recommendation, recommendation]},
      {...explanation, recommendations: [...explanation.recommendations, {id: "device_status_summary", label: "查看状态"}]},
      {...explanation, recommendations: [{...recommendation, id: "restart"}]},
      {...explanation, recommendations: [{...recommendation, label: "多\n行"}]},
      {...explanation, recommendations: [{...recommendation, label: "内\u200b容"}]},
    ].map(value => explanationTurn({display: {message, explanation: value}})),
  ]) {
    current = malformed;
    const [invalid, next] = (await client.getTurns()).items;
    assert.equal(invalid.explanation_invalid, true);
    assert.equal(invalid.display, undefined);
    assert.equal(invalid.recommendation_active, undefined);
    assert.equal(invalid.feedback_value, undefined);
    assert.equal(next.result_payload.totals.device_count, 2);
  }
});

test("device cards accept display recommendations independently of explanation and feedback", async t => {
  const card = queryTurn();
  let current = {...card, display: {...card.display, recommendations: [recommendation]}, recommendation_active: true,
    feedback_allowed: true, feedback_value: "helpful"};
  const client = clientFixture(t, async () => json({items: [current]}));
  const [fresh] = (await client.getTurns()).items;
  assert.deepEqual(fresh.display.recommendations, [recommendation]);
  assert.equal(fresh.recommendation_active, true);
  assert.equal(fresh.feedback_allowed, undefined);
  assert.equal(fresh.feedback_value, undefined);

  current = {...current, display: {...card.display, recommendations: [recommendation, recommendation]}};
  const [invalid] = (await client.getTurns()).items;
  assert.equal(invalid.display.recommendations, undefined);
  assert.equal(invalid.recommendation_active, undefined);
  assert.equal(invalid.result_payload.totals.device_count, 2);

  current = card;
  const [legacy] = (await client.getTurns()).items;
  assert.equal(legacy.display.recommendations, undefined);
  assert.equal(legacy.recommendation_active, undefined);
});

test("intent clarification round-trips through fresh and historical DTOs with a reference-only action", async t => {
  const clarify = {id: queryID, ordinal: 3, turn_kind: "clarify", status: "completed",
    created_at: timestamp, completed_at: timestamp, user_input: "Android", clarification_active: true,
    display: {clarify_kind: "intent", message: "要查看 Android 总数还是设备明细？",
      choices: [{option_id: "action:aggregate", label: "查看统计总数"}, {option_id: "action:list", label: "查看设备明细"}]}};
  const requests = [];
  let current = clarify;
  const client = clientFixture(t, async (path, request) => {
    if (!path.endsWith("/queries")) return json({items: [current]});
    const body = JSON.parse(request.body);
    requests.push(body);
    return json(body.option_id ? queryTurn({ordinal: 4, parent_ordinal: 3}) : current);
  });
  const fresh = await client.startQuery({text: "Android", requestId});
  const [history] = (await client.getTurns()).items;
  assert.deepEqual(fresh, clarify);
  assert.deepEqual(history, clarify);
  const selected = await client.startQuery({requestId, parent_ordinal: 3, option_id: "action:aggregate"});
  assert.equal(selected.parent_ordinal, 3);
  assert.deepEqual(requests[1], {intent: "query", request_id: requestId, parent_ordinal: 3, option_id: "action:aggregate"});

  current = {...clarify, clarification_active: false};
  assert.equal((await client.getTurns()).items[0].clarification_active, false);
  current = {...clarify, masked: true};
  const [masked] = (await client.getTurns()).items;
  assert.equal(masked.masked, true);
  assert.equal(masked.display, undefined);
  assert.equal(masked.clarification_active, undefined);

  for (const invalid of [
    {...clarify, clarification_active: "true"},
    {...clarify, display: {...clarify.display, clarify_kind: "organization", options: [organization]}},
    {...clarify, display: {...clarify.display, options: [organization]}},
    {...clarify, normalized_query: queryTurn().normalized_query},
    {...clarify, display: {...clarify.display, choices: []}},
    {...clarify, display: {...clarify.display, choices: Array(5).fill(clarify.display.choices[0])}},
    {...clarify, display: {...clarify.display, choices: Array(2).fill(clarify.display.choices[0])}},
    {...clarify, display: {...clarify.display, choices: [{option_id: "action:invented", label: "打开"}]}},
    {...clarify, display: {...clarify.display, choices: [{option_id: "platform:unknown", label: "未知平台"}]}},
    {...clarify, display: {...clarify.display, choices: [{option_id: "action:list", label: "坏\n标签"}]}},
    {...clarify, display: {...clarify.display, choices: [{...clarify.display.choices[0], prompt: "unexpected"}]}},
  ]) {
    current = invalid;
    await assert.rejects(client.getTurns(), {code: "INVALID_RESPONSE"});
  }
});

test("organization clarification keeps its typed options and does not use intent activation", async t => {
  const clarify = queryTurn({turn_kind: "clarify", result_payload: undefined,
    display: {clarify_kind: "organization", options: [organization]}});
  let current = clarify;
  const client = clientFixture(t, async () => json({items: [current]}));
  assert.deepEqual((await client.getTurns()).items[0].display, clarify.display);
  current = {...clarify, clarification_active: true};
  await assert.rejects(client.getTurns(), {code: "INVALID_RESPONSE"});
  current = {...clarify, display: {options: [organization]}};
  await assert.rejects(client.getTurns(), {code: "INVALID_RESPONSE"});
});

test("fresh remote turns opt in to A2UI and only accept bounded, on-scope candidate projections", async t => {
  const result = queryTurn().result_payload;
  const filters = [queryFilter, {field: "platform", op: "eq", value: "macos"}];
  const candidate = {device_id: "candidate-1", name: "Fixture device", platform: "macos", status: "online",
    project_id: organization.project_id, org_node_id: organization.org_node_id, org_path: ["合成组织"]};
  const turn = queryTurn({turn_kind: "remote_select", remote_interactive: true,
    normalized_query: {action: "list", dataset_id: "devices.current", dataset_version: 1, filters, remote_selection: true},
    result_payload: {...result, filters, columns: [], rows: [candidate], totals: {device_count: 1}}});
  const surface = {version: "1.0", createSurface: {surfaceId: "jarvis-turn-" + queryID,
    catalogId: "deviceops:jarvis.console.v1", sendDataModel: false,
    components: [{id: "root", component: "DeviceCandidatePicker", turn: {"@path": "/turn"}}],
    dataModel: {turn: {ordinal: 3}}}};
  let body = {...turn, surface};
  const client = clientFixture(t, async (path, request) => {
    if (!path.endsWith("/queries")) return json({items: [body]});
    assert.equal(request.headers["X-DeviceOps-Jarvis-Surface"], "1.0");
    assert.equal(JSON.parse(request.body).intent, "query");
    return json(body);
  });
  const send = () => client.startQuery({text: "我想远程操作一台 macOS 设备", requestId});
  const live = await send();
  assert.equal(live.remote_interactive, true);
  assert.equal(live.surface_component, "DeviceCandidatePicker");
  assert.deepEqual(live.result_payload.rows[0], candidate);

  const [history] = (await client.getTurns()).items;
  for (const field of ["remote_interactive", "surface_component", "normalized_query", "result_payload", "user_input"]) {
    assert.equal(history[field], undefined);
  }
  body = structuredClone(body);
  body.surface.createSurface.components[0].turn["@path"] = "/turn/forbidden";
  const fallback = await send();
  assert.equal(fallback.surface_invalid, true);
  assert.equal(fallback.surface_component, undefined);
  assert.equal(fallback.remote_interactive, undefined);

  body = {...turn, surface, result_payload: {...turn.result_payload, rows: [{...candidate, platform: "unknown"}]}};
  await assert.rejects(send(), {code: "INVALID_RESPONSE"});
  body = {...turn, surface, result_payload: {...turn.result_payload, totals: {device_count: 5}, has_more: true,
    rows: Array.from({length: 4}, (_, index) => ({...candidate, device_id: "candidate-" + index}))}};
  await assert.rejects(send(), {code: "INVALID_RESPONSE"});
});

test("dataset denial preserves the session's history transport and applies only to query POSTs", async t => {
  const failures = [];
  let getStatus = 200;
  const client = clientFixture(t, async (path, {method}) => {
    if (method === "POST") {
      assert.equal(path, threadPath + "/queries");
      return json({error: "DATASET_FORBIDDEN", message: "synthetic-protected-detail"}, 403);
    }
    assert.match(path, /\/turns/);
    return getStatus === 200 ? json({items: []}) : json({error: "DATASET_FORBIDDEN"}, getStatus);
  }, {onAccessFailure: status => failures.push(status)});

  await assert.rejects(client.startQuery({text: "发布结果", requestId}),
    error => error.status === 403 && error.code === "DATASET_FORBIDDEN" && !error.message.includes("protected"));
  assert.deepEqual((await client.getTurns()).items, []);
  assert.deepEqual(failures, []);

  getStatus = 403;
  await assert.rejects(client.getTurns(), {status: 403, code: "DATASET_FORBIDDEN"});
  assert.deepEqual(failures, [403]);
});
