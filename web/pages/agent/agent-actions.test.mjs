import assert from "node:assert/strict";
import test from "node:test";
import { consoleHref } from "../../shell/route.mjs";
import { readIncident } from "../jarvis/incident-data.mjs";
import { loadRecoveryRecord } from "../jarvis/recovery-data.mjs";
import { agentActionLink, handleAgentActionError, openAgentAction } from "./agent-actions.mjs";

const id = "a1a20000-2401-4700-9100-000000000001";
const runID = "b2b30000-2401-4700-9100-000000000002";
const session = {
  identity: { user_id: "fixture", role: "viewer", actions: ["device.read", "governance.read", "agent.thread.read"] },
  modules: { unified: true, agentChat: true, businessJarvis: true, management: true },
  capabilities: { agent_chat: true, incidents: true, recovery: true, canary: true, shadow_oncall: true },
};
const openEntity = (entity_type, objectID = id) => ({ kind: "open_entity", entity_type, id: objectID });

test("fixed actions read their actual authorized detail path only on selection", async () => {
  const signal = new AbortController().signal;
  for (const [entity, objectID, view, tab, path, result] of [
    ["device", "合成终端:02", "devices", "running", "合成终端:02", { id: "合成终端:02" }],
    ["incident", id, "events", null, "/incidents/" + id, { incident: { id } }],
    ["recovery", id, "recovery", null, "/recovery/" + id, { id }],
    ["shadow", id, "shadow", "events", "/shadow/events/" + id, { id }],
    ["canary", id, "canary", null, "/canary/" + id, { id }],
    ["agent", id, "agent", null, "/agent/threads/" + id, { id }],
  ]) {
    const action = { ...openEntity(entity, objectID), v: 1, run_id: runID, seq: 2, focus: "detail" };
    const expected = consoleHref(view, tab, { [entity === "device" ? "device_id" : "id"]: objectID });
    const trace = [];
    const read = async (target, requestSignal) => {
      assert.equal(requestSignal, signal);
      trace.push(target);
      return result;
    };
    assert.equal(agentActionLink(action, session)?.href, expected);
    assert.deepEqual(trace, []);
    assert.equal(await openAgentAction(action, session, signal, href => trace.push(href), { readDevice: read, readJarvis: read }), true);
    assert.deepEqual(trace, [path, expected]);
  }
});

test("action URL, selector, alias, malformed envelope and missing authority fail closed", async () => {
  const signal = new AbortController().signal;
  const readJarvis = () => assert.fail("untrusted action attempted a detail request");
  const navigate = () => assert.fail("untrusted action attempted navigation");
  for (const action of [
    { ...openEntity("recovery"), url: "https://outside.invalid" },
    { ...openEntity("recovery"), href: "//outside.invalid" },
    { ...openEntity("recovery"), selector: "#unsafe" },
    { ...openEntity("recovery"), focus: "[data-action='dispatch']" },
    { ...openEntity("recovery"), kind: "open_url" },
    { ...openEntity("recovery"), v: 1, run_id: runID },
    { ...openEntity("recovery"), v: 1, run_id: runID, seq: 0 },
    { ...openEntity("recovery"), v: 1, run_id: runID + "\n", seq: 1 },
    openEntity("recovery", id + "&tab=rules"), openEntity("agent", "00000000-0000-0000-0000-000000000000"),
    openEntity("incidents"), openEntity("events"), openEntity("__proto__"),
  ]) {
    assert.equal(agentActionLink(action, session), null);
    assert.equal(await openAgentAction(action, session, signal, navigate, { readJarvis }), false);
  }
  for (const access of [
    { ...session, modules: { ...session.modules, agentChat: false } },
    { ...session, modules: { ...session.modules, profileOnly: true } },
    { ...session, modules: { ...session.modules, businessJarvis: false } },
    { ...session, capabilities: { ...session.capabilities, recovery: false } },
    { ...session, identity: { ...session.identity, actions: [] } },
  ]) assert.equal(await openAgentAction(openEntity("recovery"), access, signal, navigate, { readJarvis }), false);
});

test("detail denial, response mismatch and stale account completion never navigate", async () => {
  const navigate = () => assert.fail("unverified detail attempted navigation");
  const controller = new AbortController();
  const action = openEntity("recovery");
  const forbidden = Object.assign(new Error("fixture Scope denial"), { status: 403 });
  await assert.rejects(openAgentAction(action, session, controller.signal, navigate, {
    readJarvis: async () => { throw forbidden; },
  }), error => error === forbidden);
  await assert.rejects(openAgentAction(action, session, controller.signal, navigate, {
    readJarvis: async () => ({ id: runID }),
  }), /关联详情无法核对/);
  let complete;
  const awaiting = openAgentAction(action, session, controller.signal, navigate, {
    readJarvis: () => new Promise(resolve => { complete = resolve; }),
  });
  controller.abort();
  complete({ id });
  assert.equal(await awaiting, false);
});

test("only a current action 401 or 403 reaches the session authority handler", () => {
  for (const status of [401, 403, 404, 409, 500, undefined]) {
    const controller = new AbortController();
    const report = [], notice = [];
    handleAgentActionError({ status }, controller.signal, value => report.push(value), () => notice.push(true));
    assert.deepEqual(report, status === 401 || status === 403 ? [status] : []);
    assert.deepEqual(notice, [true]);
    controller.abort();
    handleAgentActionError({ status }, controller.signal, () => assert.fail("stale session callback"),
      () => assert.fail("stale action notice"));
  }
  const controller = new AbortController();
  handleAgentActionError({ status: 403 }, controller.signal, () => controller.abort(),
    () => assert.fail("session invalidation was followed by a stale action notice"));
});

test("incident and recovery retain Agent provenance when the server hides the thread reference", async () => {
  const signal = new AbortController().signal;
  const incident = { incident: { id, title: "合成事件", device_id: "fixture-A", revision: 1 }, device: { id: "fixture-A" }, diagnostic_logs: [] };
  const recovery = { id, device_id: "fixture-A", action: "reboot", state: "PROPOSED", proposal_sha256: "a".repeat(64) };
  for (const agent_source of [
    { kind: "agent_draft", thread_id: runID },
    { kind: "agent_draft" },
    { kind: "agent_draft", thread_id: "00000000-0000-0000-0000-000000000000" },
    { kind: "agent_draft", thread_id: "//outside.invalid" },
  ]) {
    const source = {
      label: "Agent 调查起草（LangGraph）",
      href: agent_source.thread_id === runID ? consoleHref("agent", null, { id: runID }) : null,
    };
    const details = await readIncident(id, signal, async () => ({ ...incident, agent_source }));
    const proposal = await loadRecoveryRecord(id, signal, async () => ({ ...recovery, agent_source }));
    assert.deepEqual(details.agentSource, source);
    assert.deepEqual(proposal.agentSource, source);
    assert.equal(proposal.record.proposal_sha256, recovery.proposal_sha256);
  }
  assert.equal((await readIncident(id, signal, async () => ({ ...incident, agent_source: { kind: "unknown", thread_id: runID } }))).agentSource, undefined);
});
