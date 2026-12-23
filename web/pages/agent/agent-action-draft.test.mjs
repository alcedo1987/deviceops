import { createHash, webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  createAgentActionDraftClient, createDraftRequestScope, draftCreateFields, draftReadbackDisposition, draftWindows, inspectDraftReason,
} from "./agent-action-draft.mjs";

const origin = "http://127.0.0.1:9090";
const threadID = "b5ac8474-40be-4ff8-ac6d-14849dbb841a";
const draftID = "868743f2-f2aa-4124-8964-6b56dbc28dad";
const jobID = "bb943335-a3b2-451e-bd9e-f0b3790f376e";
const commandID = "dbf2eacd-3282-4fdc-ad9a-6782b71facc7";
const requestID = "2ad5d698-5a96-4334-b220-16627cae1887";
const path = "/api/v1/ops/jarvis/agent/threads/" + threadID + "/action-drafts";
const t0 = "2026-12-07T08:00:00.123456Z";
const expires = "2026-12-07T08:05:00.123456Z";
const proposalExpires = "2026-12-07T08:07:00.123456Z";
const proposal = {
  id: jobID, device_id: "chrome-reboot-1", action: "reboot",
  reason: "Operator-confirmed Jarvis action draft", expires_at: proposalExpires,
  evidence_refs: ["jarvis:action-draft:" + draftID],
};
const utf8Bytes = text => Buffer.from(text, "utf8");
const hex = bytes => createHash("sha256").update(bytes).digest("hex");
const proposalBytes = utf8Bytes(JSON.stringify(proposal, null, 1));
const proof = Buffer.alloc(40, 3).toString("base64url");
const snapshot = {
  schema_version: 1, draft_id: draftID, action: "controlled_reboot", risk: "R1", parameters: { force: false },
  target: {
    device_id: proposal.device_id, display_name: "测试设备", platform: "windows", project_id: "fixture",
    org_node_id: "1".repeat(64), enrollment_id: "42", enrollment_generation: t0,
  },
  frozen_at: t0, expires_at: expires, proposal_expires_at: proposalExpires,
  proposal_sha256: hex(proposalBytes), proposal_base64: proposalBytes.toString("base64"),
  impact: "设备会短时不可用。", stop_conditions: ["授权已变更", "草稿期限已过"], reconciliation: "读取独立健康核销。",
};
const snapshotText = JSON.stringify(snapshot, null, 2) + "\n";
const draft = {
  draft_id: draftID, action: snapshot.action, risk: snapshot.risk, state: "DRAFTED", revision: 2,
  target: { device_id: snapshot.target.device_id, name: snapshot.target.display_name, platform: snapshot.target.platform },
  expires_at: expires, proposal_expires_at: proposalExpires,
  snapshot_sha256: hex(utf8Bytes(snapshotText)), proposal_sha256: snapshot.proposal_sha256,
  allowed_actions: ["preview", "cancel", "confirm"],
};
const capabilities = { read: true, create: true, preview: true, cancel: true, confirm: true };
const list = { drafts: [draft], capabilities, server_time: t0 };
const receipt = {
  draft_id: draftID, state: "DISPATCHED", revision: 4, recovery_job_id: jobID,
  command_id: commandID, gate_generation: 1, queued_at: "2026-12-07T08:04:55.123456Z",
  dispatch_expires_at: "2026-12-07T08:06:55.123456Z",
};
const signal = () => new AbortController().signal;

function reply(url, content, {
  status = 200, headers = {}, responseUrl = origin + url, redirected = false, isJSON = true,
} = {}) {
  const response = new Response(isJSON ? JSON.stringify(content) : content, {
    status, headers: { "Cache-Control": "no-store", "Content-Type": "application/json; charset=utf-8", ...headers },
  });
  Object.defineProperties(response, { url: { value: responseUrl }, redirected: { value: redirected } });
  return response;
}

const clientWith = read => createAgentActionDraftClient(threadID, { read, origin, crypto: webcrypto, now: () => 1000 });

function snapshotReply(url, text = snapshotText, extra = {}) {
  return reply(url, text, { isJSON: false, headers: {
    "X-Jarvis-Snapshot-SHA256": draft.snapshot_sha256, "X-Jarvis-Proposal-SHA256": draft.proposal_sha256,
    "X-Jarvis-Preview-Proof": proof, ...extra,
  } });
}

test("3C draft protocol accepts only bounded canonical no-store same-origin transactions", async () => {
  const recorded = [];
  const client = clientWith((url, request) => {
    recorded.push([url, request]);
    if (url === path + "/" + draftID) return reply(url, { ...draft, server_time: t0 });
    if (url === path + "/" + draftID + "/cancel") return reply(url, {
      ...draft, state: "CANCELLED", revision: 3, snapshot_sha256: undefined, proposal_sha256: undefined, allowed_actions: [],
    });
    return reply(url, request.method === "POST" ? draft : list, { status: request.method === "POST" ? 201 : 200 });
  });
  const page = await client.list(signal());
  assert.deepEqual(page.capabilities, capabilities);
  assert.equal(page.clock.started, 1000);
  assert.equal(page.drafts[0].draft_id, draftID);
  assert.equal((await client.get(draftID, signal())).draft.draft_id, draftID);
  const fields = { input: "起草受控重启", target_id: proposal.device_id };
  await client.create(fields, requestID, signal());
  await client.cancel(draft, requestID, signal());
  assert.deepEqual(recorded.map(([url, request]) => [url, request.method]), [
    [path, "GET"], [path + "/" + draftID, "GET"], [path, "POST"], [path + "/" + draftID + "/cancel", "POST"],
  ]);
  for (const [, request] of recorded) {
    assert.equal(request.redirect, "error");
    assert.equal(request.mode, "same-origin");
    assert.equal(request.credentials, "same-origin");
    assert.equal(request.cache, "no-store");
    assert.equal(request.headers.Authorization, undefined);
    if (request.method === "POST") assert.equal(request.headers["Idempotency-Key"], requestID);
  }
  assert.deepEqual(JSON.parse(recorded[2][1].body), { ...fields, request_id: requestID });
  assert.deepEqual(JSON.parse(recorded[3][1].body), { expected_revision: 2 });

  for (const invalid of [draftID.toUpperCase(), "..", "%2f" + draftID, "00000000-0000-0000-0000-000000000000"]) {
    assert.throws(() => createAgentActionDraftClient(invalid, { origin }), { kind: "protocol" });
    await assert.rejects(client.get(invalid, signal()), { kind: "protocol" });
  }
  await assert.rejects(client.create({ ...fields, force: false }, requestID, signal()), { kind: "protocol" });
  await assert.rejects(client.cancel(draft, "contains a space", signal()), { kind: "protocol" });
  assert.equal(recorded.length, 4, "invalid locators and requests never get sent");
  assert.deepEqual(draftCreateFields("柜台 01", "起草受控重启", true), { input: "起草受控重启", target_name: "柜台 01" });
  for (const target of ["所有设备", draftID.toUpperCase(), "win-*", "w1,w2"]) {
    assert.equal(draftCreateFields(target, fields.input), null);
  }
  assert.equal(draftCreateFields(proposal.device_id, "force reboot"), null);
  assert.deepEqual(draftCreateFields(proposal.device_id, "reboot selected device"),
    { input: "reboot selected device", target_id: proposal.device_id });
  assert.equal(draftCreateFields(proposal.device_id, "force reboot for all devices"), null);

  for (const entry of [
    url => reply(url, list, { redirected: true }),
    url => reply(url, list, { responseUrl: "https://example.invalid" + url }),
    url => reply(url, list, { headers: { "Cache-Control": "private" } }),
    url => reply(url, list, { headers: { "Content-Type": "text/plain" } }),
    url => reply(url, list, { headers: { "Content-Length": "1000000" } }),
    url => reply(url, " ".repeat(256 * 1024 + 1), { isJSON: false }),
    url => reply(url, { ...list, server_time: "2026-02-31T08:00:00Z" }),
    url => reply(url, { ...list, drafts: [{ ...draft, allowed_actions: ["approve"] }] }),
    url => reply(url, { ...list, drafts: [{ ...draft, snapshot_sha256: "?" }] }),
    url => reply(url, { ...list, drafts: [{ ...draft, state: "SUCCESS" }] }),
    url => reply(url, { ...list, capabilities: { ...capabilities, approve: true } }),
  ]) await assert.rejects(clientWith(entry).list(signal()), { kind: "protocol" });
});

test("3C draft preview independently verifies original snapshot and proposal bytes", async () => {
  const response = snapshotReply(path + "/" + draftID + "/preview");
  const realRead = response.arrayBuffer.bind(response);
  let reads = 0;
  response.arrayBuffer = () => { reads++; return realRead(); };
  const material = await clientWith(() => response).preview(draft, signal());
  assert.equal(reads, 1);
  assert.equal(material.view.snapshotSHA, hex(utf8Bytes(snapshotText)));
  assert.equal(material.view.proposalSHA, hex(proposalBytes));
  assert.equal(material.view.impact, snapshot.impact);
  assert.deepEqual(material.view.stopConditions, snapshot.stop_conditions);
  assert.equal(material.proof, proof);
  assert.doesNotMatch(JSON.stringify(material.view), new RegExp(proof));
  assert.equal(Object.keys(material.view).some(key => /base64|token|proof|bytes/i.test(key)), false);
});

test("3C draft preview fails closed for altered bytes headers schema and missing proof", async () => {
  async function failed(text, headers, source = draft) {
    const url = path + "/" + draftID + "/preview";
    await assert.rejects(clientWith(() => snapshotReply(url, text, headers)).preview(source, signal()), { kind: "protocol" });
  }
  await failed(snapshotText.trim());
  await failed(snapshotText, { "X-Jarvis-Snapshot-SHA256": "0".repeat(64) });
  await failed(snapshotText, { "X-Jarvis-Proposal-SHA256": "0".repeat(64) });
  await failed(snapshotText, { "X-Jarvis-Preview-Proof": "" });
  const bytesChanged = JSON.stringify({ ...snapshot, proposal_base64: Buffer.from("altered original").toString("base64") });
  const newSHA = hex(utf8Bytes(bytesChanged));
  await failed(bytesChanged, { "X-Jarvis-Snapshot-SHA256": newSHA }, { ...draft, snapshot_sha256: newSHA });
  for (const fragment of [
    { schema_version: 2 }, { action: "shutdown" }, { risk: "R2" }, { parameters: { force: true } }, { draft_id: threadID },
    { target: { ...snapshot.target, device_id: "other" } },
    { target: { ...snapshot.target, org_node_id: "unknown" } },
    { frozen_at: "2026-12-07T08:00:00.123455Z" },
    { proposal_expires_at: expires }, { expires_at: proposalExpires },
  ]) {
    const text = JSON.stringify({ ...snapshot, ...fragment });
    const sha = hex(utf8Bytes(text));
    await failed(text, { "X-Jarvis-Snapshot-SHA256": sha }, { ...draft, snapshot_sha256: sha });
  }
});

test("3C draft reasons and two server-clock windows enforce exact Unicode and time boundaries", () => {
  assert.deepEqual(inspectDraftReason("  🔧  "), { reason: "🔧", count: 1, valid: true });
  assert.equal(inspectDraftReason("🔧".repeat(240)).valid, true);
  assert.equal(inspectDraftReason("🔧".repeat(241)).valid, false);
  for (const value of ["", "\nreview", "a\u007fb", "a\u0080b", "a\u0000", "\ud800"]) {
    assert.equal(inspectDraftReason(value).valid, false, JSON.stringify(value));
  }
  const finalConfirm = { millis: Date.parse(expires) - 1, started: 1000 };
  assert.equal(draftWindows(draft, finalConfirm, 1000).confirm, 1);
  assert.equal(draftWindows(draft, finalConfirm, 1001).confirm, 0);
  const queued = { ...draft, ...receipt, dispatch_state: "QUEUED" };
  const finalClaim = { millis: Date.parse(receipt.dispatch_expires_at) - 2001, started: 1000 };
  assert.deepEqual(draftWindows(queued, finalClaim, 1000), { confirm: 0, claim: 2001, claimable: true });
  assert.deepEqual(draftWindows(queued, finalClaim, 1001), { confirm: 0, claim: 2000, claimable: false });
  assert.deepEqual(draftWindows(queued, finalClaim, 3001), { confirm: 0, claim: 0, claimable: false });
  assert.equal(draftWindows({ ...queued, dispatch_state: "EFFECT_UNKNOWN" }, finalClaim, 1000).claimable, false);
});

test("3C confirmation recovery permits only the original key after transport and authoritative readback", async () => {
  const posted = [];
  const client = clientWith((url, request) => {
    if (request.method === "GET") return reply(url, { ...draft, server_time: t0 });
    posted.push([request.headers["Idempotency-Key"], JSON.parse(request.body)]);
    if (posted.length === 1) throw new TypeError("Failed to fetch");
    if (posted.length === 2) return reply(url, receipt, { status: 202 });
    return reply(url, { error: "DRAFT_USED", message: "opaque" }, { status: 409 });
  });
  const attempt = {
    draftID, revision: draft.revision, snapshotSHA: draft.snapshot_sha256,
    proposalSHA: draft.proposal_sha256, key: requestID, retryable: true,
  };
  await assert.rejects(client.confirm(draft, proof, "授权理由", attempt.key, signal()), { kind: "transport" });
  const readback = await client.get(draftID, signal());
  assert.equal(draftReadbackDisposition(attempt, readback.draft, readback.clock, true, 1000), "retry");
  assert.equal(draftReadbackDisposition(attempt, readback.draft, readback.clock, false, 1000), "review");
  for (const change of [{ state: "UNKNOWN_NEEDS_RECONCILE" }, { revision: 3 }, { snapshot_sha256: "0".repeat(64) }]) {
    assert.equal(draftReadbackDisposition(attempt, { ...draft, ...change }, readback.clock, true, 1000), "closed");
  }
  const rotatedProof = Buffer.alloc(40, 4).toString("base64url");
  assert.deepEqual(await client.confirm(readback.draft, rotatedProof, "授权理由", attempt.key, signal()), receipt);
  assert.equal(posted[0][0], posted[1][0]);
  assert.deepEqual({ ...posted[0][1], preview_proof: rotatedProof }, posted[1][1]);
  await assert.rejects(client.confirm(readback.draft, rotatedProof, "授权理由", attempt.key, signal()),
    { kind: "server", status: 409, code: "DRAFT_USED" });
});

test("3C draft scope aborts requests and forgets sensitive state on reset", async () => {
  const scope = createDraftRequestScope();
  const ticket = scope.begin();
  const client = clientWith((_url, request) => new Promise((resolve, reject) => {
    request.signal.addEventListener("abort", () => reject(request.signal.reason), { once: true });
  }));
  scope.setProof(proof);
  const waiting = client.preview(draft, ticket.signal);
  assert.equal(scope.begin(), null, "explicit double click while a draft request is pending is fenced");
  scope.reset();
  await assert.rejects(waiting, { name: "AbortError" });
  assert.equal(scope.proof(), undefined);
  assert.equal(scope.has(ticket), false);
  const next = scope.begin();
  scope.finish(ticket);
  assert.equal(scope.has(next), true);

  const source = path => readFileSync(new URL(path, import.meta.url), "utf8");
  const implementation = source("./agent-action-draft.mjs") + source("./AgentActionDrafts.jsx");
  assert.doesNotMatch(implementation, /localStorage|sessionStorage|indexedDB|URLSearchParams|console\./);
  assert.match(implementation, /visibilitychange/);
  assert.match(implementation, /sessionSignal\?\.addEventListener\("abort"/);
  assert.match(implementation, /reportAccessFailure\?\.\(error\.status\)/);
  assert.match(source("./AgentConsole.jsx"), /key=\{JSON.stringify\(\[session.version, threadID\]\)\}/);
});

test("3C existing governance recovery and A2UI authorization remain independent", () => {
  const source = path => readFileSync(new URL(path, import.meta.url), "utf8");
  assert.match(source("../jarvis/GovernanceReviewUI.jsx"),
    /hasAction\(session\.identity, "governance\." \+ domain \+ "\.write"\)/);
  assert.match(source("../jarvis/Recovery.jsx"),
    /hasAction\(identity, "governance\.recovery\.write"\)/);
  assert.doesNotMatch(source("./agent-turn-surface.mjs") + source("./agent-actions.mjs"),
    /action-drafts|controlled_reboot|Idempotency-Key/);
});
