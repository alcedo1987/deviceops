import assert from "node:assert/strict";
import test from "node:test";
import {
  approveRecoveryProposal, checkRecoveryHealth, createRecoveryProposal, dispatchRecoveryProposal, loadRecoveryQueue,
  loadRecoveryRecord, recoveryPath, recoveryWriteFailure, submitRecoveryHealth,
} from "./recovery-data.mjs";

const id = "11111111-1111-4111-8111-111111111111";
const command = "22222222-2222-4222-8222-222222222222";
const device = "terminal-001";
const sha = "a".repeat(64);
const actor = "human-operator";
const expiry = "2026-11-25T02:03:04.123Z";
const record = { id, device_id: device, proposal_sha256: sha, action: "reboot", state: "PROPOSED", expires_at: expiry };
const material = { verified: true, sha256: sha, json: { id, device_id: device, action: "reboot",
  reason: "合成恢复提案", expires_at: expiry } };
const attempt = { job_id: id, device_id: device, command_id: command, proposal_sha256: sha, state: "EFFECT_UNKNOWN" };
const sig = { originalBase64: "original", signatureBase64: "signature", json: { job_id: id, device_id: device,
  command_id: command, proposal_sha256: sha, verdict: "HEALTHY", key_id: "observer-1", observed_at: 3,
  boot_before: 1, boot_after: 2, evidence_sha256: "b".repeat(64) } };
const signal = new AbortController().signal;

test("recovery list reads a bounded authorized window and slices without false totals", async () => {
  const projection = await loadRecoveryQueue({ filters: { offset: 10000, size: 10, state: "APPROVED" } }, signal, async path => {
    assert.equal(path, "/recovery?offset=10000");
    return { offset: 10000, jobs: Array.from({ length: 11 }, (_, n) =>
      ({ ...record, id: `11111111-1111-4111-8111-${String(n).padStart(12, "0")}` })) };
  });
  assert.deepEqual(projection, { items: [], hasNext: false, capped: true });
});

test("execution read requires a real scoped detail and corroborates the object", async () => {
  assert.deepEqual(await loadRecoveryRecord(id, signal, async path => {
    assert.equal(path, recoveryPath(id));
    return record;
  }), { record, execution: null });
  const full = { ...record, state: "APPROVED", execution: attempt };
  assert.deepEqual(await loadRecoveryRecord(id, signal, async path => path.endsWith("/execution") ? attempt : full),
    { record: full, execution: attempt });
  const forged = { ...attempt, state: "VERIFIED" };
  const value = await loadRecoveryRecord(id, signal, async path => path.endsWith("/execution") ? forged : full);
  assert.equal(value.execution, null);
  assert.match(value.executionError.message, /不一致/);
  await assert.rejects(loadRecoveryRecord(id, signal, async path => {
    if (!path.endsWith("/execution")) return full;
    throw Object.assign(new Error("forbidden"), { status: 403 });
  }), { status: 403 });
});

test("recovery creates only one named device proposal and approvals bind a currently verified original", async () => {
  await createRecoveryProposal(device, " 测试理由 ", 900, signal, async (path, _, body) => {
    assert.equal(path, "/recovery");
    assert.deepEqual(body, { device_id: device, action: "reboot", reason: "测试理由", ttl_seconds: 900 });
    return record;
  });
  await assert.rejects(approveRecoveryProposal(record, { ...material, verified: false }, actor, signal, () => assert.fail()), /核对原件/);
  await assert.rejects(approveRecoveryProposal(record, { ...material, json: { ...material.json, device_id: "different" } },
    actor, signal, () => assert.fail()), /不一致/);
  const approved = await approveRecoveryProposal(record, material, actor, signal, async (path, _, body) => {
    assert.equal(path, recoveryPath(id) + "/approve");
    assert.deepEqual(body, { proposal_sha256: sha });
    return { ...record, state: "APPROVED", approved_by: actor };
  });
  assert.equal(approved.approved_by, actor);
  await assert.rejects(approveRecoveryProposal(record, material, actor, signal, async () =>
    ({ ...record, state: "APPROVED", approved_by: "other" })), { uncertain: true });
});

test("dispatch and independent evidence preserve distinct state transitions", async () => {
  const approved = { ...record, state: "APPROVED" };
  const queued = await dispatchRecoveryProposal(approved, signal, async (path, _, body) => {
    assert.equal(path, recoveryPath(id) + "/dispatch");
    assert.deepEqual(body, { proposal_sha256: sha });
    return { ...attempt, state: "QUEUED" };
  });
  await assert.rejects(submitRecoveryHealth(approved, queued, sig, signal, () => assert.fail()), /预检/);
  assert.throws(() => checkRecoveryHealth({ ...sig.json, command_id: id }, approved, attempt), /不一致/);
  const verified = await submitRecoveryHealth(approved, attempt, sig, signal, async (path, _, body) => {
    assert.equal(path, recoveryPath(id) + "/health");
    assert.deepEqual(body, { original: "original", signature: "signature" });
    return { ...attempt, state: "VERIFIED", health_at: expiry, health_actor: actor, health_key_id: sig.json.key_id };
  });
  assert.equal(verified.state, "VERIFIED");
  assert.equal(recoveryWriteFailure(new TypeError("transport")).reconcile, true);
  assert.equal(recoveryWriteFailure({ status: 409 }).reconcile, true);
});
