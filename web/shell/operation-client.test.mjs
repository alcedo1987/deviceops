import assert from "node:assert/strict";
import test from "node:test";
import * as client from "./operation-client.mjs";
import { operationReviewCases } from "../e2e/operation-review-fixtures.mjs";

const id = "00000000-0000-4000-8000-000000000001";
const key = "00000000-0000-4000-8000-000000000002";
const authz = "9007199254740994";
const version = "9223372036854775807";
const sha = "a".repeat(64);
const proof = { authz_version: authz, policy_version: version, preview_sha256: sha, preview_proof: "opaque.signature" };
const requestRoot = "/api/v1/ops/operation-requests";
const policyRoot = "/api/v1/ops/operation-review/policy";
const signal = new AbortController().signal;

function capture(t, response = { data: { request_id: id } }) {
  const requests = [];
  t.mock.method(globalThis, "fetch", async (path, options) => {
    requests.push({ path, ...options, parsed: options.body && JSON.parse(options.body) });
    return Response.json(response.data, { status: response.status || 200 });
  });
  return requests;
}

test("all typed candidates share a same-origin preview and precision-safe, idempotent submit", async t => {
  const calls = capture(t);
  for (const candidate of operationReviewCases) {
    await client.previewOperation(candidate, signal);
    await client.submitOperation(candidate, proof, signal, key);
    const [preview, submit] = calls.splice(0);
    assert.equal(preview.path, requestRoot + "/preview");
    assert.equal(preview.method, "POST");
    assert.deepEqual(preview.parsed, candidate);
    assert.equal(submit.path, requestRoot);
    assert.equal(submit.method, "POST");
    assert.deepEqual(submit.parsed, { ...candidate, expected_authz_version: authz, expected_policy_version: version,
      preview_sha256: sha, preview_proof: "opaque.signature" });
    assert.equal(submit.headers["Idempotency-Key"], key);
    for (const call of [preview, submit]) {
      assert.equal(call.mode, "same-origin");
      assert.equal(call.credentials, "same-origin");
      assert.equal(call.cache, "no-store");
      assert.equal(call.redirect, "error");
      assert.equal(call.signal, signal);
      assert.equal(call.headers["Content-Type"], "application/json");
    }
  }
});

test("decision actions and policy publication pass exactly one key and canonical string revisions", async t => {
  const calls = capture(t);
  const decision = { expected_revision: version, snapshot_sha256: sha, reason: "本机合成" };
  await client.confirmOperation(id, decision, signal, key);
  await client.approveOperation(id, decision, signal, key);
  await client.rejectOperation(id, decision, signal, key);
  await client.withdrawOperation(id, { expected_revision: version, reason: "withdraw" }, signal, key);
  const policy = { expected_policy_version: version, expected_authz_version: authz,
    defaults: [], rules: [{ id: "opaque", node_id: "" }], protection_sets: [{ id: "opaque", name: "", members: [] }], reason: "policy" };
  await client.publishOperationPolicy(policy, signal, key);
  assert.deepEqual(calls.map(call => [call.method, call.path, call.parsed]), [
    ["POST", `${requestRoot}/${id}/confirm`, decision],
    ["POST", `${requestRoot}/${id}/decision`, { ...decision, decision: "approve" }],
    ["POST", `${requestRoot}/${id}/decision`, { ...decision, decision: "reject" }],
    ["POST", `${requestRoot}/${id}/withdraw`, { expected_revision: version, reason: "withdraw" }],
    ["PUT", policyRoot, policy],
  ]);
  assert.ok(calls.every(call => call.headers["Idempotency-Key"] === key));
  for (const invalid of [Number(authz), "0", "01", "+1", "9223372036854775808"]) {
    assert.throws(() => client.approveOperation(id, { ...decision, expected_revision: invalid }, signal, key), { status: 400 });
  }
  assert.throws(() => client.operationDetail("../../auth/whoami", signal), { status: 400 });
});

test("listing and target cursors remain bounded to the intended relative URL", async t => {
  const calls = capture(t);
  await client.listOperations({ view: "assigned_to_me", cursor: "c&state=injected", limit: 10, other: true }, signal);
  await client.operationTargets(id, { limit: 4, cursor: "sign.ed", kind: "reboot" }, signal);
  await client.operationDetail(id, signal);
  await client.readOperationPolicy(version, signal);
  await client.operationPolicyAudit(version, signal);
  await client.operationPolicyDevice("opaque?=", signal);
  await client.simulateOperationPolicy({ verb: "reboot.batch", synthetic_count: 5 }, signal);
  assert.deepEqual(calls.map(call => call.path), [
    requestRoot + "?view=assigned_to_me&limit=10&cursor=c%26state%3Dinjected",
    `${requestRoot}/${id}/targets?limit=4&cursor=sign.ed`, `${requestRoot}/${id}`,
    policyRoot + "/versions/" + version, policyRoot + "/audit?before=" + version,
    policyRoot + "/protection-sets?device_id=opaque%3F%3D", policyRoot + "/simulate",
  ]);
  assert.equal(client.operationRequestHref(id), "/dashboard/recovery-preview?view=operations&tab=approvals&id=" + id);
});

test("authorization errors expose stable codes, never server detail; cancelled reads reject even on a late response", async t => {
  capture(t, { status: 403, data: { error: "OPERATION_SELF_APPROVAL_FORBIDDEN", message: "hidden synthetic id" } });
  await assert.rejects(client.operationDetail(id, signal), error => {
    assert.equal(error.status, 403);
    assert.match(client.operationErrorMessage(error), /另一位/);
    assert.doesNotMatch(error.message, /hidden/);
    return true;
  });
  const controller = new AbortController();
  globalThis.fetch.mock.mockImplementation(async () => {
    controller.abort();
    return Response.json({ device_ids: ["late sensitive target"] });
  });
  await assert.rejects(client.operationDetail(id, controller.signal), { name: "AbortError" });
});

test("Release batch progress and pause are not submitted as new review requests", async t => {
  const calls = capture(t);
  globalThis.fetch.mock.mockImplementationOnce(async (url, options) => {
    assert.equal(url, "/api/v1/ops/releases/" + id + "/batches/" + key + "/push");
    assert.equal(options.headers["Idempotency-Key"], key);
    assert.deepEqual(JSON.parse(options.body), { confirm_task_name: "" });
    return Response.json({ batch_id: key, total_devices: 1, success_count: 1, fail_count: 0, skipped_count: 0 });
  });
  const pushed = await client.pushOperationReleaseBatch(id, key, "", signal, key);
  assert.equal(pushed.success_count, 1);
  await assert.rejects(client.pauseOperationRelease(id, signal, key), { code: "INVALID_RELEASE_RECEIPT" });
  assert.equal(calls[0].path, "/api/v1/ops/releases/" + id + "/pause");
});
