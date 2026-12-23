import assert from "node:assert/strict";
import test from "node:test";
import {
  approvalActions, mustClearApproval, operationErrorText, operationReason, operationTargetChanges, operationViewUsable,
  policyChanges, policyFields, restorePolicyDraft, reviewWindow,
} from "./review-model.mjs";

test("Step 5C labels the frozen review windows and keeps server deadlines independent", () => {
  assert.equal(reviewWindow("reboot", "direct"), "5 分钟");
  assert.equal(reviewWindow("ota_upgrade", "self_confirm"), "5 分钟");
  for (const domain of ["reboot", "config_file_deploy"]) assert.equal(reviewWindow(domain, "dual_review"), "30 分钟");
  for (const domain of ["software_release", "ota_upgrade"]) assert.equal(reviewWindow(domain, "dual_review"), "2 小时");
});

test("Step 5C operations use both identity and object actions and fail closed when disconnected", () => {
  const signal = new AbortController();
  const data = { kind: "reboot", state: "awaiting_review", allowed_actions: ["approve", "reject", "withdraw"] };
  const session = { operationSignal: signal.signal, operationsReady: true, identity: { actions: ["operation.reboot.review.decide"] } };
  assert.deepEqual(approvalActions(session, data), ["approve", "reject"]);
  assert.deepEqual(approvalActions({ ...session, operationsReady: false }, data), []);
  assert.deepEqual(approvalActions(session, { ...data, redacted: true }), []);
  assert.deepEqual(approvalActions({ ...session, identity: { ...session.identity, emergency_read_only: true } }, data), []);
  signal.abort();
  assert.deepEqual(approvalActions(session, data), []);
});

test("Step 5C clears stale drawer content immediately with revoked signals and independent version strings", () => {
  const generation = new AbortController();
  const detail = { requestId: "operation", signal: generation.signal, authzVersion: "9223372036854775806",
    operationVersion: "9223372036854775807", value: { state: "awaiting_review", snapshot_sha256: "before" } };
  const session = { identity: { authz_version: detail.authzVersion }, operationEventVersion: detail.operationVersion };
  assert.ok(operationViewUsable(detail, session, "operation"));
  assert.equal(operationViewUsable(detail, { ...session, operationPending: true }, "operation"), false);
  assert.equal(operationViewUsable(detail, { ...session, operationEventVersion: detail.authzVersion }, "operation"), false);
  assert.ok(mustClearApproval(detail.value, { ...detail.value, redacted: true }));
  assert.ok(mustClearApproval(detail.value, { ...detail.value, state: "invalidated" }));
  assert.ok(mustClearApproval(detail.value, { ...detail.value, snapshot_sha256: "after" }));
  assert.equal(mustClearApproval(detail.value, { ...detail.value, state: "queued" }), false);
  generation.abort();
  assert.equal(operationViewUsable(detail, session, "operation"), false);
});

const projected = {
  policy_version: "9223372036854775806", authz_version: "9223372036854775807",
  defaults: [{ kind: "reboot", mode: "direct", enabled: true }],
  restricted_rules: ["masked-rule"], restricted_protection_sets: ["masked-set"],
  rules: [{ id: "masked-rule", kind: "reboot", threshold: 5, mode: "dual_review", include_descendants: true,
    scope: "device_node", node_id: "sensitive-node" }],
  protection_sets: [{ id: "masked-set", name: "sensitive-name", members: [] }],
};

test("Step 5C policy writes serialize blanks for restricted references and mask error details", () => {
  const payload = policyFields(projected);
  assert.deepEqual(payload.rules, [{ id: "masked-rule", kind: "reboot", threshold: 5, mode: "dual_review",
    include_descendants: true, scope: "device_node", node_id: "" }]);
  assert.deepEqual(payload.protection_sets, [{ id: "masked-set", name: "", members: [] }]);
  assert.doesNotMatch(JSON.stringify(payload), /sensitive|restricted_rules/);
  assert.doesNotMatch(operationErrorText({ status: 403, message: "sensitive-device" }), /sensitive/);
  assert.match(operationErrorText({ status: 403, code: "OPERATION_SELF_APPROVAL_FORBIDDEN" }), /不能审批自己/);
  assert.match(operationErrorText({ status: 409 }), /版本冲突/);
  assert.equal(operationReason("测".repeat(94)), null);
  assert.equal(operationReason("Reason\nline"), null);
});

test("Step 5C historical restore holds current opaque selectors and reports the comparison without hidden IDs", () => {
  const historical = {
    ...projected, policy_version: "3", authz_version: "8",
    defaults: [{ kind: "reboot", mode: "self_confirm", enabled: true }],
    rules: [{ ...projected.rules[0], threshold: 7, include_descendants: false }],
  };
  const restored = restorePolicyDraft(projected, historical);
  assert.equal(restored.policy_version, projected.policy_version);
  assert.equal(restored.authz_version, projected.authz_version);
  assert.equal(restored.rules[0].node_id, "");
  assert.equal(restored.rules[0].include_descendants, true);
  assert.equal(restored.rules[0].threshold, 7);
  assert.deepEqual(policyChanges(projected, restored), [{
    kind: "reboot", oldMode: "direct", newMode: "self_confirm", conditionChange: true, setChange: false, pendingMayChange: true,
  }]);
});

test("Step 5C renders only same-page C-2 digest changes and stable skipped reasons", () => {
  const projected = operationTargetChanges({
    device_ids: ["ready", "skip", "masked"],
    target_changes: [
      { device_id: "ready", state: "eligible", baseline_sha256: "a".repeat(64), target_sha256: "b".repeat(64), raw: "secret" },
      { device_id: "skip", state: "skipped_scope", reason_code: "profile_not_applicable", baseline_sha256: "c".repeat(64) },
      { device_id: "out-of-page", state: "eligible", baseline_sha256: "d".repeat(64), target_sha256: "e".repeat(64) },
      { device_id: "masked", state: "eligible", reason_code: "raw-sensitive-reason", baseline_sha256: "raw" },
    ],
  });
  assert.deepEqual([...projected.keys()], ["ready", "skip", "masked"]);
  assert.deepEqual(projected.get("ready"), { state: "可下发", reason: "", baseline: "a".repeat(64), target: "b".repeat(64) });
  assert.deepEqual(projected.get("skip"), { state: "范围跳过", reason: "配置档案不适用", baseline: "", target: "" });
  assert.deepEqual(projected.get("masked"), { state: "可下发", reason: "", baseline: "", target: "" });
});
