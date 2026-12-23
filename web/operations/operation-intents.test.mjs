import test from "node:test";
import assert from "node:assert/strict";
import { operationCandidateFromTurn, operationDraftCandidate, operationModeLabel, operationModeNotice } from "./operation-intents.mjs";

const thread = "6ad11da0-3476-4c5c-9524-29963795eb98";

test("native intents stay limited to typed forward verbs and enumerate selected devices", () => {
  assert.deepEqual(operationDraftCandidate("reboot.batch", { devices: ["a", "b", "a"], input: { force: false } }), {
    kind: "reboot", verb: "reboot.batch", device_ids: ["a", "b"], input: { force: false },
  });
  for (const verb of ["release.pause", "ota.stop", "config.rollback", "reboot.controlled", "__proto__"]) {
    assert.equal(operationDraftCandidate(verb), null);
  }
});

test("Jarvis operation cards transmit only an owned completed turn reference", () => {
  const turn = { status: "completed", turn_kind: "ops_run", ordinal: 17, result_payload: {
    operation_candidate_kind: "ota_upgrade",
  } };
  assert.deepEqual(operationCandidateFromTurn(turn, thread), {
    kind: "ota_upgrade", source: "agent_draft", thread_id: thread, source_ordinal: 17,
  });
  assert.equal(operationCandidateFromTurn({ ...turn, masked: true }, thread), null);
  assert.equal(operationCandidateFromTurn({ ...turn, status: "pending" }, thread), null);
  assert.equal(operationCandidateFromTurn({ ...turn, ordinal: Number.MAX_SAFE_INTEGER + 1 }, thread), null);
  assert.equal(operationCandidateFromTurn(turn, "../threads"), null);
  assert.equal(operationCandidateFromTurn({ ...turn, result_payload: { operation_candidate_kind: "reboot" } }, thread), null);
});

test("operation modes convey distinct user actions and second-person responsibility", () => {
  assert.equal(operationModeLabel.direct, "执行");
  assert.equal(operationModeLabel.self_confirm, "确认");
  assert.equal(operationModeLabel.dual_review, "提交复核");
  assert.match(operationModeNotice("dual_review"), /另一位有权限的同事/);
  assert.equal(operationModeNotice("unexpected"), "");
});
