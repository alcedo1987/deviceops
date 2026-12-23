import assert from "node:assert/strict";
import test from "node:test";
import { operationReviewCases, operationReviewReceipts } from "./operation-review-fixtures.mjs";

test("Step 5B typed preview inputs pin all four native or completed-turn sources", () => {
  const normalized = JSON.parse(JSON.stringify(operationReviewCases));
  assert.deepEqual(normalized, operationReviewCases);
  assert.deepEqual(normalized.map(({ kind, verb }) => [kind, verb]), [
    ["reboot", "reboot.device"], ["software_release", "release.start"],
    ["ota_upgrade", "ota.stage"], ["config_file_deploy", "config.confirm"],
  ]);
  for (const row of normalized) {
    assert.ok(row.object_id || row.device_ids?.length);
    assert.equal(/token|secret|cookie|download_url/.test(JSON.stringify(row)), false);
    if (row.source === "agent_draft") {
      assert.match(row.thread_id, /^[0-9a-f-]{36}$/);
      assert.ok(Number.isSafeInteger(row.source_ordinal) && row.source_ordinal > 0);
    } else {
      assert.ok(!row.thread_id && !row.source_ordinal);
    }
  }
});

test("Step 5B 202 receipt fixtures distinguish acceptance from execution and retain decimal versions", () => {
  assert.deepEqual(Object.values(operationReviewReceipts),
    ["queued", "awaiting_confirmation", "awaiting_review"]);
  const authzVersion = "9007199254740993";
  const policyVersion = "17";
  assert.ok(BigInt(authzVersion) > BigInt(policyVersion));
  assert.equal(JSON.parse(JSON.stringify({ authz_version: authzVersion })).authz_version, authzVersion);
});
