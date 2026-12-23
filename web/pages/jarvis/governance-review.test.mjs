import assert from "node:assert/strict";
import { test } from "node:test";
import { canaryPath, canaryPlanTitle, catalogPath, governanceError, healthPercent, makeCanarySpec, readCanary, readCanaryMembers, readCatalogEntry,
  readRepresentativeDevices, readTrackHighWater, representativeForPlan, reviewPage, signedBody, validateHealthMaterial,
  validateManifest, validateWithdrawal, verifyWithdrawalHighWater } from "./governance-review.mjs";

const ids = [
  "11cb53a8-b05c-4973-9cc6-94e49ae6c12d", "1e4052af-4e9e-465a-a8ea-5f3281eda8ef",
  "67b065ea-1f61-4a7a-88df-0fa55819990c", "4298c845-074f-477a-8c0d-0ca366b7b90f",
];
const digest = "a".repeat(64), rollbackDigest = "b".repeat(64), artifactDigest = "c".repeat(64);
const signal = new AbortController().signal;
const forward = { track: "stable", sequence: 2, file_id: ids[2], manifest_sha256: digest };
const rollback = { track: "stable", sequence: 1, file_id: ids[3], manifest_sha256: rollbackDigest };
const draft = { task: ids[0], batch: ids[1], forward, rollback, min: 90, seconds: 60 };

function synthetic(result, expected) {
  return async (path, actualSignal) => {
    assert.equal(path, expected);
    assert.equal(actualSignal, signal);
    return result;
  };
}

test("representative selection never changes the exact frozen-plan payload", () => {
  const expected = { task_id: ids[0], batch_id: ids[1], track: "stable", sequence: 2, rollback_sequence: 1,
    manifest_sha256: digest, rollback_manifest_sha256: rollbackDigest, min_success_percent: 90, observation_seconds: 60 };
  const local = { id: "test-representative" };
  assert.deepEqual(makeCanarySpec(draft), expected);
  assert.deepEqual(makeCanarySpec({ ...draft, title: "  收费终端灰度\u0085" }), { ...expected, title: "收费终端灰度" });
  assert.equal(canaryPlanTitle(expected), "stable · 2 → 1");
  assert.equal(canaryPlanTitle({ ...expected, title: "收费终端灰度" }), "收费终端灰度");
  assert.throws(() => makeCanarySpec({ ...draft, title: "灰".repeat(86) }), /评审标题/);
  assert.deepEqual(makeCanarySpec({ ...draft, representative: local, target_ids: [local.id], evidence: { healthy: 1, targets: 1 } }), expected);
  assert.equal(representativeForPlan({ target_ids: [local.id] }, local), local);
  assert.equal(representativeForPlan({ target_ids: ["different-device"] }, local), null);
  assert.throws(() => makeCanarySpec({ ...draft, rollback: { ...rollback, track: "other" } }), /回退条目/);
});

test("batch membership is complete and DevicePicker only exposes authorized matching members", async () => {
  const family = Array.from({ length: 100 }, (_, i) => ({ device_id: `device-${i}` }));
  const seen = [];
  const members = await readCanaryMembers(ids[0], ids[1], signal, async ({ task, batch, page, pageSize }) => {
    assert.equal(task, ids[0]); assert.equal(batch, ids[1]); assert.equal(pageSize, 100);
    seen.push(page);
    return { total: 101, items: page === 1 ? family : [{ device_id: "last-batch-device" }] };
  });
  assert.deepEqual(seen, [1, 2]);
  assert.equal(members.size, 101);
  const query = { page: 1, pageSize: 10, orgNodeId: "a".repeat(64), keyword: "device" };
  const matched = await readRepresentativeDevices(query, members, signal, async ({ orgNodeId, keyword, page }) => {
    assert.equal(orgNodeId, query.orgNodeId); assert.equal(keyword, query.keyword);
    return page === 1 ? { total: 51, items: Array.from({ length: 50 }, (_, index) => ({ id: `outside-${index}` })) } :
      { total: 51, items: [{ id: "last-batch-device" }] };
  });
  assert.deepEqual(matched, { items: [{ id: "last-batch-device" }], total: 1, page: 1, pageSize: 10 });
  await assert.rejects(readCanaryMembers(ids[0], ids[1], signal, async () => ({ total: 257, items: [] })), /256/);
  await assert.rejects(readCanaryMembers(ids[0], ids[1], signal, async ({ page }) => ({ total: 101,
    items: page === 1 ? family : [family[0]] })), /已变化/);
});

test("health progress and material are bound to the server-frozen plan", () => {
  const plan = { id: ids[0], revision: 2, manifest_sha256: digest, rollback_manifest_sha256: rollbackDigest, target_ids: ["device-a", "device-b"] };
  const proof = { plan_id: ids[0], revision: 2, manifest_sha256: digest, rollback_manifest_sha256: rollbackDigest,
    key_id: "independent-observer", observed_at: 123456, healthy_device_ids: ["device-a"] };
  assert.equal(validateHealthMaterial(proof, plan), "");
  assert.match(validateHealthMaterial({ ...proof, healthy_device_ids: ["device-c"] }, plan), /冻结/);
  assert.match(validateHealthMaterial({ ...proof, revision: 1 }, plan), /修订/);
  assert.match(validateHealthMaterial({ ...proof, healthy_device_ids: ["device-a", "device-a"] }, plan), /范围/);
  assert.equal(healthPercent({ healthy: 1, targets: 2 }), 50);
  assert.equal(healthPercent({ healthy: 0, targets: 2 }), 0);
  assert.equal(healthPercent({ healthy: 3, targets: 2 }), null);
  assert.equal(healthPercent(null), null);
});

test("catalog manifest and withdrawal bind the reviewed row and preserve exact signed bytes", () => {
  const manifest = { track: "stable", sequence: 2, key_id: "publisher", expires_at: 123456, file_id: ids[2], artifact_sha256: artifactDigest };
  assert.equal(validateManifest(manifest, [{ track: "stable", high_sequence: 1 }]), "");
  assert.match(validateManifest(manifest, [{ track: "stable", high_sequence: 2 }]), /高水位/);
  assert.match(validateManifest({ ...manifest, sequence: "2" }), /序号/);
  const withdraw = { track: "stable", sequence: 2, manifest_sha256: digest, reason: "synthetic" };
  assert.equal(validateWithdrawal(withdraw, forward), "");
  assert.match(validateWithdrawal({ ...withdraw, manifest_sha256: rollbackDigest }, forward), /清单摘要/);
  assert.deepEqual(signedBody({ json: manifest, sha256: digest, originalBase64: "eyJ4IjogMX0=", signatureBase64: "fixture" }),
    { original: "eyJ4IjogMX0=", signature: "fixture" });
  assert.throws(() => signedBody(null), /预检/);
});

test("after withdrawal high water may advance but never decrease", async () => {
  const high = await readTrackHighWater("stable", signal, async (uri, key, supplied) => {
    assert.equal(uri, "/catalog/tracks"); assert.equal(key, "tracks"); assert.equal(supplied, signal);
    return [{ track: "stable", high_sequence: 3 }];
  });
  assert.equal(high, 3);
  assert.equal(verifyWithdrawalHighWater(3, 3, 2), true);
  assert.equal(verifyWithdrawalHighWater(3, 4, 2), true);
  assert.equal(verifyWithdrawalHighWater(3, 2, 2), false);
  assert.equal(verifyWithdrawalHighWater(1, 3, 2), false);
  await assert.rejects(readTrackHighWater("stable", signal, async () => []), /暂无法核对/);
});

test("formal list/detail clients pin authority paths and reject response mismatch", async () => {
  const page = reviewPage("/catalog", "entries", row => row.sequence >= 1,
    synthetic({ offset: 100, entries: [forward] }, "/catalog?offset=100&track=stable"));
  assert.deepEqual(await page({ page: 1, pageSize: 10, filters: { track: "stable", offset: "100" } }, signal),
    { items: [forward], total: undefined, hasNext: false, capped: false });
  assert.equal(catalogPath("stable", "2"), "/catalog/stable/2");
  assert.throws(() => catalogPath("../track", 2), /无效/);
  assert.throws(() => canaryPath("demo-id"), /无效/);
  assert.equal(await readCatalogEntry("stable", "2", signal, synthetic(forward, "/catalog/stable/2")), forward);
  await assert.rejects(readCatalogEntry("stable", "2", signal, synthetic(rollback, "/catalog/stable/2")), /无法核对/);
  const plan = { id: ids[0], revision: 1, target_ids: [] };
  assert.equal(await readCanary(ids[0], signal, synthetic(plan, `/canary/${ids[0]}`)), plan);
});

test("ambiguous results and conflicts require scoped reconciliation", () => {
  assert.match(governanceError({ status: 409 }), /刷新/);
  assert.match(governanceError({ status: 503 }), /结果暂无法确认/);
  assert.match(governanceError(new TypeError("connection")), /结果暂无法确认/);
  assert.match(governanceError({ status: 404 }), /不可见/);
});
