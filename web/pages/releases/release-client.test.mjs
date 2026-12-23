import assert from "node:assert/strict";
import { test } from "node:test";
import { attendReleaseInstall, canAttendRelease, compareArtifactDigest, createRelease, draftTargetError, isActiveAttendance, parseReleaseTargetLabel,
  performReleaseAction, readReleaseAttendance, readReleaseBatch, readReleaseLabelTargets, readReleaseListWindow,
  readReleaseOrganizationTargets, readReleaseTargets, releaseActionError, releaseDraftPayload, releaseProgress } from "./release-client.mjs";
import { loadOrganizationDevices } from "../../shared/organization-client.mjs";

const releaseAPI = "/api/v1/ops/releases/task-1";
const batchAPI = releaseAPI + "/batches/batch-1";
const current = { device_id: "测试终端:1", batch_id: "batch-1", status: "needs_attended", updated_at: "2026-11-01T05:00:00.234567Z" };
const goal = { id: "测试终端:1", platform: "windows", organization_path: [{ key: "site", value: "synthetic" }] };
const file = { file_id: "file-1", file_name: "setup.exe", purpose: "business_app", file_type: "windows_app", platform: "windows" };
const draft = { file, name: " Synthetic update ", description: " fixture ", upgradeKind: "business_app", batchSize: "2", interval: "0",
  mode: "silent", installArgs: " /quiet ", installCodes: "0,3010" };

test("artifact comparison trims only outer whitespace and compares the full digest ignoring case", () => {
  const digest = "aB19".repeat(16);
  assert.equal(compareArtifactDigest("", digest), "empty");
  assert.equal(compareArtifactDigest("  \t\n", null), "empty");
  assert.equal(compareArtifactDigest(" \t" + digest.toUpperCase() + "\n", digest), "match");
  assert.equal(compareArtifactDigest(digest, digest.toLowerCase()), "match");
  assert.equal(compareArtifactDigest(digest, digest.slice(0, -1) + "0"), "mismatch");
});

test("artifact comparison rejects malformed input without truncating or joining lines", () => {
  const digest = "abcd".repeat(16);
  for (const value of [digest.slice(1), digest + "a", "g" + digest.slice(1), "０" + digest.slice(1),
    digest.slice(0, 12) + "\n" + digest.slice(12), digest.slice(0, 3) + " " + digest.slice(3)]) {
    assert.equal(compareArtifactDigest(value, digest), "invalid");
  }
});

test("missing or malformed recorded digests never count as a match", () => {
  const digest = "fe12".repeat(16);
  for (const value of [undefined, null, ""]) assert.equal(compareArtifactDigest(digest, value), "missing");
  for (const value of [42, " " + digest, digest.slice(1), "z".repeat(64)]) {
    assert.equal(compareArtifactDigest(digest, value), "unusable");
  }
});

function recording(result, calls, status = 200) {
  return async (path, signal, payload) => {
    assert.ok(signal instanceof AbortSignal);
    calls.push({ path, payload });
    return { result, status, canWrite: true };
  };
}

const signal = new AbortController().signal;

test("all five same-origin lifecycle methods preserve the task/batch reference and no Canary bypass", async () => {
  for (const [action, status] of [["start", "running"], ["pause", "paused"], ["resume", "running"], ["push", null], ["complete-batch", "completed"]]) {
    const isBatch = action === "push" || action === "complete-batch";
    const result = action === "push" ? { batch_id: "batch-1", total_devices: 1, success_count: 1, fail_count: 0, skipped_count: 0 } :
      isBatch ? { batch_id: "batch-1", status } : { task_id: "task-1", status };
    const calls = [];
    assert.equal(await performReleaseAction({ action, task: "task-1", batch: isBatch ? "batch-1" : undefined,
      confirmTaskName: "Exact task" }, signal, recording(result, calls)), result);
    assert.deepEqual(calls, [{ path: (isBatch ? batchAPI : releaseAPI) + "/" + action,
      payload: action === "push" ? { confirm_task_name: "Exact task" } : {} }]);
  }
  await assert.rejects(performReleaseAction({ action: "push", task: "task-1", batch: "../../batch" }, signal), /引用无效/);
  await assert.rejects(performReleaseAction({ action: "start", task: "task-1", batch: "batch-1" }, signal), /操作无效/);
});

test("B8 reports counts independently, routes scope-safe pagination and preserves revision bytes", async () => {
  const calls = [];
  const batch = { batch: { task_id: "task-1", batch_id: "batch-1" }, status_counts: { needs_attended: 1, attending: 0 },
    devices: [current], total: 1, page: 1, page_size: 10 };
  const scope = { task: "task-1", batch: "batch-1", page: 1, pageSize: 10 };
  assert.equal((await readReleaseBatch({ ...scope, attendance: "needs_attended" }, signal, recording(batch, calls))).items[0], current);
  const attempt = { attempt_id: "attempt-1", device_id: current.device_id, state: "attending", needs_reconciliation: false };
  assert.deepEqual(await readReleaseAttendance(scope, signal, recording({ attempts: [attempt], total: 1, page: 1, page_size: 10 }, calls)),
    { items: [attempt], total: 1 });
  assert.equal((await attendReleaseInstall({ ...scope, row: current }, signal, recording({ accepted: true }, calls))).accepted, true);
  assert.deepEqual(calls, [
    { path: batchAPI + "?page=1&page_size=10&attendance=needs_attended", payload: undefined },
    { path: batchAPI + "/attendance?page=1&page_size=10", payload: undefined },
    { path: batchAPI + "/devices/%E6%B5%8B%E8%AF%95%E7%BB%88%E7%AB%AF:1/attend-install",
      payload: { revision: current.updated_at, attended_timeout_seconds: 3600 } },
  ]);
  assert.equal(canAttendRelease(current), true);
  for (const state of ["dispatching", "attending", "delivery_unknown"]) {
    const row = { ...current, attendance: { state } };
    assert.equal(isActiveAttendance(row), true);
    assert.equal(canAttendRelease(row), false);
    await assert.rejects(attendReleaseInstall({ ...scope, row }, signal), /引用无效/);
  }
  await assert.rejects(attendReleaseInstall({ ...scope, row: current }, signal, recording({ accepted: false }, [])), /回执/);
  await assert.rejects(attendReleaseInstall({ ...scope, row: current }, signal, recording({ accepted: true }, [], 202)), /回执/);
});

test("ambiguous writes and conflicts use scoped refresh guidance instead of replay", () => {
  assert.equal(releaseActionError({ status: 409, code: "CANARY_NOT_READY" }).kind, "canary");
  assert.match(releaseActionError({ status: 409, code: "ATTEND_DELIVERY_UNKNOWN" }).text, /待对账/);
  for (const error of [new TypeError(), { status: 500 }, { status: 409, code: "ATTEND_REVISION_CHANGED" }]) {
    assert.equal(releaseActionError(error).kind, "reconcile");
  }
});

test("draft creation pins selected package, exact target IDs and installer contract", async () => {
  const payload = releaseDraftPayload(draft, [goal, goal]);
  assert.deepEqual(payload, { name: "Synthetic update", description: "fixture", file_id: "file-1", file_type: "windows_app",
    upgrade_kind: "business_app", target: { type: "ids", value: goal.id }, strategy: "manual", batch_size: 2,
    batch_interval_minutes: 0, install_args: "/quiet", install_success_codes: "0,3010" });
  assert.equal(releaseDraftPayload({ ...draft, mode: "download" }, [goal]).install_args, "");
  assert.throws(() => releaseDraftPayload({ ...draft, file: { ...file, purpose: "ota_firmware" } }, [goal]), /制品/);
  assert.throws(() => releaseDraftPayload({ ...draft, file: { ...file, file_name: "data.zip" } }, [goal]), /静默/);
  assert.throws(() => releaseDraftPayload({ ...draft, file: { ...file, purpose: "business_config" } }, [goal]), /制品/);
  assert.throws(() => releaseDraftPayload(draft, [{ ...goal, platform: "android" }]), /平台不匹配/);
  assert.match(draftTargetError({ ...file, scope_mode: "restricted", scope_key: "site", scope_value: "other" }, [goal]), /分区/);
  const calls = [];
  const result = { name: payload.name, task_id: "task-1", status: "draft" };
  assert.equal(await createRelease(payload, signal, recording(result, calls)), result);
  assert.deepEqual(calls, [{ path: "/api/v1/ops/releases", payload }]);
});

test("B1 target membership is exact and changes are rejected before draft POST", async () => {
  const node = "a".repeat(64);
  const first = Array.from({ length: 50 }, (_, i) => ({ id: `device-${i}` }));
  const pages = [], read = async ({ orgNodeId, page, pageSize }) => {
    assert.equal(orgNodeId, node); assert.equal(pageSize, 50); pages.push(page);
    return { total: 51, items: page === 1 ? first : [goal] };
  };
  assert.deepEqual(await readReleaseTargets(node, signal, read), [...first, goal]);
  assert.deepEqual(pages, [1, 2]);
  await assert.rejects(readReleaseTargets(node, signal, async ({ page }) => ({ items: first, total: 50 + page })), /已变化/);
  await assert.rejects(readReleaseTargets(node, signal, async ({ page }) => ({ items: page === 1 ? first : [first[0]], total: 51 })), /已变化/);
});

test("release label conditions split on the first equals and reject empty, malformed, and overlong input", () => {
  assert.deepEqual(parseReleaseTargetLabel("  区域 = 华东=零售  "), { key: "区域", value: "华东=零售" });
  const key = "区".repeat(42) + "ab", value = "店".repeat(85) + "c";
  assert.deepEqual(parseReleaseTargetLabel(key + "=" + value), { key, value });
  for (const invalid of [
    undefined, {}, "", "区域", "=门店", "区域= ", "区域=门\u0000店", "区域=门\n店",
    "区域\u007f=门店", key + "c=门店", "区域=" + value + "d",
  ]) assert.equal(parseReleaseTargetLabel(invalid), null);
});

test("scoped label lookup URL-encodes the exact condition on every page and rejects unfiltered fallbacks", async () => {
  const condition = parseReleaseTargetLabel(" 区域&分组 = 华东=门店 & 2 + % ");
  const first = Array.from({ length: 50 }, (_, i) => ({ ...goal, id: `scoped-device-${i}` }));
  const pages = [];
  const read = (query, scopeSignal) => loadOrganizationDevices(query, scopeSignal, async (path, actualSignal) => {
    assert.equal(actualSignal, signal);
    const url = new URL(path, "https://fixture.invalid");
    const page = Number(url.searchParams.get("page"));
    assert.equal(url.pathname, "/api/v1/ops/devices");
    assert.deepEqual([...url.searchParams.entries()], [
      ["page", String(page)], ["page_size", "50"], ["label." + condition.key, condition.value],
    ]);
    assert.match(path, /%26/);
    pages.push(page);
    return { result: { devices: page === 1 ? first : [goal], total: 51, page, page_size: 50 } };
  });
  assert.deepEqual(await readReleaseLabelTargets(condition, signal, read), [...first, goal]);
  assert.deepEqual(pages, [1, 2]);
  for (const invalid of [null, "区域=华东", { key: "区域", value: " " }, { key: "区域", value: "\u0001" }]) {
    await assert.rejects(readReleaseLabelTargets(invalid, signal, () => assert.fail("invalid label was queried")), /标签条件无效/);
  }
  const denied = Object.assign(new Error("no scope"), { status: 403 });
  await assert.rejects(readReleaseLabelTargets(condition, signal, async () => { throw denied; }), denied);
});

test("release organization selection reads complete subtrees and only deduplicates overlapping device IDs", async () => {
  const root = "a".repeat(64), branch = "b".repeat(64);
  const a = { ...goal, id: "device-a" }, b = { ...goal, id: "device-b" };
  const requests = [];
  const read = async ({ orgNodeId, page, pageSize }, actualSignal) => {
    assert.equal(actualSignal, signal);
    assert.equal(page, 1);
    assert.equal(pageSize, 50);
    requests.push(orgNodeId);
    return { items: orgNodeId === root ? [a, goal] : [goal, b], total: 2 };
  };
  assert.deepEqual(await readReleaseOrganizationTargets([{ id: root }, branch, root], signal, read), [a, goal, b]);
  assert.deepEqual(requests, [root, branch]);
  assert.deepEqual(await readReleaseOrganizationTargets([], signal, () => assert.fail("empty targets were queried")), []);
  await assert.rejects(readReleaseOrganizationTargets([root, "invalid"], signal, () => assert.fail("malformed selection was queried")), /组织无效/);

  const controller = new AbortController();
  controller.abort();
  await assert.rejects(readReleaseOrganizationTargets([root], controller.signal, () => assert.fail("aborted selection was queried")), { name: "AbortError" });
});

test("release progress reflects exact completed batches and list text search stays bounded", async () => {
  assert.equal(releaseProgress({ status: "draft" }), 0);
  assert.equal(releaseProgress({ status: "running" }, [{ status: "pushing" }, { status: "completed" }]), 50);
  assert.equal(releaseProgress({ status: "running" }), null);
  const requests = [];
  const search = await readReleaseListWindow({ page: 2, pageSize: 1, filters: { status: "draft", q: "PACKAGE" } }, signal,
    async ({ page, pageSize, status }) => {
      requests.push({ page, pageSize, status });
      return { items: [{ task_id: `task-${page}`, name: `package ${page}` }], total: 750, canWrite: true };
    });
  assert.equal(requests.length, 5);
  assert.ok(requests.every(request => request.pageSize === 100 && request.status === "draft"));
  assert.deepEqual(search, { items: [{ task_id: "task-2", name: "package 2" }], total: 5, canWrite: true, capped: true });
});
