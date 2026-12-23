import assert from "node:assert/strict";
import test from "node:test";
import {
  canListTerminalFiles, canPullAccessFailure, pullReasonError, readTerminalFileListing, readTerminalFilePreview,
  readTerminalFilePull, readTerminalFilePullAudit, readTerminalFilePulls, removeTerminalFilePull, shouldResetListing,
  startTerminalFileListing, startTerminalFilePull, terminalFileDownloadURL,
} from "./terminal-file-client.mjs";
import { consoleHref, parseConsoleRoute } from "./shell/route.mjs";

const id = n => "10000000-0000-4000-8000-0000000000" + n;
const pull = id("01"), listing = id("02"), policy = id("03"), key = id("04"), entry = id("05"), otherEntry = id("06");
const nil = "00000000-0000-0000-0000-000000000000";
const revision = "9007199254740993";
const when = "2026-11-25T08:00:00.123456789Z";
const digest = "a".repeat(64);
const deviceID = "fixture:闸机";
const originPath = "/api/v1/ops/devices/fixture:%E9%97%B8%E6%9C%BA/terminal-file-";
const recordsPath = "/api/v1/ops/terminal-file-pulls";
const record = { pull_id: pull, stage_version: revision, stage: "expired", created_at: when, expired_at: when,
  size_bytes: null, device_id: deviceID, device_name: "合成终端", policy_display_name: "例子规则",
  policy_revision: revision, reason: "合成审计", authorized_org: "例子项目 / 站点", actor: "测试",
  preview_allowed: false, download_allowed: false, delete_allowed: true };

function response(json, status = 200, headers = {}) {
  return Response.json(json, { status, headers: { "Cache-Control": "no-store", ...headers } });
}

test("listing and pull exact request shape use opaque IDs and only same-origin Cookie", async t => {
  const names = ["listings", "pulls"];
  const signal = new AbortController().signal;
  const fetch = t.mock.method(globalThis, "fetch", async (path, request) => {
    const resource = names.shift();
    assert.equal(path, originPath + resource);
    assert.equal(request.signal, signal);
    assert.deepEqual({ method: request.method, credentials: request.credentials, redirect: request.redirect, cache: request.cache, mode: request.mode },
      { method: "POST", credentials: "same-origin", redirect: "error", cache: "no-store", mode: "same-origin" });
    assert.deepEqual(request.headers, { Accept: "application/json", "Content-Type": "application/json", "Idempotency-Key": key });
    assert.deepEqual(JSON.parse(request.body), resource === "listings" ? { policy_id: policy, q: "*.log" } :
      { policy_id: policy, listing_id: listing, entry_ids: [entry, otherEntry], zip: true, reason: "合成审计" });
    return resource === "listings" ? response({ listing_id: listing, status: "queued", deadline_at: when }, 202) :
      response({ pull_id: pull, stage: "sent", stage_version: revision, created_at: when }, 202);
  });
  assert.equal((await startTerminalFileListing(deviceID, { policyID: policy, query: " *.log ", key }, signal)).id, listing);
  const result = await startTerminalFilePull(deviceID, { policyID: policy, listingID: listing,
    entryIDs: [entry, otherEntry], zip: true, reason: " 合成审计 ", key }, signal);
  assert.equal(result.revision, revision);
  assert.equal(fetch.mock.callCount(), 2);
  assert.equal(pullReasonError("😃".repeat(240)), "");
  assert.ok(pullReasonError("😃".repeat(241)));
  assert.ok(pullReasonError("原因\n"));
});

test("rejects traversal-shaped query, Nil, missing key, duplicate and unlocked multi-select before fetch", async t => {
  const fetch = t.mock.method(globalThis, "fetch", () => assert.fail("invalid input must not issue a request"));
  await assert.rejects(startTerminalFileListing(deviceID, { policyID: policy, query: "../app.log" }), /文件筛选/);
  await assert.rejects(startTerminalFileListing("unsafe/device", { policyID: policy }), /目标无效/);
  await assert.rejects(startTerminalFileListing(deviceID, { policyID: nil }), /目标无效/);
  const data = { policyID: policy, listingID: listing, entryIDs: [entry, otherEntry], zip: true, reason: "复核", key };
  await assert.rejects(startTerminalFilePull(deviceID, { ...data, zip: false }), /已选条目/);
  await assert.rejects(startTerminalFilePull(deviceID, { ...data, entryIDs: [entry, entry] }), /已选条目/);
  await assert.rejects(startTerminalFilePull(deviceID, { ...data, key: undefined }), /目标无效/);
  assert.equal(fetch.mock.callCount(), 0);
  assert.throws(() => terminalFileDownloadURL(nil), /目标无效/);
});

test("listing binds requested policy revision and projects approved entry metadata only", async t => {
  const data = { listing_id: listing, policy_id: policy, policy_revision: revision, status: "ready",
    expires_at: when, truncated: false, entries: [
      { entry_id: entry, name: "app.log", size_bytes: 5, modified_at: "0001-01-01T00:00:00Z", path: "/internal/path" },
    ] };
  t.mock.method(globalThis, "fetch", async path => {
    assert.equal(path, originPath + "listings/" + listing);
    return response(data);
  });
  assert.deepEqual((await readTerminalFileListing(deviceID, listing, { id: policy, revision })).entries,
    [{ id: entry, name: "app.log", bytes: 5, modifiedAt: null }]);
  await assert.rejects(readTerminalFileListing(deviceID, listing, { id: policy, revision: "1" }),
    error => error.status === 409 && error.code === "POLICY_REVISION_CHANGED" && shouldResetListing(error));
  data.status = "future_status";
  await assert.rejects(readTerminalFileListing(deviceID, listing, { id: policy, revision }), /无法核对/);
});

test("shared reads bind filters, exact decimal stages and early expiry evidence", async t => {
  const view = { ...record, storage_path: "/not-rendered" };
  t.mock.method(globalThis, "fetch", async raw => {
    const url = new URL(raw, "https://local.test");
    if (url.pathname.endsWith("/audit")) {
      return response({ page: 1, page_size: 10, total: 1, items: [
        { event_id: revision, occurred_at: when, action: "expired", actor_type: "system", stage_after: "expired" },
      ] });
    }
    if (url.pathname.endsWith(pull)) return response(view);
    assert.deepEqual(Object.fromEntries(url.searchParams), {
      page: "2", page_size: "20", device_id: deviceID, org_node_id: digest, q: "测试", stage: "expired",
    });
    return response({ page: 2, page_size: 20, items: [view], total: 21, server_now: when, has_active: false });
  });
  const data = await readTerminalFilePulls({ page: 2, pageSize: 20, deviceID, orgNodeID: digest, q: " 测试 ", stage: "expired" });
  assert.deepEqual(data.items[0], await readTerminalFilePull(pull));
  assert.equal(data.items[0].revision, revision);
  assert.equal(data.items[0].stages.packing, null);
  assert.equal(data.items[0].stages.ready, null);
  assert.equal(data.items[0].stages.expired, Date.parse(when));
  assert.equal(Object.hasOwn(data.items[0], "storage_path"), false);
  assert.deepEqual((await readTerminalFilePullAudit(pull)).items[0],
    { id: revision, time: Date.parse(when), action: "expired", actor: "", actorType: "system", reason: "", before: undefined, after: "expired" });
  view.stage_version = Number(revision);
  await assert.rejects(readTerminalFilePull(pull), /无法核对/);
  view.stage_version = revision;
  view.stage = "unknown";
  await assert.rejects(readTerminalFilePull(pull), /无法核对/);
});

test("bounded typed preview requires safe headers and never interprets markup", async t => {
  const safeHeaders = { "Content-Type": "application/json; charset=utf-8", "X-Content-Type-Options": "nosniff" };
  const text = "<script>window.executed=1</script>";
  let reply = () => response({ kind: "text", truncated: true, text, sha256: digest }, 200, safeHeaders);
  t.mock.method(globalThis, "fetch", async path => {
    assert.equal(path, recordsPath + "/" + pull + "/preview");
    return reply();
  });
  assert.deepEqual(await readTerminalFilePreview(pull), { kind: "text", truncated: true, text, digest, files: [] });
  reply = () => response({ kind: "zip", truncated: false, sha256: digest, header_summary: "beef",
    entries: [{ entry_id: entry, name: "app.log", size_bytes: 8, path: "/secret" }] }, 200, safeHeaders);
  assert.deepEqual((await readTerminalFilePreview(pull)).files, [{ name: "app.log", bytes: 8 }]);
  reply = () => response({ kind: "binary", truncated: false, sha256: digest });
  await assert.rejects(readTerminalFilePreview(pull), /无法核对/);
  reply = () => response({ kind: "text", truncated: false, text: "界".repeat(12000), sha256: digest }, 200, safeHeaders);
  await assert.rejects(readTerminalFilePreview(pull), /无法核对/);
  reply = () => response({ kind: "text", truncated: false, text: "X".repeat(300000), sha256: digest }, 200, safeHeaders);
  await assert.rejects(readTerminalFilePreview(pull), /无法核对/);
});

test("409/410 break the listing epoch, permission loss is distinct from cross-origin rejection", async t => {
  const outcomes = [
    [410, "LISTING_EXPIRED"], [409, "ENTRY_CHANGED"], [403, "CROSS_ORIGIN"],
    [404, "TERMINAL_FILE_PULL_NOT_FOUND"], [401, "UNAUTHORIZED"],
  ];
  t.mock.method(globalThis, "fetch", async () => {
    const [status, error] = outcomes.shift();
    return response({ error, message: "/unsafe/server/path" }, status);
  });
  for (const [status, reset, access] of [[410, true, false], [409, true, false], [403, true, false], [404, true, false], [401, true, true]]) {
    await assert.rejects(readTerminalFilePull(pull), error => error.status === status &&
      shouldResetListing(error) === reset && canPullAccessFailure(error) === access && !error.message.includes("/unsafe"));
  }
});

test("deletion writes one job UUID, and browser download uses the exact same-origin attachment route", async t => {
  t.mock.method(globalThis, "fetch", async (path, request) => {
    assert.equal(path, recordsPath + "/" + pull);
    assert.equal(request.method, "DELETE");
    assert.equal(request.body, undefined);
    return response({ pull_id: pull, cleanup_pending: true }, 202);
  });
  assert.equal(await removeTerminalFilePull(pull), pull);
  assert.equal(terminalFileDownloadURL(pull), recordsPath + "/" + pull + "/download");
});

test("old device, offline device, and viewer cannot start enumeration and files URLs validate filters", () => {
  const capable = { status: "online", capabilities: { supported_features: ["terminal_file_pull"] } };
  assert.ok(canListTerminalFiles(capable, true));
  assert.equal(canListTerminalFiles(capable, false), false);
  assert.equal(canListTerminalFiles({ ...capable, status: "offline" }, true), false);
  assert.equal(canListTerminalFiles({ status: "online" }, true), false);
  const path = consoleHref("files", "pulls", { device_id: deviceID, id: pull, stage: "ready", org_node_id: digest });
  assert.equal(parseConsoleRoute(path).params.id, pull);
  assert.equal(consoleHref("files", "pulls", { stage: "unknown" }), null);
  assert.equal(consoleHref("files", "published", { id: pull }), null);
});
