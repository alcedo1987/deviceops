import assert from "node:assert/strict";
import { test } from "node:test";
import { canSeeDistribution, canWritePolicy, checkControlledPolicyLabels, formatRate, formatRatio, makePolicyExport, monitorSelection,
  parsePolicyImport, POLICY_IMPORT_BYTES, policyPayload, readBandwidth, readFullPolicies, readMonitor, savedTraffic, startDistributionPoller,
  writePolicy } from "./distribution-data.mjs";

const from = "2026-10-24T03:04:05+08:00", to = "2026-10-25T03:04:05+08:00";
const policy = { name: "浏览器合成", priority: 0, network: "any", enabled: false,
  config: { p2p_enabled: false, max_upload_kbps: 0, max_share_ratio: 0.001 }, selectors: [{ key: "site", value: "A" }] };
const signal = new AbortController().signal;

test("fixed P2P windows use strict RFC3339, preserve multiple label.* and remain same-origin", async () => {
  assert.equal(monitorSelection({}).mode, "rolling");
  assert.equal(monitorSelection({ from, to }).mode, "fixed");
  for (const invalid of [{ from }, { to }, { from: to, to: from }, { from, to: from }, { from: "not a date", to },
    { from: "2026-02-30T00:00:00Z", to }, { from, to, "label.": "A" }, { "label.region": " " },
    { "label.site": "A", "label. site": "B" }, { offset: "10" }]) assert.equal(monitorSelection(invalid), null);
  const selection = monitorSelection({ from, to, "label.region": "北区&A", "label.site": "A" });
  const reply = await readMonitor(selection, signal, async (path, seen) => {
    const url = new URL(path, "http://127.0.0.1");
    assert.equal(seen, signal);
    assert.equal(url.pathname, "/api/v1/ops/reports/p2p");
    assert.deepEqual(Object.fromEntries(url.searchParams), { from, to, "label.region": "北区&A", "label.site": "A" });
    return { result: { from, to, paths: null } };
  });
  assert.equal(reply.paths, null);
});

test("catalog read and write actions are independent; null measurements remain distinct from zero", async () => {
  assert.equal(canSeeDistribution("monitor", { actions: ["reports.p2p.read"] }), true);
  assert.equal(canSeeDistribution("bandwidth", { actions: ["reports.p2p.read"] }), false);
  assert.equal(canSeeDistribution("policy", { actions: ["catalog.read"] }), true);
  assert.equal(canWritePolicy({ role: "admin", actions: ["catalog.read"] }, true), false);
  assert.equal(canWritePolicy({ role: "viewer", actions: ["catalog.write"] }, false), false);
  assert.equal(canWritePolicy({ role: "viewer", actions: ["catalog.write"] }, true), true);
  const bandwidth = await readBandwidth(signal, async path => {
    assert.equal(path, "/api/v1/ops/reports/bandwidth");
    return { result: { config: { bps_limit: 2097152 }, current: null, samples: [] } };
  });
  assert.equal(formatRate(bandwidth.config.bps_limit), "16.00 Mbps");
  assert.equal(formatRate(0), "0.00 Mbps");
  assert.equal(formatRate(null), "未采集");
  assert.equal(formatRatio(0), "0.00%");
  assert.equal(formatRatio(undefined), "未采集");
  assert.deepEqual(savedTraffic({ bytes: 0, estimate: false, basis: "peer_bytes" }, false), { bytes: 0, basis: "peer_bytes" });
  assert.equal(savedTraffic({ bytes: 0, estimate: true }, false), null);
});

test("polling suppresses overlap and stale responses, stops when hidden or when Scope is lost", async () => {
  const running = new Map();
  let next = 0;
  const clock = { setInterval(fn) { const id = next++; running.set(id, fn); return id; }, clearInterval(id) { running.delete(id); } };
  const loads = [], frames = [], denials = [];
  const poll = startDistributionPoller({ clock, interval: 10000, load: signal => new Promise((resolve, reject) =>
    loads.push({ signal, resolve, reject })), publish: reply => frames.push(reply), deny: status => denials.push(status) });
  const first = poll.resume();
  running.get(0)();
  assert.equal(loads.length, 1);
  const forced = poll.refresh(true);
  assert.equal(loads[0].signal.aborted, true);
  loads[0].resolve("obsolete");
  await first;
  assert.deepEqual(frames, []);
  poll.pause(true);
  assert.equal(running.size, 0);
  assert.equal(loads[1].signal.aborted, true);
  loads[1].resolve("hidden"); await forced;
  assert.deepEqual(frames, [null]);
  const after = poll.resume();
  loads[2].reject(Object.assign(new Error("no scope"), { status: 403 })); await after;
  assert.deepEqual(denials, [403]);
  assert.equal(running.size, 0);
  await poll.resume();
  assert.equal(loads.length, 3);
});

test("visibility pause retains the loaded policy snapshot and pagehide clears it", async () => {
  const snapshot = { data: { rows: [policy], total: 1 } };
  const frames = [];
  const loads = [];
  const poll = startDistributionPoller({
    load: signal => new Promise(resolve => loads.push({ signal, resolve })),
    publish: frame => frames.push(frame),
  });
  const first = poll.resume();
  loads[0].resolve(snapshot.data);
  await first;
  const pending = poll.refresh(true);
  poll.pause(false);
  assert.equal(loads[1].signal.aborted, true);
  loads[1].resolve("stale");
  await pending;
  assert.deepEqual(frames, [snapshot]);
  poll.pause(true);
  assert.deepEqual(frames, [snapshot, null]);
});

test("only complete unfiltered snapshots export; internal and nested unknown keys are stripped", async () => {
  const rows = [{ ...policy, id: 17, updated_at: "private-audit-timestamp", created_by: "internal",
    config: { ...policy.config, id: 44, private_extra: true }, selectors: [{ ...policy.selectors[0], updated_at: "hidden" }] },
  { ...policy, name: "第二项", id: 19 }];
  const full = await readFullPolicies(signal, async path => {
    assert.equal(path, "/api/v1/ops/catalog/p2p-policies");
    return { result: { policies: rows, total: 2 }, canWrite: false };
  });
  assert.deepEqual(makePolicyExport(full), { replace: false, policies: [policy, { ...policy, name: "第二项" }] });
  assert.throws(() => makePolicyExport(full, "合成"), /局部筛选/);
  assert.throws(() => makePolicyExport({ ...full, rows: rows.slice(0, 1) }), /完整/);
  assert.throws(() => makePolicyExport({ rows: [{ ...policy, config: { p2p_enabled: { id: 4 } } }], total: 1 }), /无法核对/);
  await assert.rejects(readFullPolicies(signal, async () => ({ result: { total: 3, policies: rows } })), /完整/);
});

test("policy JSON import validates size, preserves replace and deliberately handles legacy updates", () => {
  assert.deepEqual(parsePolicyImport(JSON.stringify([policy])), { replace: false, policies: [policy] });
  assert.deepEqual(parsePolicyImport(JSON.stringify({ replace: true, policies: [policy] })), { replace: true, policies: [policy] });
  assert.deepEqual(parsePolicyImport(JSON.stringify({ policies: [{ ...policy, id: 7, updated_at: "ignored" }] })).policies,
    [{ ...policy, id: 7 }]);
  assert.throws(() => parsePolicyImport(JSON.stringify({ replace: true, policies: [{ ...policy, id: 7 }] })), /仅合并/);
  assert.throws(() => parsePolicyImport(JSON.stringify([{ ...policy, id: 8 }, { ...policy, id: 8 }])), /重复/);
  assert.throws(() => parsePolicyImport(JSON.stringify({ replace: 1, policies: [policy] })), /至少一条/);
  assert.throws(() => parsePolicyImport(JSON.stringify({ replace: false, policies: [] })), /至少一条/);
  assert.throws(() => parsePolicyImport("a".repeat(POLICY_IMPORT_BYTES + 1)), /1 MiB/);
  assert.throws(() => parsePolicyImport("大".repeat(350000)), /1 MiB/);
  assert.throws(() => policyPayload({ ...policy, config: { runtime_window: "invalid" } }), /覆盖配置/);
  assert.throws(() => policyPayload({ ...policy, config: { p2p_enabled: 1 } }), /布尔值/);
  assert.throws(() => policyPayload({ ...policy, selectors: [{ key: "site", value: "" }] }), /完整/);
});

test("controlled-label check reads the actual dictionary before write; CRUD uses query policy_id", async () => {
  const traffic = [];
  await checkControlledPolicyLabels({ policies: [policy] }, signal, async path => {
    traffic.push(path);
    return { result: path.endsWith("/label-keys") ? { keys: [{ key: "site", controlled: true }] } : { key: "site", values: ["A"] } };
  });
  assert.deepEqual(traffic, ["/api/v1/ops/catalog/label-keys", "/api/v1/ops/catalog/label-values?key=site"]);
  await assert.rejects(checkControlledPolicyLabels({ policies: [policy] }, signal, async path => ({
    result: path.endsWith("/label-keys") ? { keys: [{ key: "site", controlled: true }] } : { key: "site", values: ["B"] },
  })), /不在受控字典/);
  const configurations = [
    ["create", "POST", "", { id: 7 }], ["update", "PUT", "?policy_id=7", { id: 7 }],
    ["delete", "DELETE", "?policy_id=7", { deleted: true }], ["import", undefined, "", { created: 1, deleted: 0, updated: 0 }],
  ];
  for (const [kind, method, query, reply] of configurations) {
    await writePolicy({ kind, id: 7, payload: policy }, signal, async (path, sentSignal, body, verb) => {
      assert.equal(path, "/api/v1/ops/catalog/" + (kind === "import" ? "policy-import" : "p2p-policies") + query);
      assert.equal(sentSignal, signal);
      assert.equal(verb, method);
      assert.deepEqual(body, kind === "delete" ? {} : policy);
      return { result: reply };
    });
  }
});
