import test from "node:test";
import assert from "node:assert/strict";
import { configEndpoint, confirmConfigPreview, createConfigPreview, matchingConfigFiles, maxConfigBytes, prepareBusinessPreview,
  prepareRuntimePreview, parseConfigExtensions, readConfigOptions, readConfigTask, rollbackConfigTarget,
  configReceiptGroup, verifiedConfigDiff } from "./config-deployment-client.mjs";

const id = "b8132e25-d40a-4f87-9ed4-f83f59daaa19";
const key = "3567606a-82d8-415b-9e39-bf2f75e70c4f";
const before = "1".repeat(64), after = "2".repeat(64);
const deviceIds = ["synthetic-fixture"], reason = "核对合成配置回执";
const definitions = [{ key: "agent_log_level", control_type: "select", options: [{ value: "warn", label: "Warn" }] },
  { key: "heartbeat_interval_sec", control_type: "number", min: 10, max: 600 }];
const profile = { id, revision: "9223372036854775807", platform: "linux" };

test("runtime payload only contains selected, typed keys with exactly one value source", () => {
  const runtime = prepareRuntimePreview({ deviceIds, definitions, selectedKeys: ["heartbeat_interval_sec"],
    parameters: { agent_log_level: "warn", heartbeat_interval_sec: 30 } });
  assert.deepEqual(JSON.parse(JSON.stringify(runtime)), { kind: "runtime_parameters", device_ids: deviceIds,
    selected_keys: ["heartbeat_interval_sec"], parameters: { heartbeat_interval_sec: 30 } });
  const tmpl = { id, revision: "9007199254740993", values: { agent_log_level: "warn" } };
  assert.equal(prepareRuntimePreview({ deviceIds, definitions, template: tmpl, selectedKeys: ["agent_log_level"] }).template_revision, tmpl.revision);
  assert.throws(() => prepareRuntimePreview({ deviceIds, definitions, template: tmpl, selectedKeys: ["agent_log_level"],
    parameters: { agent_log_level: "warn" } }), /一个来源/);
  assert.throws(() => prepareRuntimePreview({ deviceIds, definitions, selectedKeys: ["heartbeat_interval_sec"],
    extensions: '{"agent_log_level":"warn"}' }), /先勾选/);
  assert.throws(() => prepareRuntimePreview({ deviceIds, definitions, selectedKeys: ["heartbeat_interval_sec"],
    extensions: '{"heartbeat_interval_sec":"30"}' }), /数值/);
});

test("extension map rejects duplicate decoded names, reserved names, nested values and non-standard JSON", () => {
  assert.deepEqual({ ...parseConfigExtensions('{"heartbeat_interval_sec":30, "agent_log_level":"warn", "scheduled":false}') },
    { heartbeat_interval_sec: 30, agent_log_level: "warn", scheduled: false });
  for (const raw of ['{"aa":1,"\\u0061a":2}', '{"__proto__":true}', '{"constructor":false}', '{"prototype":true}',
    '{"aa":[]}', '{"aa":{}}', '{"aa":NaN}', '{"aa":1e999}', '{"aa":null}', '{"aa":true,}', '{"aa":01}']) {
    assert.throws(() => parseConfigExtensions(raw));
  }
});

test("business config only accepts selected option IDs and mutually exclusive sources, with UTF-8 limit", () => {
  const common = { deviceIds, profile, path: "bound-path", mode: "reboot_required" };
  const content = "é".repeat(maxConfigBytes / 2);
  assert.equal(prepareBusinessPreview({ ...common, content }).content_text, content);
  assert.throws(() => prepareBusinessPreview({ ...common, content: content + "a" }), /256 KiB/);
  assert.throws(() => prepareBusinessPreview({ ...common, content, fileId: id }), /只能选择/);
  assert.throws(() => prepareBusinessPreview({ ...common, fileId: id, path: "/local/plain" }), /登记路径/);
  assert.throws(() => prepareBusinessPreview({ ...common, fileId: id, profile: { ...profile, platform: "macos" } }), /macOS/);
  const byFile = prepareBusinessPreview({ ...common, fileId: id });
  assert.equal(byFile.profile_revision, profile.revision);
  assert.ok(!Object.hasOwn(byFile, "content_text"));
});

const diff = [{ kind: "add", text: "<b>当作文本</b>" }];
const observation = { device_id: deviceIds[0], status: "READY", baseline_sha256: before, target_sha256: after,
  diff_baseline_sha256: before, diff_target_sha256: after, diff, raw_device_content: "不要保留" };
const preview = { kind: "business_config", preview_id: id, preview_sha256: after,
  expires_at: new Date(Date.now() + 60_000).toISOString(), targets: [observation] };

test("verified Diff is pure projected text, while unknown device content or mismatched hashes stay hidden", async () => {
  for (const corrupted of [{ ...observation, diff_baseline_sha256: after }, { ...observation, diff_target_sha256: before },
    { ...observation, diff_reason: "首发" }, { ...observation, diff: [{ kind: "html", text: "raw" }] }]) {
    assert.equal(verifiedConfigDiff(corrupted), null);
  }
  assert.deepEqual(verifiedConfigDiff(observation), diff);
  const result = await createConfigPreview({ kind: "business_config" }, undefined, async path => {
    assert.equal(path, configEndpoint + "/previews");
    return { result: { ...preview, content_text: "不要保留" } };
  });
  assert.deepEqual(verifiedConfigDiff(result.targets[0]), diff);
  assert.ok(!JSON.stringify(result).includes("不要保留"));
});

test("runtime preview exposes only typed values and validated per-device skips", async () => {
  const target = { device_id: deviceIds[0], status: "READY", baseline_sha256: before, target_sha256: after,
    reason: "parameter_subset_unsupported", skipped_keys: ["heartbeat_interval_sec", "heartbeat_interval_sec", "__proto__"],
    parameters: [{ key: "agent_log_level", before: "info", after: "warn" }] };
  const result = await createConfigPreview({ kind: "runtime_parameters" }, undefined, async () => ({
    result: { ...preview, kind: "runtime_parameters", targets: [target] },
  }));
  assert.deepEqual(result.targets[0].parameters, target.parameters);
  assert.deepEqual(result.targets[0].skipped_keys, ["heartbeat_interval_sec"]);
  assert.equal(result.targets[0].reason, target.reason);
});

test("confirm and rollback send only expected preconditions and require 202 acknowledgements", async () => {
  const payloads = [];
  const send = async (path, signal, body) => { payloads.push({ path, body }); return { status: 202, result: { task_id: id } }; };
  assert.equal(await confirmConfigPreview({ preview, key, reason }, undefined, send), id);
  assert.deepEqual(payloads[0], { path: configEndpoint, body: { preview_id: id, preview_sha256: after, idempotency_key: key, reason } });
  await assert.rejects(confirmConfigPreview({ preview: { ...preview, targets: [{ status: "SKIPPED_SCOPE" }] }, key, reason }, undefined, send), /失效/);
  await assert.rejects(confirmConfigPreview({ preview: { ...preview, expires_at: "2020-01-01" }, key, reason }, undefined, send), /失效/);
  const row = { device_id: "合成-终端", can_rollback: true, row_version: "9007199254740993", original_command_id: id, backup_sha256: before };
  await rollbackConfigTarget({ task: id, row, key, reason }, undefined, send);
  assert.match(payloads[1].path, /\/targets\/%E5%90%88%E6%88%90-%E7%BB%88%E7%AB%AF\/rollback$/);
  assert.deepEqual(payloads[1].body, { row_version: row.row_version, original_command_id: id, backup_sha256: before, idempotency_key: key, reason });
  await assert.rejects(rollbackConfigTarget({ task: id, row: { ...row, can_rollback: false }, key, reason }, undefined, send), /回滚凭证/);
  await assert.rejects(rollbackConfigTarget({ task: id, row: { ...row, row_version: "9223372036854775808" }, key, reason }, undefined, send), /回滚凭证/);
});

test("scope refresh aborts before request and suppresses a late response", async () => {
  const pre = new AbortController();
  pre.abort();
  await assert.rejects(readConfigTask(id, pre.signal, () => assert.fail("request dispatched")), { name: "AbortError" });
  const mid = new AbortController();
  await assert.rejects(readConfigTask(id, mid.signal, async (_path, signal) => {
    assert.equal(signal, mid.signal);
    mid.abort();
    return { result: { task_id: id, kind: "business_config", reason, created_at: "2026-11-27T12:00:00Z" } };
  }), { name: "AbortError" });
});

test("options query names exact IDs and invalid task IDs fail before HTTP", async () => {
  const data = { devices: [], profiles: [], templates: [], definitions: [], files: [], can_write: true };
  const response = await readConfigOptions(["合成-终端", "second"], undefined, async path => {
    assert.deepEqual(new URL(path, "http://localhost").searchParams.getAll("device_id"), ["合成-终端", "second"]);
    return { result: data };
  });
  assert.equal(response.canWrite, true);
  await assert.rejects(readConfigTask("../releases", undefined, () => assert.fail("request dispatched")), /任务编号/);
});

test("config options allow private global and explicit shared partitions while validating scope labels", async () => {
  const allowed = [
    { mode: "legacy_global", key: "", value: "" },
    { mode: "global_shared", key: "", value: "" },
    { mode: "restricted", key: "region", value: "east" },
  ];
  const data = { devices: [], profiles: [], templates: [], definitions: [], files: [], can_write: true, file_scopes: [
    ...allowed, { mode: "legacy_global", key: "region", value: "east" }, { mode: "restricted", key: "region", value: "" },
    { mode: "unknown", key: "", value: "" },
  ] };
  const response = await readConfigOptions([], undefined, async () => ({ result: data }));
  assert.deepEqual(response.file_scopes, allowed);
});

test("business file selector filters the current platform, exact formats and YAML aliases", () => {
  const formats = ["json", "xml", "ini", "conf", "yaml", "yml"];
  const selected = { platform: "linux", paths: formats.map(ext => ({ id: ext, label: "conf/settings." + ext })) };
  const files = [
    ...formats.map(ext => ({ name: "settings." + ext.toUpperCase(), platform: "linux", size_bytes: 20 })),
    { name: "platform-unset.json", size_bytes: maxConfigBytes },
    { name: "wrong-platform.json", platform: "windows", size_bytes: 20 },
    { name: "platform-any.json", platform: "any", size_bytes: 20 },
    { name: "large.json", platform: "linux", size_bytes: maxConfigBytes + 1 },
    { name: "empty.json", platform: "linux", size_bytes: 0 },
  ];
  const names = path => matchingConfigFiles(files, selected, path).map(file => file.name);
  assert.equal(names("").length, 7);
  assert.deepEqual(names("json"), ["settings.JSON", "platform-unset.json"]);
  for (const ext of ["xml", "ini", "conf"]) assert.deepEqual(names(ext), ["settings." + ext.toUpperCase()]);
  for (const ext of ["yaml", "yml"]) assert.deepEqual(names(ext), ["settings.YAML", "settings.YML"]);
  assert.deepEqual(names("missing"), []);
});

test("receipt grouping keeps device activation, skip, failure and unknown distinct", () => {
  for (const [state, group] of Object.entries({ SENT: "progress", RELOADED: "progress", APPLIED_PENDING_REBOOT: "activation",
    RELOAD_FAILED: "activation", SKIPPED_SCOPE: "skipped", STALE_BASELINE: "failed", ROLLBACK_UNKNOWN: "unknown" })) {
    assert.equal(configReceiptGroup(state), group);
  }
});
