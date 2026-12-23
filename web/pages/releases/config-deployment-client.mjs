import { request } from "../../management-client.mjs";
import { digestArtifact, uploadArtifact } from "../../shared/file-catalog-client.mjs";
import { normalizePage } from "../../shared/pagination.mjs";
import { validParameterKey, validateParameterValue } from "../terminal-policy/parameter-policies-data.mjs";

export const configEndpoint = "/api/v1/ops/config-deployments";
export const configKinds = Object.freeze({ runtime_parameters: "运行参数", business_config: "业务配置文件" });
export const maxConfigBytes = 256 * 1024;
export const maxConfigDevices = 16;
const nonzeroUUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const nilUUID = "00000000-0000-0000-0000-000000000000";
const idPattern = /^[\p{L}\p{M}\p{N}._:-]+$/u;
const optionPattern = /^[A-Za-z0-9._:-]{1,256}$/;
const revisionPattern = /^[1-9][0-9]{0,18}$/;
const strictText = new TextEncoder();

export const validConfigUUID = value => typeof value === "string" && nonzeroUUID.test(value) && value !== nilUUID;
export const configDigest = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const scalar = value => typeof value === "string" || typeof value === "boolean" || Number.isFinite(value);
const object = value => !!value && typeof value === "object" && !Array.isArray(value);
const text = (value, limit = 280) => typeof value === "string" && [...value].length <= limit && !/\p{Cc}/u.test(value);
const count = value => Number.isSafeInteger(value) && value >= 0;
const revision = value => typeof value === "string" ? revisionPattern.test(value) &&
  (value.length < 19 || value <= "9223372036854775807") : Number.isSafeInteger(value) && value > 0;
const deviceID = value => text(value, 100) && idPattern.test(value) && value !== "." && value !== "..";
const optionID = value => typeof value === "string" && optionPattern.test(value) && value !== "." && value !== "..";
const hasKind = value => Object.hasOwn(configKinds, value);
const emptyDigest = value => value == null || value === "" || configDigest(value);
const businessPlatform = value => ["linux", "windows", "android"].includes(value);
const activationModes = new Set(["hot_reload", "service_restart", "reboot_required"]);

function expect(condition, message = "配置下发接口响应无法核对。") {
  if (!condition) throw new Error(message);
}

function targets(ids, allowEmpty = false) {
  expect(Array.isArray(ids) && (allowEmpty || ids.length > 0) && ids.length <= maxConfigDevices && ids.every(deviceID) &&
    new Set(ids).size === ids.length, `请选择有效且不重复的目标设备（最多 ${maxConfigDevices} 台）。`);
  return ids.slice();
}

// JSON.parse alone discards duplicate member names. Read a single object of
// literal values so escaped names are checked before building the request.
export function parseConfigExtensions(source) {
  const result = Object.create(null);
  expect(typeof source === "string" && strictText.encode(source).length <= 8192, "扩展参数 JSON 不能超过 8 KiB。");
  if (!source.trim()) return result;
  const stringToken = /"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
  const valueToken = /(?:true|false|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/y;
  const whitespace = /[ \t\r\n]*/y;
  const format = "扩展参数须为标准 JSON 对象，值仅支持字符串、有限数字或布尔值。";
  let at = 0;
  function space() {
    whitespace.lastIndex = at;
    whitespace.exec(source);
    at = whitespace.lastIndex;
  }
  function token(pattern) {
    pattern.lastIndex = at;
    const hit = pattern.exec(source);
    if (!hit) return undefined;
    at = pattern.lastIndex;
    return JSON.parse(hit[0]);
  }
  space();
  expect(source[at++] === "{", format);
  space();
  if (source[at] !== "}") {
    for (;;) {
      const key = token(stringToken);
      expect(validParameterKey(key) && !Object.hasOwn(result, key), "扩展参数包含无效、重复或保留键。");
      space();
      expect(source[at++] === ":", format);
      space();
      const value = source[at] === '"' ? token(stringToken) : token(valueToken);
      expect(scalar(value), format);
      result[key] = value;
      space();
      if (source[at] !== ",") break;
      at++;
      space();
    }
  }
  expect(source[at++] === "}", format);
  space();
  expect(at === source.length, format);
  return result;
}

export function prepareRuntimePreview({ deviceIds, template, definitions = [], selectedKeys, parameters = {}, extensions = "" }) {
  expect(Array.isArray(selectedKeys) && selectedKeys.length > 0 && new Set(selectedKeys).size === selectedKeys.length,
    "请选择至少一个要下发的参数。");
  expect(!template || validConfigUUID(template.id) && revision(template.revision) && object(template.values), "模板版本无效，请刷新可用选项。");
  const known = new Map(definitions.map(item => [item.key, item]));
  const extra = parseConfigExtensions(extensions);
  const manual = Object.create(null);
  const selected = new Set(selectedKeys);
  expect(Object.keys(extra).every(key => selected.has(key) && known.has(key)), "请先勾选扩展 JSON 中的已登记参数。");
  for (const key of selectedKeys) {
    expect(validParameterKey(key) && known.has(key), "选中的参数定义已变化，请重新选择。");
    const sources = [template?.values, parameters, extra].filter(value => value && Object.hasOwn(value, key));
    expect(sources.length === 1 && scalar(sources[0][key]), `参数 ${key} 必须且只能由一个来源提供有效值。`);
    const definition = known.get(key);
    const issue = validateParameterValue({ type: definition.control_type, min: definition.min, max: definition.max,
      options: definition.options?.map(option => option.value) ?? [] }, sources[0][key]);
    expect(!issue, `${definition.name || key} ${issue}`);
    if (sources[0] === parameters) manual[key] = parameters[key];
  }
  return { kind: "runtime_parameters", device_ids: targets(deviceIds), selected_keys: [...selectedKeys], parameters: manual,
    ...(template ? { template_id: template.id, template_revision: String(template.revision) } : {}),
    ...(Object.keys(extra).length ? { agent_extensions: extra } : {}) };
}

export function configByteLength(content) {
  return typeof content === "string" ? strictText.encode(content).length : 0;
}

function configExtension(filename) {
  const extension = /\.(json|yaml|yml|xml|ini|conf)$/i.exec(filename)?.[1].toLowerCase();
  return extension === "yml" ? "yaml" : extension;
}

export function matchingConfigFiles(files, profile, pathID) {
  const pathExtension = pathID ? configExtension(profile?.paths.find(path => path.id === pathID)?.label) : undefined;
  return files.filter(file => file.size_bytes > 0 && file.size_bytes <= maxConfigBytes &&
    (!profile || !file.platform || file.platform === profile.platform) &&
    (!pathID || (pathExtension !== undefined && configExtension(file.name) === pathExtension)));
}

export function prepareBusinessPreview({ deviceIds, profile, path, fileId, content, mode, service }) {
  expect(validConfigUUID(profile?.id) && revision(profile.revision) && businessPlatform(profile.platform) && optionID(path),
    "请选择有效的业务配置档案与登记路径。macOS 不支持业务配置文件下发。");
  expect(activationModes.has(mode) && (mode === "reboot_required" ? !service : optionID(service)), "请选择有效的生效方式与登记服务。");
  const byFile = fileId !== undefined;
  expect(byFile ? optionID(fileId) && content === undefined : typeof content === "string" && content.length > 0,
    "请选择一个文件库制品或提供在线配置内容。两种来源只能选择一种。");
  if (!byFile) expect(configByteLength(content) <= maxConfigBytes, "配置内容不能超过 256 KiB（按 UTF-8 字节计算）。");
  return { kind: "business_config", device_ids: targets(deviceIds), profile_id: profile.id, profile_revision: String(profile.revision),
    path_option_id: path, activation_mode: mode, ...(service ? { service_option_id: service } : {}),
    ...(byFile ? { file_id: fileId } : { content_text: content }) };
}

async function call(path, signal, send, payload, acceptedStatus) {
  signal?.throwIfAborted();
  const { result, status } = await send(path, signal, payload);
  signal?.throwIfAborted();
  expect(object(result) && (!acceptedStatus || status === acceptedStatus));
  return result;
}

function taskPath(id) {
  expect(validConfigUUID(id), "配置任务编号无效。");
  return configEndpoint + "/" + id;
}

function taskSummary(item) {
  expect(validConfigUUID(item?.task_id) && hasKind(item.kind) && text(item.reason) && typeof item.created_at === "string");
  return { task_id: item.task_id, kind: item.kind, reason: item.reason, created_at: item.created_at,
    counts: object(item.counts) ? Object.fromEntries(Object.entries(item.counts).filter(([key, value]) => text(key, 64) && count(value))) : {},
    canWrite: item.can_write === true };
}

async function pageRead(path, query, signal, send, project, idKey, moreFilters = {}) {
  const { page, pageSize } = normalizePage(query);
  const result = await call(path + "?" + new URLSearchParams({ page, page_size: pageSize, ...moreFilters }), signal, send);
  expect(result.page === page && result.page_size === pageSize && count(result.total) && Array.isArray(result.items) &&
    result.items.length <= Math.min(pageSize, result.total));
  const items = result.items.map(project);
  expect(new Set(items.map(item => item[idKey])).size === items.length);
  return { items, total: result.total, canWrite: result.can_write === true, allowPreviews: result.allow_previews === true };
}

export function readConfigList(query, signal, send = request) {
  const kind = query.filters?.kind;
  expect(!kind || hasKind(kind), "配置任务类型无效。");
  return pageRead(configEndpoint, query, signal, send, taskSummary, "task_id", kind ? { kind } : {});
}

export async function readConfigTask(id, signal, send = request) {
  const task = taskSummary(await call(taskPath(id), signal, send));
  expect(task.task_id === id, "配置任务引用已失效。");
  return task;
}

function targetRow(item) {
  expect(deviceID(item?.device_id) && text(item.state, 64) && ["backup", "target", "baseline", "observed"].every(key => emptyDigest(item[key + "_sha256"])));
  return { device_id: item.device_id, state: item.state, phase: text(item.phase, 64) ? item.phase : "",
    error_code: text(item.error_code, 64) ? item.error_code : "", row_version: String(item.row_version ?? ""),
    original_command_id: item.original_command_id, backup_sha256: item.backup_sha256, target_sha256: item.target_sha256,
    baseline_sha256: item.baseline_sha256, observed_sha256: item.observed_sha256, rollback_until: item.rollback_until,
    can_rollback: item.can_rollback === true };
}

export function readConfigTargets(query, signal, send = request) {
  return pageRead(taskPath(query.targetId) + "/targets", query, signal, send, targetRow, "device_id");
}

function auditRow(item) {
  const audit_id = String(item?.audit_id ?? "");
  expect(revisionPattern.test(audit_id) && text(item.action, 64) && typeof item.occurred_at === "string");
  return { audit_id, device_id: deviceID(item.device_id) ? item.device_id : "", attempt_id: validConfigUUID(item.attempt_id) ? item.attempt_id : "",
    action: item.action, reason: text(item.reason) ? item.reason : "", actor_kind: text(item.actor_kind, 32) ? item.actor_kind : "",
    actor_id: text(item.actor_id, 100) ? item.actor_id : "", occurred_at: item.occurred_at };
}

export function readConfigAudit(query, signal, send = request) {
  return pageRead(taskPath(query.targetId) + "/audit", query, signal, send, auditRow, "audit_id");
}

export async function readConfigOptions(ids, signal, send = request) {
  const query = new URLSearchParams(targets(ids, true).map(id => ["device_id", id]));
  const data = await call(configEndpoint + "/options" + (query.size ? "?" + query : ""), signal, send);
  for (const key of ["devices", "profiles", "templates", "definitions", "files"]) expect(Array.isArray(data[key]));
  const option = item => optionID(item?.id) && text(item.label);
  expect(data.devices.every(item => deviceID(item?.device_id) && text(item.platform, 24)) &&
    data.profiles.every(item => validConfigUUID(item?.id) && revision(item.revision) && text(item.name) &&
      text(item.platform, 24) && Array.isArray(item.paths) && item.paths.every(option) && Array.isArray(item.services) && item.services.every(option)) &&
    data.templates.every(item => validConfigUUID(item?.id) && revision(item.revision) && text(item.name) && object(item.values)) &&
    data.definitions.every(item => validParameterKey(item?.key) && revision(item.revision) && text(item.name) && text(item.control_type, 24) &&
      (item.options == null || Array.isArray(item.options) && item.options.every(option => scalar(option?.value) && text(option.label)))) &&
    data.files.every(item => optionID(item?.id) && text(item.name) && configDigest(item.sha256) && count(item.size_bytes)));
  return { ...data, canWrite: data.can_write === true, file_scopes: Array.isArray(data.file_scopes) ? data.file_scopes.filter(scope =>
    (scope?.mode === "global_shared" || scope?.mode === "legacy_global") && scope.key === "" && scope.value === "" ||
    scope?.mode === "restricted" && text(scope.key, 64) && text(scope.value, 128) && !!scope.key && !!scope.value) : [] };
}

export function verifiedConfigDiff(target) {
  const lines = target?.diff;
  if (target?.diff_reason || !configDigest(target?.baseline_sha256) || !configDigest(target?.target_sha256) ||
      target.diff_baseline_sha256 !== target.baseline_sha256 || target.diff_target_sha256 !== target.target_sha256 ||
      !Array.isArray(lines) || lines.length > 256 || !lines.every(line => ["add", "remove", "context"].includes(line?.kind) &&
        typeof line.text === "string") || lines.reduce((total, line) => total + configByteLength(line.text), 0) > 65536) return null;
  return lines.map(({ kind, text: content }) => ({ kind, text: content }));
}

function previewView(item, id) {
  expect(validConfigUUID(item.preview_id) && (!id || item.preview_id === id) && hasKind(item.kind) &&
    configDigest(item.preview_sha256) && Number.isFinite(Date.parse(item.expires_at)) && Array.isArray(item.targets) &&
    item.targets.length <= 50 && item.targets.every(row => deviceID(row?.device_id) && previewStates.has(row.status) &&
      emptyDigest(row.baseline_sha256) && emptyDigest(row.target_sha256)) &&
    new Set(item.targets.map(row => row.device_id)).size === item.targets.length);
  const business = item.kind === "business_config";
  return { preview_id: item.preview_id, preview_sha256: item.preview_sha256, kind: item.kind, expires_at: item.expires_at,
    targets: item.targets.map(row => {
      const lines = business && verifiedConfigDiff(row);
      const parameters = !business && Array.isArray(row.parameters) ? row.parameters.filter(parameter => validParameterKey(parameter?.key)).map(parameter => ({
        key: parameter.key, before: scalar(parameter.before) ? parameter.before : null, after: scalar(parameter.after) ? parameter.after : null,
      })) : [];
      return { device_id: row.device_id, status: row.status, baseline_sha256: row.baseline_sha256, target_sha256: row.target_sha256,
        reason: text(row.reason) ? row.reason : "", diff_reason: business && text(row.diff_reason) ? row.diff_reason : "",
        ...(lines ? { diff: lines, diff_baseline_sha256: row.diff_baseline_sha256, diff_target_sha256: row.diff_target_sha256 } : {}),
        parameters, skipped_keys: !business && Array.isArray(row.skipped_keys) ?
          [...new Set(row.skipped_keys.filter(validParameterKey))].slice(0, 50) : [] };
    }) };
}

const previewStates = new Set(["READY", "SKIPPED_UNSUPPORTED", "SKIPPED_SCOPE", "STALE_BASELINE", "EXPIRED"]);

export async function createConfigPreview(payload, signal, send = request) {
  return previewView(await call(configEndpoint + "/previews", signal, send, payload));
}

export async function readConfigPreview(id, signal, send = request) {
  expect(validConfigUUID(id), "预检编号无效。");
  return previewView(await call(configEndpoint + "/previews/" + id, signal, send), id);
}

function confirmation(key, reason) {
  expect(validConfigUUID(key) && text(reason) && reason.trim().length > 0, "请填写 1–280 字的操作原因。");
  return { idempotency_key: key, reason: reason.trim() };
}

export async function confirmConfigPreview({ preview, key, reason }, signal, send = request) {
  expect(validConfigUUID(preview?.preview_id) && configDigest(preview.preview_sha256) && Date.parse(preview.expires_at) > Date.now() &&
    preview.targets.some(row => row.status === "READY"), "当前预检已失效或没有可下发设备，请重新预检。");
  const data = await call(configEndpoint, signal, send, { preview_id: preview.preview_id, preview_sha256: preview.preview_sha256,
    ...confirmation(key, reason) }, 202);
  expect(validConfigUUID(data.task_id));
  return data.task_id;
}

export async function rollbackConfigTarget({ task, row, key, reason }, signal, send = request) {
  expect(row?.can_rollback && deviceID(row.device_id) && typeof row.row_version === "string" && revision(row.row_version) &&
    validConfigUUID(row.original_command_id) && configDigest(row.backup_sha256), "当前设备没有可验证的回滚凭证。");
  const data = await call(taskPath(task) + "/targets/" + encodeURIComponent(row.device_id) + "/rollback", signal, send,
    { row_version: row.row_version, original_command_id: row.original_command_id, backup_sha256: row.backup_sha256,
      ...confirmation(key, reason) }, 202);
  expect(data.task_id === task, "回滚回执与当前任务不符。");
  return data;
}

export async function uploadConfigFile({ file, platform, scope }, signal) {
  expect(count(file?.size) && file.size > 0 && file.size <= maxConfigBytes && /\.(?:json|yaml|yml|xml|ini|conf)$/i.test(file.name),
    "请选择不超过 256 KiB 的 JSON、YAML、XML、INI 或 CONF 文件。");
  expect(businessPlatform(platform) && scope, "请选择制品适配平台和有效文件分区。");
  const digest = await digestArtifact(file, signal);
  return uploadArtifact({ file, digest, fileType: "system", metadata: { purpose: "business_config", platform },
    partition: { scope_mode: scope.mode, scope_key: scope.key, scope_value: scope.value } }, signal);
}

export const receiptGroups = Object.freeze({ progress: "执行中或成功", activation: "待生效或重载失败", skipped: "已跳过",
  failed: "失败", unknown: "状态未知" });
const progressStates = new Set(["QUEUED", "RESERVED", "SENT", "VALIDATED", "BACKED_UP", "REPLACED", "APPLIED", "RELOADED",
  "NO_CHANGE", "ROLLBACK_QUEUED", "ROLLBACK_VALIDATED", "RESTORED", "ROLLED_BACK"]);
const activationStates = new Set(["APPLIED_PENDING_REBOOT", "RELOAD_FAILED", "RESTORED_RELOAD_FAILED"]);
const failureStates = new Set(["FAILED", "FAILED_BEFORE_WRITE", "STALE_BASELINE", "ROLLBACK_CONFLICT", "EXPIRED"]);

export function configReceiptGroup(state) {
  const key = typeof state === "string" ? state.toUpperCase() : "";
  if (progressStates.has(key)) return "progress";
  if (activationStates.has(key)) return "activation";
  if (key.startsWith("SKIPPED_")) return "skipped";
  if (failureStates.has(key)) return "failed";
  return "unknown";
}
