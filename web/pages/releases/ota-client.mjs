const root = "/api/v1/ops/ota";
const uuidPattern = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const nilUUID = "00000000-0000-0000-0000-000000000000";
export const otaID = id => typeof id === "string" && uuidPattern.test(id) && id !== nilUUID;
const digest = value => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
const version = value => typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value) &&
  (value.length < 19 || value <= "9223372036854775807");
const maxBlob = 8 * 1024 * 1024;
const object = value => value != null && typeof value === "object" && !Array.isArray(value);
const flags = (value, keys) => keys.every(key => typeof value[key] === "boolean");
const word = (value, max = 128) => typeof value === "string" && value.length > 0 && value.length <= max && !/\p{Cc}/u.test(value);
const enumOf = (...values) => value => values.includes(value);
const platform = enumOf("windows", "linux", "android", "macos");
const phase = enumOf("APPLY", "REBOOT", "RECOVER");
const states = enumOf("DRAFT", "APPROVED_FOR_STAGE", "ACTIVE", "STOPPED", "CANCELLED", "EXPIRED", "FINISHED");
const attemptStates = enumOf("APPROVED_FOR_STAGE", "REMOVED", "STAGING", "STAGED", "READY", "APPLY_MAY_HAVE_STARTED", "APPLIED_PENDING_REBOOT",
  "REBOOT_MAY_HAVE_STARTED", "VERIFYING", "UNKNOWN", "RECOVERY_PENDING", "RECOVERED", "VERIFIED", "CANCELLED", "EXPIRED", "FAILED");
const utc = value => typeof value === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(value) &&
  Number.isFinite(Date.parse(value));
const zone = value => word(value, 128) && value !== "Local" && /^[A-Za-z][A-Za-z0-9_+-]*(?:\/[A-Za-z0-9_+-]+)*$/.test(value);
const deviceID = id => typeof id === "string" && id !== "." && id !== ".." && new TextEncoder().encode(id).length <= 100 &&
  /^[\p{L}\p{M}\p{N}._:-]+$/u.test(id);
const reason = value => typeof value === "string" && /^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(value);
const artifactState = enumOf("verified", "revoked", "legacy_unverified", "trust_unavailable");
const shape = (value, required, optional = []) => object(value) &&
  required.every(key => Object.hasOwn(value, key)) &&
  Object.keys(value).every(key => required.includes(key) || optional.includes(key));

export const otaPhases = Object.freeze(["APPLY", "REBOOT", "RECOVER"]);

function ensure(condition, message = "OTA 响应无法核对。") {
  if (!condition) throw new Error(message);
}

function ref(value, validate) {
  ensure(validate(value), "OTA 对象引用无效。");
  return encodeURIComponent(value).replaceAll("%3A", ":");
}

function list(value, validate, max) {
  return Array.isArray(value) && value.length <= max && value.every(row => validate(row));
}

const hasDistinct = (rows, key) => new Set(rows.map(row => row[key])).size === rows.length;
const pageShape = (data, key, check) => shape(data, ["items", "next_after", key]) && typeof data[key] === "boolean" &&
  list(data.items, check, 50) && (data.next_after === null ||
    otaID(data.next_after) && data.next_after === (data.items.at(-1)?.job_id ?? data.items.at(-1)?.file_id));

const artifactFields = ["file_id", "manifest_sha256", "blob_sha256", "trust_state", "row_version", "platform", "model_code",
  "target_version", "environment", "can_revoke", "can_use"];
function artifact(value) {
  if (!shape(value, artifactFields) || !otaID(value.file_id) || !artifactState(value.trust_state) ||
      !flags(value, ["can_revoke", "can_use"])) return false;
  return value.trust_state === "legacy_unverified" ?
    value.manifest_sha256 === null && value.blob_sha256 === null && value.row_version === null &&
      value.environment === null && !value.can_revoke && !value.can_use &&
      (value.platform === null || platform(value.platform)) && (value.model_code === null || word(value.model_code)) &&
      (value.target_version === null || word(value.target_version)) :
    digest(value.manifest_sha256) && digest(value.blob_sha256) && version(value.row_version) && platform(value.platform) &&
    word(value.model_code) && word(value.target_version) && ["fixture", "release"].includes(value.environment) &&
    (value.trust_state === "verified" || !value.can_use) && (value.trust_state !== "revoked" || !value.can_revoke);
}

const windowFields = ["window_start", "window_end", "iana_zone"];
const windowProjection = row => utc(row.window_start) && utc(row.window_end) && Date.parse(row.window_start) < Date.parse(row.window_end) && zone(row.iana_zone);

const jobFields = ["job_id", "file_id", "row_version", "window_revision", "batch_size", "status", ...windowFields, "can_stop"];
function job(value, details = false) {
  return shape(value, details ? [...jobFields, "targets", "phase_requests"] : jobFields) &&
    otaID(value.job_id) && otaID(value.file_id) && version(value.row_version) && version(value.window_revision) &&
    Number.isInteger(value.batch_size) && value.batch_size >= 1 && value.batch_size <= 5 &&
    states(value.status) && flags(value, ["can_stop"]) && windowProjection(value) &&
    (!details || (list(value.targets, target, 100) && hasDistinct(value.targets, "device_id") &&
      list(value.phase_requests, approval, 200) && hasDistinct(value.phase_requests, "phase_id")));
}

function target(value, details = false) {
  const keys = ["device_id", "platform", "canary", "status", "attempt_id", "observed_version", "observed_at", "reboot_verified",
    "recovery_policy", "reason_code", "can_apply_request", "can_reboot_request", "can_recover_request"];
  if (details) keys.push("audit");
  return shape(value, keys) &&
    deviceID(value.device_id) && platform(value.platform) && (value.status === null || attemptStates(value.status)) &&
    (value.attempt_id === null || otaID(value.attempt_id)) &&
    (value.observed_version === null || word(value.observed_version)) && (value.observed_at === null || utc(value.observed_at)) &&
    ["NONE", "A_B", "VENDOR_NATIVE"].includes(value.recovery_policy) && (value.reason_code === null || reason(value.reason_code)) &&
    flags(value, ["canary", "reboot_verified", "can_apply_request", "can_reboot_request", "can_recover_request"]) &&
    (!details || value.audit === null ||
      shape(value.audit, ["occurred_at", "reason_code"]) && utc(value.audit.occurred_at) && reason(value.audit.reason_code));
}

function approval(value) {
  return shape(value, ["phase_id", "phase", "attempt_id", "status", "revision", "approved_at", "expires_at", "can_approve"], ["operation_request_id"]) &&
    (value.operation_request_id === undefined || otaID(value.operation_request_id)) &&
    otaID(value.phase_id) && phase(value.phase) && otaID(value.attempt_id) && reason(value.status) && version(value.revision) &&
    (value.approved_at === null || utc(value.approved_at)) && utc(value.expires_at) && flags(value, ["can_approve"]);
}

function previewProjection(value, file) {
  const included = row => shape(row, ["device_id", "canary"]) && deviceID(row.device_id) && typeof row.canary === "boolean";
  const excluded = row => shape(row, ["device_id", "reason_code"]) && deviceID(row.device_id) && reason(row.reason_code);
  return shape(value, ["file_id", "preview_digest", "target_set_digest", ...windowFields, "targets", "excluded", "can_create"]) &&
    value.file_id === file && digest(value.preview_digest) && digest(value.target_set_digest) &&
    windowProjection(value) && flags(value, ["can_create"]) &&
    list(value.targets, included, 100) && list(value.excluded, excluded, 100) &&
    hasDistinct([...value.targets, ...value.excluded], "device_id");
}

const notices = {
  400: "请求格式无效。请检查所选制品、设备和维护窗。", 401: "登录会话已失效。",
  403: "当前会话无此 OTA 操作权限。", 404: "当前 OTA 对象不可见或不存在。",
  409: "任务或授权已变化。请重新读取并核对。", 413: "上传内容超过 OTA 入口限制。",
  503: "OTA 的信任、时间或存储暂不可用。",
};

async function request(path, validate, signal, reader, { body, key, expected = 200 } = {}) {
  ensure(key === undefined || otaID(key), "请求幂等键无效。");
  const post = body !== undefined;
  const form = body instanceof FormData;
  const headers = { Accept: "application/json", ...(post && !form ? { "Content-Type": "application/json" } : {}),
    ...(key ? { "Idempotency-Key": key } : {}) };
  const response = await reader(root + path, {
    method: post ? "POST" : "GET", credentials: "same-origin", mode: "same-origin", redirect: "error",
    cache: "no-store", signal, headers, ...(post ? { body: form ? body : JSON.stringify(body) } : {}),
  });
  if (!response.ok) throw Object.assign(new Error(notices[response.status] || "OTA 服务暂不可用。"), { status: response.status });
  ensure(response.status === expected && response.headers.get("Cache-Control") === "no-store");
  const data = await response.json().catch(() => null);
  signal?.throwIfAborted();
  ensure(validate(data));
  return data;
}

function pageQuery(after) {
  ensure(after == null || otaID(after), "OTA 分页引用无效。");
  return "?" + new URLSearchParams(after ? { limit: "20", after } : { limit: "20" });
}

const jobPath = id => "/jobs/" + ref(id, otaID);
const artifactPath = id => "/artifacts/" + ref(id, otaID);
export const listOTAArtifacts = (after, signal, reader = fetch) =>
  request("/artifacts" + pageQuery(after), result => pageShape(result, "can_publish", artifact), signal, reader);
export const readOTAArtifact = (id, signal, reader = fetch) =>
  request(artifactPath(id), result => artifact(result) && result.file_id === id, signal, reader);
export const listOTAJobs = (after, signal, reader = fetch) =>
  request("/jobs" + pageQuery(after), result => pageShape(result, "can_create", job), signal, reader);
export const readOTAJob = (id, signal, reader = fetch) =>
  request(jobPath(id), result => job(result, true) && result.job_id === id, signal, reader);
export const readOTATarget = (id, device, signal, reader = fetch) =>
  request(jobPath(id) + "/targets/" + ref(device, deviceID), result => target(result, true) && result.device_id === device, signal, reader);

export function uploadOTAArtifact({ manifest, signature, blob }, key, signal, reader = fetch) {
  ensure(manifest instanceof Blob && manifest.size > 0 && manifest.size <= 65_536 &&
    signature instanceof Blob && signature.size === 64 && blob instanceof Blob && blob.size > 0 && blob.size <= maxBlob,
  "清单不得超过 64 KiB，签名须为 64 字节，合成制品须为非空且不得超过 8 MiB。");
  ensure(otaID(key), "制品上架缺少有效的请求幂等键。");
  const form = new FormData();
  form.append("manifest", new Blob([manifest], { type: "application/json" }), "manifest.json");
  form.append("signature", new Blob([signature], { type: "application/octet-stream" }), "signature.bin");
  form.append("blob", new Blob([blob], { type: "application/octet-stream" }), "artifact.bin");
  const valid = result => shape(result, ["file_id", "manifest_sha256", "trust_state"]) &&
    otaID(result.file_id) && digest(result.manifest_sha256) && result.trust_state === "verified";
  return request("/artifacts", valid, signal, reader, { body: form, key, expected: 201 });
}

export function revokeOTAArtifact(id, rowVersion, why, key, signal, reader = fetch) {
  ensure(version(rowVersion) && reason(why) && otaID(key), "缺少当前制品版本与撤销原因。");
  return request(artifactPath(id) + "/revoke", row => artifact(row) && row.file_id === id, signal, reader,
    { body: { expected_row_version: rowVersion, reason_code: why }, key });
}

const offset = /^(?:[+-](?:0\d|1[0-4]):[0-5]\d)$/;
export function otaWindowTime(local, utcOffset) {
  if (typeof local !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d)?$/.test(local) || !offset.test(utcOffset ?? "")) return null;
  const value = local.length === 16 ? local + ":00" + utcOffset : local + utcOffset;
  return Number.isFinite(Date.parse(value)) ? value : null;
}

function jobBody(value) {
  const { file_id, device_ids, window_start, window_end, iana_zone, batch_size } = value;
  ensure(otaID(file_id) && list(device_ids, deviceID, 100) && device_ids.length > 0 && new Set(device_ids).size === device_ids.length &&
    otaWindowTime(window_start?.slice(0, -6), window_start?.slice(-6)) === window_start &&
    otaWindowTime(window_end?.slice(0, -6), window_end?.slice(-6)) === window_end &&
    Date.parse(window_start) < Date.parse(window_end) && zone(iana_zone) &&
    Number.isInteger(batch_size) && batch_size >= 1 && batch_size <= 5, "请核对制品、设备、批次与带时区偏移的维护窗。");
  return { file_id, device_ids, window_start, window_end, iana_zone, batch_size };
}

export const previewOTAJob = (draft, signal, reader = fetch) =>
  request("/jobs/preview", row => previewProjection(row, draft.file_id), signal, reader, { body: jobBody(draft) });

export function createOTAJob(draft, previewDigest, key, signal, reader = fetch) {
  ensure(digest(previewDigest) && otaID(key), "请先重新预检并核对冻结范围。");
  return request("/jobs", row => job(row), signal, reader, {
    body: { ...jobBody(draft), preview_digest: previewDigest }, key, expected: 201,
  });
}

function mutationBody(rowVersion, why, key) {
  ensure(version(rowVersion) && reason(why) && otaID(key), "缺少当前任务版本、原因或幂等键。");
  return { expected_job_version: rowVersion, reason_code: why };
}

export function stopOTAJob(id, rowVersion, why, key, signal, reader = fetch) {
  return request(jobPath(id) + "/stop", row => job(row) && row.job_id === id, signal, reader,
    { body: mutationBody(rowVersion, why, key), key });
}

export function requestOTAPhase(id, rowVersion, name, attempt, why, key, signal, reader = fetch) {
  ensure(phase(name) && otaID(attempt), "危险阶段及其尝试引用无效。");
  return request(jobPath(id) + "/phase-requests", row => approval(row) && row.attempt_id === attempt && row.phase === name, signal, reader, {
    body: { ...mutationBody(rowVersion, why, key), phase: name, attempt_id: attempt }, key, expected: 201,
  });
}

export function approveOTAPhase(id, rowVersion, phaseID, attempt, why, key, signal, reader = fetch) {
  ensure(otaID(attempt), "危险阶段的尝试引用无效。");
  return request(jobPath(id) + "/phase-requests/" + ref(phaseID, otaID) + "/approve",
    row => approval(row) && row.phase_id === phaseID && row.attempt_id === attempt, signal, reader,
    { body: { ...mutationBody(rowVersion, why, key), attempt_id: attempt }, key });
}
