import { authorityVersion } from "./session-authority.mjs";
import { consoleHref } from "./route.mjs";

const operations = "/api/v1/ops/operation-requests";
const policy = "/api/v1/ops/operation-review/policy";
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const digest = /^[a-f0-9]{64}$/;

export class OperationError extends Error {
  constructor(status, code) {
    super(code || "OPERATION_AUTHORITY_UNAVAILABLE");
    this.name = "OperationError";
    this.status = status;
    this.code = this.message;
  }
}

export function operationErrorMessage(error) {
  if (error?.code === "OPERATION_SELF_APPROVAL_FORBIDDEN") return "不能审批自己发起的操作，请由另一位有权限的同事审批。";
  if (error?.code === "EMERGENCY_READ_ONLY" || error?.code === "RBAC_EMERGENCY_READ_ONLY") return "紧急只读已启用，暂不能操作。";
  switch (error?.status) {
  case 400: return "操作输入无效，请核对后再试。";
  case 401: return "登录会话已失效。";
  case 403: return "当前权限或状态不允许此操作。";
  case 404: return "操作申请或范围已不可见。";
  case 409: return "版本、范围或工单状态已变化，请刷新并重新核对。";
  default: return "操作服务暂不可用，请稍后重试。";
  }
}

function requireVersion(value) {
  if (!authorityVersion(value)) throw new OperationError(400, "INVALID_OPERATION_VERSION");
  return value;
}
function requireUUID(id) {
  if (typeof id !== "string" || !uuid.test(id) || !/[1-9a-f]/.test(id)) {
    throw new OperationError(400, "INVALID_OPERATION_ID");
  }
  return id;
}
function requireDigest(sha) {
  if (typeof sha !== "string" || !digest.test(sha)) throw new OperationError(400, "INVALID_OPERATION_DIGEST");
  return sha;
}
export function operationIdempotencyKey() {
  return globalThis.crypto.randomUUID();
}
export function operationRequestHref(id) {
  return consoleHref("operations", "approvals", id ? { id } : {});
}
function queryString(values, keys) {
  const query = new URLSearchParams();
  for (const key of keys) {
    const value = values?.[key];
    if (value != null && value !== "") query.set(key, String(value));
  }
  return query.size ? "?" + query : "";
}

async function request(path, signal, { method = "GET", body, key } = {}) {
  signal?.throwIfAborted();
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (key !== undefined) headers["Idempotency-Key"] = requireUUID(key);
  let response;
  try {
    response = await fetch(path, { method, mode: "same-origin", credentials: "same-origin", cache: "no-store",
      redirect: "error", headers, signal, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (error) {
    signal?.throwIfAborted();
    if (error?.name === "AbortError") throw error;
    throw new OperationError(503, "OPERATION_AUTHORITY_UNAVAILABLE");
  }
  const result = await response.json().catch(() => null);
  signal?.throwIfAborted();
  if (!response.ok) {
    // Do not display arbitrary server messages or bodies: some requests are
    // made from restricted projections that must not disclose hidden refs.
    const code = typeof result?.error === "string" && /^[A-Z0-9_]+$/.test(result.error) ? result.error : "";
    throw new OperationError(response.status, code);
  }
  if (response.status === 204) return null;
  if (!result || typeof result !== "object" || Array.isArray(result)) {
    throw new OperationError(503, "INVALID_OPERATION_RESPONSE");
  }
  return result;
}

export function previewOperation(candidate, signal) {
  return request(operations + "/preview", signal, { method: "POST", body: candidate });
}
export function submitOperation(candidate, preview, signal, key = operationIdempotencyKey()) {
  if (typeof preview?.preview_proof !== "string" || !preview.preview_proof) throw new OperationError(400, "INVALID_OPERATION_PROOF");
  return request(operations, signal, { method: "POST", key, body: {
    ...candidate, preview_proof: preview.preview_proof, preview_sha256: requireDigest(preview.preview_sha256),
    expected_policy_version: requireVersion(preview.policy_version), expected_authz_version: requireVersion(preview.authz_version),
  } });
}
function mutateOperation(id, endpoint, body, signal, key, decision) {
  return request(`${operations}/${requireUUID(id)}/${endpoint}`, signal, {
    method: "POST", key, body: {
      expected_revision: requireVersion(body?.expected_revision),
      ...(endpoint !== "withdraw" || body?.snapshot_sha256 ? { snapshot_sha256: requireDigest(body?.snapshot_sha256) } : {}),
      ...(decision ? { decision } : {}),
      reason: body?.reason ?? "",
    },
  });
}
export function confirmOperation(id, body, signal, key = operationIdempotencyKey()) {
  return mutateOperation(id, "confirm", body, signal, key);
}
export function approveOperation(id, body, signal, key = operationIdempotencyKey()) {
  return mutateOperation(id, "decision", body, signal, key, "approve");
}
export function rejectOperation(id, body, signal, key = operationIdempotencyKey()) {
  return mutateOperation(id, "decision", body, signal, key, "reject");
}
export function withdrawOperation(id, body, signal, key = operationIdempotencyKey()) {
  return mutateOperation(id, "withdraw", body, signal, key);
}
export function listOperations(query, signal) {
  return request(operations + queryString(query, ["view", "kind", "state", "limit", "cursor"]), signal);
}
export function operationDetail(id, signal) {
  return request(`${operations}/${requireUUID(id)}`, signal);
}
export function operationTargets(id, query, signal) {
  return request(`${operations}/${requireUUID(id)}/targets` + queryString(query, ["limit", "cursor"]), signal);
}
export function readOperationPolicy(version, signal) {
  return request(version == null ? policy : `${policy}/versions/${requireVersion(version)}`, signal);
}
export function operationProtectionSets(signal) {
  return request(policy + "/protection-sets", signal);
}
export function operationPolicyAudit(before, signal) {
  return request(policy + "/audit" + (before == null ? "" : "?before=" + requireVersion(before)), signal);
}
export function simulateOperationPolicy(body, signal) {
  return request(policy + "/simulate", signal, { method: "POST", body });
}
export function publishOperationPolicy(body, signal, key = operationIdempotencyKey()) {
  return request(policy, signal, { method: "PUT", key, body: {
    ...body, expected_policy_version: requireVersion(body?.expected_policy_version),
    expected_authz_version: requireVersion(body?.expected_authz_version),
  } });
}
export function operationPolicyDevice(deviceID, signal) {
  return request(policy + "/protection-sets" + queryString({ device_id: deviceID }, ["device_id"]), signal);
}

function releaseSegment(value) {
  if (typeof value !== "string" || !/^[a-zA-Z0-9._-]{1,256}$/.test(value) || value === "." || value === "..") {
    throw new OperationError(400, "INVALID_RELEASE_REFERENCE");
  }
  return value;
}

// Push consumes its authorized plan; pause independently stops it.
export async function pushOperationReleaseBatch(task, batch, confirmTaskName, signal, key = operationIdempotencyKey()) {
  const result = await request(`/api/v1/ops/releases/${releaseSegment(task)}/batches/${releaseSegment(batch)}/push`, signal, {
    method: "POST", body: { confirm_task_name: confirmTaskName }, key,
  });
  const counts = [result?.total_devices, result?.success_count, result?.fail_count, result?.skipped_count];
  if (result?.batch_id !== batch || !counts.every(n => Number.isSafeInteger(n) && n >= 0)) {
    throw new OperationError(503, "INVALID_RELEASE_RECEIPT");
  }
  return result;
}
export async function pauseOperationRelease(task, signal, key = operationIdempotencyKey()) {
  const result = await request(`/api/v1/ops/releases/${releaseSegment(task)}/pause`, signal, { method: "POST", body: {}, key });
  if (result?.task_id !== task || result?.status !== "paused") throw new OperationError(503, "INVALID_RELEASE_RECEIPT");
  return result;
}

// The controlled reboot retains its byte-for-byte R1 original verification.
// These fields bind the existing Draft gesture to the previewed operation mode.
export function controlledDraftPolicy(headers) {
  const effectiveMode = headers.get("X-Jarvis-Operation-Mode");
  const policyVersion = headers.get("X-Jarvis-Policy-Version");
  const authzVersion = headers.get("X-Jarvis-Authz-Version");
  return ["direct", "self_confirm", "dual_review"].includes(effectiveMode) &&
    authorityVersion(policyVersion) && authorityVersion(authzVersion) ?
    { effective_mode: effectiveMode, policy_version: policyVersion, authz_version: authzVersion } : null;
}

export function controlledDraftSubmitFields(policy) {
  return policy ? {
    expected_policy_version: requireVersion(policy.policy_version),
    expected_authz_version: requireVersion(policy.authz_version),
  } : {};
}

export function operationPolicyDevices(query, page, signal) {
  const params = new URLSearchParams({ page: String(page) });
  if (query) params.set("device_query", query);
  return request(policy + "/protection-sets?" + params, signal);
}
