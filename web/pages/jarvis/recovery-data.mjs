import { jarvisPageSize, jarvisRequest } from "../../jarvis-business-client.mjs";
import { isSHA256 } from "../../shared/signed-material.mjs";
import { agentDraftSource } from "./incident-data.mjs";

const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const keyID = /^[a-z0-9][a-z0-9_.-]{0,79}$/;
const recordStates = new Set(["PROPOSED", "APPROVED", "EXPIRED"]);
const executionStates = new Set(["QUEUED", "EFFECT_UNKNOWN", "SCHEDULED", "VERIFIED", "FAILED", "EXPIRED", "UNHEALTHY"]);
export const MAX_RECOVERY_OFFSET = 10000;

export function recoveryPath(id) {
  if (typeof id !== "string" || !uuid.test(id) || id === "00000000-0000-0000-0000-000000000000") {
    throw new Error("恢复提案引用无效。");
  }
  return "/recovery/" + id;
}

function isRecoveryRecord(row) {
  return typeof row?.id === "string" && uuid.test(row.id) && typeof row.device_id === "string" &&
    recordStates.has(row.state) && row.action === "reboot" && isSHA256(row.proposal_sha256);
}

export function normalizeRecoveryOffset(value) {
  const offset = value == null || value === "" ? 0 : Number(value);
  return Number.isSafeInteger(offset) && offset >= 0 && offset <= MAX_RECOVERY_OFFSET ? offset : 0;
}

export async function loadRecoveryQueue({ filters }, signal, read = jarvisRequest) {
  const { offset, size, state } = filters;
  const response = await read("/recovery?offset=" + normalizeRecoveryOffset(offset), signal);
  if (response.offset !== offset || !Array.isArray(response.jobs) || response.jobs.length > jarvisPageSize ||
      !response.jobs.every(isRecoveryRecord) || new Set(response.jobs.map(job => job.id)).size !== response.jobs.length) {
    throw new Error("恢复提案列表无法核对。");
  }
  const candidates = response.jobs.slice(0, size);
  return {
    items: recordStates.has(state) ? candidates.filter(job => job.state === state) : candidates,
    hasNext: response.jobs.length > size && offset + size <= MAX_RECOVERY_OFFSET,
    capped: response.jobs.length > size && offset + size > MAX_RECOVERY_OFFSET,
  };
}

function validExecution(record, execution) {
  if (execution?.job_id !== record.id || execution.device_id !== record.device_id ||
      execution.proposal_sha256 !== record.proposal_sha256 || !uuid.test(execution.command_id ?? "") ||
      !executionStates.has(execution.state)) return false;
  if (execution.state === "VERIFIED" || execution.state === "UNHEALTHY") {
    return typeof execution.health_key_id === "string" && !!execution.health_key_id &&
      typeof execution.health_actor === "string" && !!execution.health_actor && Number.isFinite(Date.parse(execution.health_at));
  }
  return true;
}

export async function loadRecoveryRecord(id, signal, read = jarvisRequest) {
  const path = recoveryPath(id);
  const record = await read(path, signal);
  if (record.id !== id || !isRecoveryRecord(record)) throw new Error("恢复提案引用已改变，请刷新核对。");
  const agentSource = agentDraftSource(record.agent_source);
  const detail = agentSource ? { record, agentSource } : { record };
  if (record.execution == null) return { ...detail, execution: null };
  try {
    const execution = await read(path + "/execution", signal);
    if (!validExecution(record, execution) || execution.command_id !== record.execution.command_id) {
      throw new Error("恢复执行记录与提案不一致。");
    }
    return { ...detail, execution };
  } catch (error) {
    if (signal?.aborted || error.status === 401 || error.status === 403) throw error;
    return { ...detail, execution: null, executionError: error };
  }
}

export function checkRecoveryProposal(json, record) {
  const valid = json.id === record.id && json.device_id === record.device_id &&
    json.action === record.action && typeof json.reason === "string" &&
    Number.isFinite(Date.parse(json.expires_at)) && Date.parse(json.expires_at) === Date.parse(record.expires_at);
  if (!valid) throw new Error("原件中的提案、设备、动作或有效期与记录不一致。");
}

export function checkRecoveryHealth(json, record, execution) {
  const bound = json.job_id === record.id && json.device_id === record.device_id &&
    json.command_id === execution.command_id && json.proposal_sha256 === record.proposal_sha256;
  if (!bound) throw new Error("独立证据中的提案、设备、指令或摘要与当前执行不一致。");
  if (!keyID.test(json.key_id ?? "") || !isSHA256(json.evidence_sha256) ||
      !["HEALTHY", "UNHEALTHY"].includes(json.verdict) ||
      ![json.observed_at, json.boot_before, json.boot_after].every(Number.isSafeInteger)) {
    throw new Error("独立证据须包含有效的观察者、证据摘要、结论和时间字段。");
  }
}

function unknownResult() {
  return Object.assign(new Error("服务端回执无法核对。"), { uncertain: true });
}

export async function createRecoveryProposal(deviceID, reason, ttl, signal, write = jarvisRequest) {
  const value = typeof reason === "string" ? reason.trim() : "";
  if (!deviceID || !value || new TextEncoder().encode(value).length > 4096 ||
      !Number.isInteger(ttl) || ttl < 60 || ttl > 86400) throw new Error("请选择一台设备，填写恢复理由和有效期。");
  const result = await write("/recovery", signal, { device_id: deviceID, action: "reboot", reason: value, ttl_seconds: ttl });
  if (!isRecoveryRecord(result) || result.device_id !== deviceID || result.state !== "PROPOSED") throw unknownResult();
  return result;
}

export async function approveRecoveryProposal(record, material, actor, signal, write = jarvisRequest) {
  if (record.state !== "PROPOSED" || material?.verified !== true || material.sha256 !== record.proposal_sha256 || !actor) {
    throw new Error("请先用当前会话核对原件完整 SHA-256。");
  }
  checkRecoveryProposal(material.json, record);
  const result = await write(recoveryPath(record.id) + "/approve", signal, { proposal_sha256: material.sha256 });
  if (!isRecoveryRecord(result) || result.id !== record.id || result.proposal_sha256 !== material.sha256 ||
      result.device_id !== record.device_id || result.state !== "APPROVED" || result.approved_by !== actor) throw unknownResult();
  return result;
}

export async function dispatchRecoveryProposal(record, signal, write = jarvisRequest) {
  if (record.state !== "APPROVED" || record.execution != null || !isSHA256(record.proposal_sha256)) {
    throw new Error("只有已审批且没有派发记录的恢复提案可派发。");
  }
  const result = await write(recoveryPath(record.id) + "/dispatch", signal, { proposal_sha256: record.proposal_sha256 });
  if (!validExecution(record, result) || result.state !== "QUEUED") throw unknownResult();
  return result;
}

export async function submitRecoveryHealth(record, execution, material, signal, write = jarvisRequest) {
  if (!["EFFECT_UNKNOWN", "SCHEDULED"].includes(execution?.state) ||
      !material?.originalBase64 || !material.signatureBase64) throw new Error("请先预检当前独立观察者的原件和签名。");
  checkRecoveryHealth(material.json, record, execution);
  const result = await write(recoveryPath(record.id) + "/health", signal, {
    original: material.originalBase64, signature: material.signatureBase64,
  });
  if (!validExecution(record, result) || result.command_id !== execution.command_id ||
      result.health_key_id !== material.json.key_id ||
      result.state !== (material.json.verdict === "HEALTHY" ? "VERIFIED" : "UNHEALTHY")) throw unknownResult();
  return result;
}

export function recoveryWriteFailure(error) {
  if (error.code === "DISPATCH_DISABLED") return { message: "网关尚未配置独立 mTLS 恢复通道。", reconcile: true };
  if (error.status === 409 || error.uncertain || error instanceof TypeError || error.status >= 500 ||
      error.message === "管理接口响应无法验证。") {
    return { message: "提交状态需对账。请刷新恢复记录并核对当前状态。", reconcile: true };
  }
  return { message: error.message || "提交暂不可用。", reconcile: false };
}
