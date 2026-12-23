import { allJarvisItems, jarvisPageSize, jarvisQuery, jarvisRequest } from "../../jarvis-business-client.mjs";
import { loadOrganizationDevices } from "../../shared/organization-client.mjs";
import { createOffsetPageSource } from "../../shared/pagination.mjs";
import { readReleaseBatch, readReleaseList } from "../releases/release-client.mjs";

const trackPattern = /^[a-z0-9][a-z0-9._-]{0,79}$/;
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const validTrack = value => typeof value === "string" && trackPattern.test(value);
export const validUUID = value => typeof value === "string" && uuidPattern.test(value) && value !== "00000000-0000-0000-0000-000000000000";
export const validDigest = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
export const canaryTitleMaxBytes = 256;
const unsigned = value => Number.isSafeInteger(value) && value >= 0;
const sequence = value => {
  if (typeof value === "number") return unsigned(value) && value > 0 ? value : null;
  return typeof value === "string" && /^[1-9][0-9]{0,15}$/.test(value) && Number.isSafeInteger(Number(value)) ? Number(value) : null;
};

export function catalogPath(track, number) {
  const ordinal = sequence(number);
  if (!validTrack(track) || ordinal === null) throw new Error("签名目录引用无效。");
  return `/catalog/${track}/${ordinal}`;
}

export function canaryPath(id) {
  if (!validUUID(id)) throw new Error("评审计划引用无效。");
  return `/canary/${id}`;
}

export function reviewPage(path, key, isRow, send = jarvisRequest) {
  return createOffsetPageSource(async ({ offset, filters }, signal) => {
    const base = Number(filters?.offset ?? 0);
    const absolute = base + offset;
    if (!unsigned(base) || absolute > 10000) return { items: [], hasNext: false };
    const result = await send(jarvisQuery(path, { offset: absolute, ...(filters?.track && { track: filters.track }) }), signal);
    const items = result[key];
    if (result.offset !== absolute || !Array.isArray(items) || items.length > jarvisPageSize || !items.every(isRow)) {
      throw new Error("列表响应无法核对。");
    }
    return { items, hasNext: absolute < 10000 && items.length === jarvisPageSize };
  }, { maxOffset: 10100 });
}

export async function readCanary(id, signal, send = jarvisRequest) {
  const result = await send(canaryPath(id), signal);
  if (result.id !== id || !unsigned(result.revision) || !Array.isArray(result.target_ids)) throw new Error("评审详情无法核对。");
  return result;
}

export async function readCatalogEntry(track, number, signal, send = jarvisRequest) {
  const result = await send(catalogPath(track, number), signal);
  if (result.track !== track || result.sequence !== sequence(number) || !validDigest(result.manifest_sha256)) {
    throw new Error("签名条目响应无法核对。");
  }
  return result;
}

export async function readCanaryTaskOptions(signal, read = readReleaseList) {
  const items = [];
  for (let page = 1; ; page++) {
    const reply = await read({ page, pageSize: 100 }, signal);
    signal.throwIfAborted();
    items.push(...reply.items);
    if (!reply.items.length || items.length >= reply.total) return items.filter(row => validUUID(row.task_id));
  }
}

export async function readCanaryMembers(task, batch, signal, read = readReleaseBatch) {
  const ids = new Set();
  let total;
  for (let page = 1; ; page++) {
    const result = await read({ task, batch, page, pageSize: 100 }, signal);
    signal.throwIfAborted();
    total ??= result.total;
    if (total !== result.total || total < 1 || total > 256) throw new Error("当前批次成员无法核对，评审批次应有 1 至 256 台设备。");
    for (const row of result.items) {
      if (ids.has(row.device_id)) throw new Error("批次成员已变化，请重新读取。");
      ids.add(row.device_id);
    }
    if (page * 100 >= total) break;
    if (result.items.length !== 100) throw new Error("批次成员读取不完整。");
  }
  if (ids.size !== total) throw new Error("批次成员读取不完整。");
  return ids;
}

export async function readRepresentativeDevices({ page, pageSize, ...filters }, eligible, signal, read = loadOrganizationDevices) {
  const items = new Map();
  if (eligible?.size) {
    for (let index = 1; ; index++) {
      const current = await read({ ...filters, page: index, pageSize: 50 }, signal);
      signal.throwIfAborted();
      for (const item of current.items) if (eligible.has(item.id)) items.set(item.id, item);
      if (items.size === eligible.size || index * 50 >= current.total || !current.items.length) break;
    }
  }
  return { items: Array.from(items.values()).slice((page - 1) * pageSize, page * pageSize), total: items.size, page, pageSize };
}

export function normalizeCanaryTitle(title) {
  if (typeof title !== "string" || title.includes("\0")) return null;
  const value = title.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");
  return new TextEncoder().encode(value).length <= canaryTitleMaxBytes ? value : null;
}

export function canaryPlanTitle(plan) {
  return normalizeCanaryTitle(plan?.title) || `${plan.track} · ${plan.sequence} → ${plan.rollback_sequence}`;
}

export function makeCanarySpec({ task, batch, forward, rollback, min, seconds, title = "" }) {
  const label = normalizeCanaryTitle(title);
  if (label === null) throw new Error(`评审标题最多 ${canaryTitleMaxBytes} 字节。`);
  if (!validUUID(task) || !validUUID(batch) || !validTrack(forward?.track) || rollback?.track !== forward.track ||
      !sequence(forward.sequence) || !sequence(rollback.sequence) || rollback.sequence >= forward.sequence ||
      !validDigest(forward.manifest_sha256) || !validDigest(rollback.manifest_sha256) ||
      forward.file_id === rollback.file_id || !Number.isInteger(min) || min < 1 || min > 100 ||
      !Number.isInteger(seconds) || seconds < 60 || seconds > 604800) throw new Error("请核对发布批次、同轨道回退条目和观察范围。");
  return { ...(label && { title: label }), task_id: task, batch_id: batch, track: forward.track, sequence: forward.sequence, rollback_sequence: rollback.sequence,
    manifest_sha256: forward.manifest_sha256, rollback_manifest_sha256: rollback.manifest_sha256,
    min_success_percent: min, observation_seconds: seconds };
}

export function representativeForPlan(plan, representative) {
  return representative && plan?.target_ids?.includes(representative.id) ? representative : null;
}

export function healthPercent(evidence) {
  return unsigned(evidence?.healthy) && unsigned(evidence?.targets) && evidence.targets > 0 && evidence.healthy <= evidence.targets
    ? evidence.healthy * 100 / evidence.targets : null;
}

export function validateHealthMaterial(json, plan) {
  if (json?.plan_id !== plan.id || json.revision !== plan.revision || json.manifest_sha256 !== plan.manifest_sha256 ||
      json.rollback_manifest_sha256 !== plan.rollback_manifest_sha256 || !validTrack(json.key_id) || typeof json.observed_at !== "number" || !sequence(json.observed_at) ||
      !Array.isArray(json.healthy_device_ids) || !json.healthy_device_ids.length ||
      new Set(json.healthy_device_ids).size !== json.healthy_device_ids.length ||
      json.healthy_device_ids.some(device => !plan.target_ids.includes(device))) {
    return "证据须与当前计划、修订、两份清单和冻结设备范围一致。";
  }
  return "";
}

export function validateManifest(json, tracks = []) {
  if (!validTrack(json?.track) || !validTrack(json.key_id) || typeof json.sequence !== "number" || !sequence(json.sequence) || !validUUID(json.file_id) ||
      !validDigest(json.artifact_sha256) || typeof json.expires_at !== "number" || !sequence(json.expires_at)) return "请核对清单中的轨道、序号、公钥、制品 ID、摘要和有效期。";
  const current = tracks.find(row => row.track === json.track);
  return current && json.sequence <= current.high_sequence ? "条目序号须大于当前发布轨道高水位。" : "";
}

export function validateWithdrawal(json, entry) {
  if (json?.track !== entry.track || json.sequence !== entry.sequence || json.manifest_sha256 !== entry.manifest_sha256 ||
      typeof json.reason !== "string" || !json.reason.length || new TextEncoder().encode(json.reason).length > 4096) {
    return "撤回原件须对应当前轨道、序号、清单摘要和撤回原因。";
  }
  return "";
}

export function signedBody(material) {
  if (!material || !validDigest(material.sha256) || !material.originalBase64 || !material.signatureBase64) throw new Error("请先完成原件和签名预检。");
  return { original: material.originalBase64, signature: material.signatureBase64 };
}

export async function readTrackHighWater(track, signal, read = allJarvisItems) {
  if (!validTrack(track)) throw new Error("发布轨道引用无效。");
  const tracks = await read("/catalog/tracks", "tracks", signal);
  const result = tracks.find(row => row.track === track);
  if (!unsigned(result?.high_sequence)) throw new Error("发布轨道高水位暂无法核对。");
  return result.high_sequence;
}

export function verifyWithdrawalHighWater(before, after, withdrawnSequence) {
  return unsigned(before) && unsigned(after) && sequence(withdrawnSequence) !== null && before >= withdrawnSequence && after >= before;
}

export function governanceError(error) {
  if (error?.status === 409) return "状态、关联对象或证据已变化。请刷新并核对服务端记录。";
  if (error?.status === 404) return "记录不可见或已不存在。请刷新核对。";
  if (!error?.status || error.status >= 500) return "操作结果暂无法确认。请先刷新核对记录，再决定是否重试。";
  return error.status === 400 ? "服务端拒绝提交，请核对字段和签名原件。" : "当前权限不允许此操作。";
}
