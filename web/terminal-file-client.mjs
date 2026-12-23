import { normalizePage } from "./shared/pagination.mjs";

const ops = "/api/v1/ops";
const pulls = ops + "/terminal-file-pulls";
const maximumBytes = 100 * 1024 * 1024;
const previewBytes = 32 * 1024;
const encoder = new TextEncoder();
const control = /[\p{Cc}\p{Cf}\p{Cs}]/u;
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const nilUUID = "00000000-0000-0000-0000-000000000000";
const hash = /^[a-f0-9]{64}$/;
const canonicalID = value => typeof value === "string" && uuid.test(value) && value !== nilUUID;
const validRevision = value => typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value) &&
  (value.length < 19 || value <= "9223372036854775807");
const validBytes = value => Number.isSafeInteger(value) && value >= 0 && value <= maximumBytes;
const isText = value => typeof value === "string";
const optionalText = value => value == null || isText(value);
const recordStages = Object.freeze(["sent", "packing", "uploading", "ready", "failed", "expired"]);
const activeStages = recordStages.slice(0, 3);
const check = (condition, message = "终端文件响应无法核对。") => {
  if (!condition) throw new Error(message);
};

const errors = {
  UNAUTHORIZED: "登录会话已失效。",
  FORBIDDEN: "当前权限无法执行该操作。",
  CROSS_ORIGIN: "同源校验失败，请在控制台重新打开。",
  DEVICE_NOT_FOUND: "设备不可见或已不存在。",
  TERMINAL_FILE_POLICY_NOT_FOUND: "此设备已无该适用白名单，请重新选择策略。",
  TERMINAL_FILE_LISTING_NOT_FOUND: "目录会话已无法读取，请重新列举。",
  TERMINAL_FILE_PULL_NOT_FOUND: "拉取记录不可见或已不存在。",
  LISTING_EXPIRED: "目录会话已过期，请重新列举。",
  PULL_EXPIRED: "暂存文件已过期。",
  POLICY_REVISION_CHANGED: "白名单策略已更新，请重新列举。",
  ENTRY_CHANGED: "终端上的文件已变化，请重新列举。",
  INVALID_PULL_STATE: "拉取状态已变化，请刷新记录。",
  INVALID_SELECTION: "已选条目不符合当前目录会话，请重新列举。",
  INVALID_TARGET: "目标无效，请核对设备和白名单策略。",
  INVALID_REASON: "请填写 1–240 个字符的拉取原因，且不能包含控制字符。",
  IDEMPOTENCY_CONFLICT: "提交内容与此前重试不一致，请重新确认。",
  DEVICE_NOT_READY: "设备的受控文件通道尚未就绪。",
  DEVICE_CAPABILITY_REQUIRED: "此终端未声明受控文件拉取能力。",
  DEVICE_PROTOCOL_UNSUPPORTED: "此终端的受控文件协议版本不受支持。",
  DEVICE_BUSY: "该设备正在处理终端文件请求，请稍后重试。",
  RATE_LIMITED: "在途请求已达到上限，请稍后重试。",
  SIZE_LIMIT_EXCEEDED: "所选文件超过白名单策略大小限制。",
  TERMINAL_FILE_PULL_DISABLED: "终端文件拉取服务当前未启用。",
  TERMINAL_FILE_STORAGE_UNAVAILABLE: "暂存服务暂不可用，请稍后重试。",
  AUTHORITY_UNAVAILABLE: "权限服务暂不可用，请稍后重试。",
};

export function terminalFileError(code, fallback = "终端文件服务暂不可用，请重试。") {
  return Object.hasOwn(errors, code) ? errors[code] : fallback;
}

export function pullReasonError(reason) {
  const clean = reason.trim();
  return [...clean].length < 1 || [...clean].length > 240 || control.test(reason) ? errors.INVALID_REASON : "";
}

export function canListTerminalFiles(device, canWrite) {
  return canWrite === true && device.status === "online" &&
    Array.isArray(device.capabilities?.supported_features) &&
    device.capabilities.supported_features.includes("terminal_file_pull");
}

export function isActivePull(stage) {
  return activeStages.includes(stage);
}

export function shouldResetListing(error) {
  return [401, 403, 404, 410].includes(error?.status) ||
    ["POLICY_REVISION_CHANGED", "ENTRY_CHANGED", "INVALID_SELECTION"].includes(error?.code);
}

export function canPullAccessFailure(error) {
  return error?.status === 401 || error?.status === 403 && error.code !== "CROSS_ORIGIN";
}

function validEntryName(value) {
  return isText(value) && value.length > 0 && [...value].length <= 255 && value === value.trim() &&
    !value.startsWith(".") && !value.endsWith(".") && !control.test(value) && !/[\\/~:<>"|?*]/.test(value);
}

function deviceSegment(deviceID) {
  check(isText(deviceID) && /^[\p{L}\p{M}\p{N}._:-]+$/u.test(deviceID) && deviceID !== "." && deviceID !== ".." &&
    encoder.encode(deviceID).length <= 256, errors.INVALID_TARGET);
  return encodeURIComponent(deviceID).replaceAll("%3A", ":");
}

function uuidSegment(id) {
  check(canonicalID(id), errors.INVALID_TARGET);
  return id;
}

function deviceURL(deviceID, resource) {
  return ops + "/devices/" + deviceSegment(deviceID) + "/terminal-file-" + resource;
}

function pullURL(pullID) {
  return pulls + "/" + uuidSegment(pullID);
}

function timestamp(value) {
  if (!isText(value) || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/.test(value)) return null;
  const time = Date.parse(value);
  return Number.isFinite(time) ? time : null;
}

function optionalTimestamp(value) {
  if (value == null || value === "" || value === "0001-01-01T00:00:00Z") return null;
  const time = timestamp(value);
  check(time !== null);
  return time;
}

async function boundedPreviewJSON(response) {
  const maximumJSONBytes = 256 * 1024;
  check(response.body && Number(response.headers.get("Content-Length")) <= maximumJSONBytes);
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0;
  let json = "";
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return JSON.parse(json + decoder.decode());
      size += value.byteLength;
      if (size > maximumJSONBytes) {
        await reader.cancel();
        check(false);
      }
      json += decoder.decode(value, { stream: true });
    }
  } finally {
    reader.releaseLock();
  }
}

async function request(url, signal, { method = "GET", body, key, status = 200, preview = false } = {}) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (key !== undefined) headers["Idempotency-Key"] = uuidSegment(key);
  const response = await fetch(url, {
    method, signal, headers, credentials: "same-origin", mode: "same-origin", redirect: "error", cache: "no-store",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (response.status !== status) {
    const data = await response.json().catch(() => null);
    const code = typeof data?.error === "string" ? data.error : "";
    throw Object.assign(new Error(terminalFileError(code)), { status: response.status, code });
  }
  check(response.headers.get("Cache-Control")?.split(",").some(token => token.trim().toLowerCase() === "no-store"));
  if (preview) {
    check(/^application\/json;\s*charset=utf-8$/i.test(response.headers.get("Content-Type") ?? "") &&
      response.headers.get("X-Content-Type-Options")?.toLowerCase() === "nosniff");
    return boundedPreviewJSON(response);
  }
  return response.json();
}

function listingState(data) {
  check(canonicalID(data?.listing_id) && ["queued", "reading", "ready", "failed", "expired"].includes(data.status));
  return { id: data.listing_id, status: data.status };
}

export async function startTerminalFileListing(deviceID, { policyID, query = "", key }, signal) {
  const q = query.trim();
  check([...q].length <= 100 && /^[\p{L}\p{N}\p{M} *?._()-]*$/u.test(q), "文件筛选只能使用名称、关键词或通配符。");
  const body = { policy_id: uuidSegment(policyID) };
  if (q) body.q = q;
  const result = await request(deviceURL(deviceID, "listings"), signal, { method: "POST", body, key, status: 202 });
  const deadlineAt = timestamp(result.deadline_at);
  check(deadlineAt !== null);
  return { ...listingState(result), deadlineAt };
}

export async function readTerminalFileListing(deviceID, listingID, policy, signal) {
  const data = await request(deviceURL(deviceID, "listings") + "/" + uuidSegment(listingID), signal);
  const result = listingState(data);
  if (data.policy_id !== policy.id || data.policy_revision !== policy.revision) {
    throw Object.assign(new Error(errors.POLICY_REVISION_CHANGED), { status: 409, code: "POLICY_REVISION_CHANGED" });
  }
  check(validRevision(data.policy_revision) && result.id === listingID && optionalText(data.error_code) &&
    typeof data.truncated === "boolean" && Array.isArray(data.entries) && data.entries.length <= 200 &&
    (data.status === "ready" || data.entries.length === 0));
  const entries = data.entries.map(row => {
    check(canonicalID(row?.entry_id) && validEntryName(row.name) && Number.isSafeInteger(row.size_bytes) && row.size_bytes >= 0);
    return { id: row.entry_id, name: row.name, bytes: row.size_bytes, modifiedAt: optionalTimestamp(row.modified_at) };
  });
  const expiresAt = optionalTimestamp(data.expires_at);
  check(new Set(entries.map(row => row.id)).size === entries.length && (data.status !== "ready" || expiresAt !== null));
  return { ...result, entries, expiresAt, truncated: data.truncated, errorCode: data.error_code };
}

export async function startTerminalFilePull(deviceID, { policyID, listingID, entryIDs, zip, reason, key }, signal) {
  check(Array.isArray(entryIDs) && entryIDs.length > 0 && entryIDs.length <= 50 &&
    new Set(entryIDs).size === entryIDs.length && entryIDs.every(canonicalID) &&
    typeof zip === "boolean" && (entryIDs.length === 1 || zip), errors.INVALID_SELECTION);
  check(isText(reason) && !pullReasonError(reason), errors.INVALID_REASON);
  const body = { policy_id: uuidSegment(policyID), listing_id: uuidSegment(listingID), entry_ids: entryIDs,
    zip, reason: reason.trim() };
  const result = await request(deviceURL(deviceID, "pulls"), signal, { method: "POST", body, key: uuidSegment(key), status: 202 });
  check(canonicalID(result?.pull_id) && recordStages.includes(result.stage) && validRevision(result.stage_version));
  const createdAt = timestamp(result.created_at);
  check(createdAt !== null);
  return { id: result.pull_id, stage: result.stage, revision: result.stage_version, createdAt };
}

function paged(payload, { page, pageSize }, project) {
  check(payload?.page === page && payload.page_size === pageSize && Number.isSafeInteger(payload.total) &&
    payload.total >= 0 && Array.isArray(payload.items) && payload.items.length <= Math.min(pageSize, payload.total));
  const items = payload.items.map(project);
  check(new Set(items.map(row => row.id)).size === items.length);
  return { items, total: payload.total };
}

function authorizedOrganization(org) {
  if (org == null) return "";
  if (isText(org)) return org;
  check(Array.isArray(org) && org.length <= 10 && org.every(item => isText(item?.key) && isText(item.value)));
  return org.map(item => item.value).join(" / ");
}

function projectRecord(record) {
  check(canonicalID(record?.pull_id) && recordStages.includes(record.stage) && validRevision(record.stage_version) &&
    validRevision(record.policy_revision) && (!record.file_name || validEntryName(record.file_name)) &&
    [record.device_id, record.policy_display_name].every(isText) &&
    [record.file_name, record.device_name, record.actor, record.reason, record.error_code].every(optionalText) &&
    (record.size_bytes == null || validBytes(record.size_bytes)) &&
    (record.sha256 == null || record.sha256 === "" || isText(record.sha256) && hash.test(record.sha256)) &&
    [record.preview_allowed, record.download_allowed, record.delete_allowed].every(value => typeof value === "boolean"));
  const stages = {
    sent: optionalTimestamp(record.created_at), packing: optionalTimestamp(record.packing_at),
    uploading: optionalTimestamp(record.uploading_at), ready: optionalTimestamp(record.ready_at),
    failed: optionalTimestamp(record.failed_at), expired: optionalTimestamp(record.expired_at),
  };
  const expiresAt = optionalTimestamp(record.expires_at);
  check(record.stage !== "ready" || expiresAt !== null);
  return {
    id: record.pull_id, revision: record.stage_version, policyRevision: record.policy_revision,
    deviceID: record.device_id, deviceName: record.device_name ?? "", name: record.file_name || record.pull_id,
    directory: record.policy_display_name, organization: authorizedOrganization(record.authorized_org),
    actor: record.actor ?? "", reason: record.reason ?? "", stage: record.stage, stages, expiresAt,
    dispatchedAt: optionalTimestamp(record.dispatched_at), digest: record.sha256 || "", bytes: record.size_bytes ?? null,
    errorCode: record.error_code, previewAllowed: record.preview_allowed, downloadAllowed: record.download_allowed,
    deleteAllowed: record.delete_allowed,
  };
}

export async function readTerminalFilePulls(query, signal) {
  const page = normalizePage(query);
  const { deviceID, orgNodeID, q = "", stage } = query;
  const params = new URLSearchParams({ page: page.page, page_size: page.pageSize });
  if (deviceID) {
    deviceSegment(deviceID);
    params.set("device_id", deviceID);
  }
  if (orgNodeID) {
    check(isText(orgNodeID) && hash.test(orgNodeID), "设备组织无效。");
    params.set("org_node_id", orgNodeID);
  }
  if (q) {
    check(isText(q) && [...q.trim()].length <= 100 && !control.test(q), "搜索词无效。");
    if (q.trim()) params.set("q", q.trim());
  }
  if (stage) {
    check(recordStages.includes(stage), "拉取状态无效。");
    params.set("stage", stage);
  }
  const result = await request(pulls + "?" + params, signal);
  const pageData = paged(result, page, projectRecord);
  const serverNow = timestamp(result.server_now);
  check(serverNow > 0 && typeof result.has_active === "boolean" &&
    (!deviceID || pageData.items.every(row => row.deviceID === deviceID)));
  return { ...pageData, serverNow, hasActive: result.has_active };
}

export async function readTerminalFilePull(pullID, signal) {
  const result = projectRecord(await request(pullURL(pullID), signal));
  check(result.id === pullID);
  return result;
}

export async function readTerminalFilePullAudit(pullID, query, signal) {
  const page = normalizePage(query);
  const params = new URLSearchParams({ page: page.page, page_size: page.pageSize });
  return paged(await request(pullURL(pullID) + "/audit?" + params, signal), page, row => {
    const time = timestamp(row?.occurred_at);
    check((canonicalID(row?.event_id) || validRevision(row?.event_id)) && time !== null &&
      [row.action, row.actor_type].every(isText) && [row.actor, row.reason_summary].every(optionalText) &&
      [row.stage_before, row.stage_after].every(value => value == null || value === "" || recordStages.includes(value)));
    return { id: row.event_id, time, action: row.action, actor: row.actor ?? "", actorType: row.actor_type, reason: row.reason_summary ?? "",
      before: row.stage_before, after: row.stage_after };
  });
}

export async function readTerminalFilePreview(pullID, signal) {
  const row = await request(pullURL(pullID) + "/preview", signal, { preview: true });
  check(["text", "binary", "zip"].includes(row?.kind) && isText(row.sha256) && hash.test(row.sha256) &&
    typeof row.truncated === "boolean" && (row.text == null || isText(row.text) && encoder.encode(row.text).length <= previewBytes) &&
    (row.header_summary == null || isText(row.header_summary) && encoder.encode(row.header_summary).length <= 8192) &&
    (row.entries == null || row.kind === "zip" && Array.isArray(row.entries) && row.entries.length <= 50));
  const files = (row.entries ?? []).map(entry => {
    check(validEntryName(entry?.name) && validBytes(entry.size_bytes));
    return { name: entry.name, bytes: entry.size_bytes };
  });
  return { kind: row.kind, digest: row.sha256, truncated: row.truncated, text: row.text ?? row.header_summary ?? "", files };
}

export function terminalFileDownloadURL(pullID) {
  return pullURL(pullID) + "/download";
}

export async function removeTerminalFilePull(pullID, signal) {
  const result = await request(pullURL(pullID), signal, { method: "DELETE", status: 202 });
  check(result?.pull_id === pullID && result.cleanup_pending === true);
  return result.pull_id;
}
