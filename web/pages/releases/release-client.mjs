import { request } from "../../management-client.mjs";
import { isArtifactDigest } from "../../shared/file-catalog-client.mjs";
import { loadOrganizationDevices, normalizeDeviceLabelFilter } from "../../shared/organization-client.mjs";

const releases = "/api/v1/ops/releases";
const taskActions = new Set(["start", "pause", "resume"]);
const batchActions = new Set(["push", "complete-batch"]);
const activeAttendance = new Set(["dispatching", "attending", "delivery_unknown"]);
export const attendanceFilters = Object.freeze({ needs_attended: "需人工接管", attending: "人工接管中" });
export const releaseKinds = Object.freeze({ business_app: "业务软件", device_agent: "终端 Agent" });
const attendanceTimeoutSeconds = 3600;
const count = value => Number.isSafeInteger(value) && value >= 0;
const releaseID = value => typeof value === "string" && /^[A-Za-z0-9._-]{1,256}$/.test(value) && value !== "." && value !== "..";
const orgNodeID = value => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
const deviceID = value => typeof value === "string" && /^[\p{L}\p{M}\p{N}._:-]+$/u.test(value) &&
  value !== "." && value !== ".." && new TextEncoder().encode(value).length <= 256;

function releasePath(task, batch) {
  if (!releaseID(task) || batch != null && !releaseID(batch)) throw new Error("发布引用无效。");
  return releases + "/" + task + (batch == null ? "" : "/batches/" + batch);
}

function pagination(page, pageSize, filters = {}) {
  return new URLSearchParams({ page, page_size: pageSize, ...filters });
}

function readPage(result, key, page, pageSize, check) {
  if (!Array.isArray(result[key]) || !result[key].every(check) || !count(result.total) ||
      result.page !== page || result.page_size !== pageSize || result[key].length > Math.min(result.total, pageSize)) {
    throw new Error("分页响应无法核对。");
  }
  return result;
}

export async function readReleaseList({ page, pageSize, status }, signal, send = request) {
  const { result, canWrite } = await send(releases + "?" + pagination(page, pageSize, status ? { status } : {}), signal);
  const { tasks, total } = readPage(result, "tasks", page, pageSize, task => releaseID(task?.task_id));
  return { items: tasks, total, canWrite };
}

// The released list endpoint filters status. Text search stays inside a bounded,
// server-authorized window and states when older results were not examined.
export async function readReleaseListWindow({ page, pageSize, filters }, signal, read = readReleaseList) {
  const status = filters?.status;
  const keyword = filters?.q?.trim().toLocaleLowerCase();
  if (!keyword) return read({ page, pageSize, status }, signal);
  const matching = [];
  const seen = new Set();
  const chunkSize = 100, maxPages = 5;
  let canWrite = false, total = 0;
  for (let index = 1; index <= maxPages; index++) {
    const result = await read({ page: index, pageSize: chunkSize, status }, signal);
    if (signal?.aborted) throw signal.reason;
    canWrite = index === 1 ? result.canWrite : canWrite && result.canWrite;
    total = result.total;
    for (const task of result.items) {
      if (seen.has(task.task_id)) continue;
      seen.add(task.task_id);
      if ([task.task_id, task.name, task.file_name, task.artifact_version].some(value =>
        typeof value === "string" && value.toLocaleLowerCase().includes(keyword))) matching.push(task);
    }
    if (index * chunkSize >= total || result.items.length === 0) break;
  }
  return { items: matching.slice((page - 1) * pageSize, page * pageSize), total: matching.length,
    canWrite, capped: total > chunkSize * maxPages };
}

export async function readReleaseTask(task, signal, send = request) {
  const { result, canWrite } = await send(releasePath(task), signal);
  if (result.task?.task_id !== task || !Array.isArray(result.batches) ||
      !result.batches.every(batch => releaseID(batch?.batch_id) && batch.task_id === task)) {
    throw new Error("任务响应无法核对。");
  }
  return { ...result, canWrite };
}

export async function readReleaseBatch({ task, batch, page, pageSize, attendance }, signal, send = request) {
  if (attendance && !Object.hasOwn(attendanceFilters, attendance)) throw new Error("安装值守筛选无效。");
  const query = pagination(page, pageSize, attendance ? { attendance } : {});
  const { result, canWrite } = await send(releasePath(task, batch) + "?" + query, signal);
  if (result.batch?.task_id !== task || result.batch.batch_id !== batch ||
      !count(result.status_counts?.needs_attended) || !count(result.status_counts?.attending)) {
    throw new Error("批次响应无法核对。");
  }
  readPage(result, "devices", page, pageSize, row => deviceID(row?.device_id) && row.batch_id === batch);
  return { ...result, canWrite, items: result.devices };
}

export async function readReleaseAttendance({ task, batch, page, pageSize }, signal, send = request) {
  const { result } = await send(releasePath(task, batch) + "/attendance?" + pagination(page, pageSize), signal);
  readPage(result, "attempts", page, pageSize, row => releaseID(row?.attempt_id) && deviceID(row.device_id));
  return { items: result.attempts, total: result.total };
}

export async function createRelease(payload, signal, send = request) {
  const { result } = await send(releases, signal, payload);
  if (!releaseID(result.task_id) || result.status !== "draft" || result.name !== payload.name) throw new Error("草稿回执无法核对。");
  return result;
}

export async function performReleaseAction({ action, task, batch, confirmTaskName }, signal, send = request) {
  const batchAction = batchActions.has(action);
  if (!batchAction && !taskActions.has(action) || batchAction && !batch || !batchAction && batch) throw new Error("发布操作无效。");
  const payload = action === "push" ? { confirm_task_name: confirmTaskName } : {};
  const { result } = await send(releasePath(task, batch) + "/" + action, signal, payload);
  const expected = action === "pause" ? "paused" : action === "complete-batch" ? "completed" : "running";
  if (batchAction ? result.batch_id !== batch : result.task_id !== task || result.status !== expected) {
    throw new Error("发布回执无法核对。");
  }
  if (action === "push" && ![result.total_devices, result.success_count, result.fail_count, result.skipped_count].every(count) ||
      action === "complete-batch" && result.status !== expected) throw new Error("批次回执无法核对。");
  return result;
}

export async function attendReleaseInstall({ task, batch, row }, signal, send = request) {
  if (!deviceID(row?.device_id) || row.batch_id !== batch || !canAttendRelease(row)) throw new Error("设备接管引用无效。");
  const path = releasePath(task, batch) + "/devices/" + encodeURIComponent(row.device_id).replaceAll("%3A", ":") + "/attend-install";
  const { result, status } = await send(path, signal, { revision: row.updated_at, attended_timeout_seconds: attendanceTimeoutSeconds });
  if (status !== 200 || result.accepted !== true) throw new Error("接管回执无法核对。");
  return result;
}

export function isActiveAttendance(row) {
  return activeAttendance.has(row?.attendance?.state);
}

export function canAttendRelease(row) {
  return row?.status === "needs_attended" && !isActiveAttendance(row) && typeof row.updated_at === "string" &&
    !row.updated_at.startsWith("0001-") && Number.isFinite(Date.parse(row.updated_at));
}

export function releaseProgress(task, batches) {
  if (task?.status === "draft") return 0;
  if (!Array.isArray(batches) || !batches.length) return null;
  const completed = batches.filter(batch => batch.status === "completed").length;
  return Math.floor(100 * completed / batches.length);
}

export function releaseActionError(error) {
  if (error?.status === 409 && error.code === "CANARY_NOT_READY") return { kind: "canary", text: "上一批尚未达到安装灰度门槛。请查看 Canary 评审并核对批次结果。" };
  if (error?.status === 409 && error.code === "ATTEND_DELIVERY_UNKNOWN") {
    return { kind: "reconcile", text: "接管指令送达结果待对账。请刷新批次与值守审计，核对终端回执后再处理。" };
  }
  if (!error?.status || error.status >= 500) {
    return { kind: "reconcile", text: "操作结果暂无法确认。请先刷新并核对任务、批次和设备回执。" };
  }
  if (error.status === 409 || error.status === 404 || ["INVALID_STATUS", "NO_PENDING_DEVICES", "BATCH_NOT_COMPLETE"].includes(error.code)) {
    return { kind: "reconcile", text: "任务、批次或设备状态已变化。请刷新并核对最新记录。" };
  }
  return { kind: "rejected", text: error.status === 403 ? "当前权限或文件分区未覆盖此操作的全部目标。" :
    error.message || "服务器拒绝此操作，请核对输入。" };
}

async function readReleaseTargetPages(filters, signal, read) {
  const devices = new Map();
  const pageSize = 50;
  let expectedTotal;
  for (let page = 1; ; page++) {
    signal?.throwIfAborted();
    const { items, total } = await read({ ...filters, page, pageSize }, signal);
    signal?.throwIfAborted();
    expectedTotal ??= total;
    if (total !== expectedTotal) throw new Error("目标设备已变化，请重新读取设备范围。");
    if (!count(total) || !Array.isArray(items) || items.length !== Math.min(pageSize, total - (page - 1) * pageSize)) {
      throw new Error("无法完整读取目标设备，请重新读取设备范围。");
    }
    for (const item of items) {
      if (!deviceID(item?.id) || devices.has(item.id)) throw new Error("目标设备已变化，请重新读取设备范围。");
      devices.set(item.id, item);
    }
    if (page * pageSize >= total) break;
  }
  return [...devices.values()];
}

export function parseReleaseTargetLabel(raw) {
  if (typeof raw !== "string") return null;
  const delimiter = raw.indexOf("=");
  if (delimiter === -1) return null;
  return normalizeDeviceLabelFilter({ key: raw.slice(0, delimiter), value: raw.slice(delimiter + 1) });
}

// Query the scoped B-1 subtree directly. A label can also match devices outside it.
export async function readReleaseTargets(orgNodeId, signal, read = loadOrganizationDevices) {
  if (!orgNodeID(orgNodeId)) throw new Error("设备组织无效。");
  return readReleaseTargetPages({ orgNodeId }, signal, read);
}

export async function readReleaseOrganizationTargets(nodes, signal, read = loadOrganizationDevices) {
  if (!Array.isArray(nodes)) throw new Error("设备组织无效。");
  const ids = Array.from(nodes, node => typeof node === "string" ? node : node?.id);
  if (!ids.every(orgNodeID)) throw new Error("设备组织无效。");
  const devices = new Map();
  for (const id of new Set(ids)) {
    for (const row of await readReleaseTargets(id, signal, read)) {
      if (!devices.has(row.id)) devices.set(row.id, row);
    }
  }
  return [...devices.values()];
}

export async function readReleaseLabelTargets(label, signal, read = loadOrganizationDevices) {
  const condition = normalizeDeviceLabelFilter(label);
  if (!condition) throw new Error("标签条件无效。");
  return readReleaseTargetPages({ label: condition }, signal, read);
}

export function isSilentInstaller(file) {
  return file?.file_type === "windows_app" && /\.(?:exe|msi)$/i.test(file.file_name ?? "");
}

export function draftTargetError(file, devices) {
  if (!devices?.length) return "请选择至少一台目标设备。";
  if (!devices.every(item => deviceID(item?.id))) return "目标设备引用无法提交。";
  if (file?.platform && devices.some(item => item.platform !== file.platform)) return "所选范围含平台不匹配或尚未上报平台的设备，请调整目标或制品。";
  if (file?.scope_mode === "restricted" && devices.some(item => Array.isArray(item.organization_path) &&
      item.organization_path.some(pair => pair.key === file.scope_key && pair.value !== file.scope_value))) {
    return "所选设备与文件分区不匹配，请调整目标或制品。";
  }
  return "";
}

export function compareArtifactDigest(expected, recorded) {
  const value = expected.trim().toLowerCase();
  if (!value) return "empty";
  if (!isArtifactDigest(value)) return "invalid";
  if (recorded == null || recorded === "") return "missing";
  if (typeof recorded !== "string" || !isArtifactDigest(recorded.toLowerCase())) return "unusable";
  return value === recorded.toLowerCase() ? "match" : "mismatch";
}

export function releaseDraftPayload(draft, devices) {
  const { file, upgradeKind } = draft;
  const name = draft.name.trim();
  if (!name || !file || !Object.hasOwn(releaseKinds, upgradeKind) || file.purpose !== upgradeKind ||
      !releaseID(file.file_id) || !file.file_type) throw new Error("请核对任务名称、升级类型与制品。");
  const mismatch = draftTargetError(file, devices);
  if (mismatch) throw new Error(mismatch);
  const size = Number(draft.batchSize), interval = Number(draft.interval);
  if (![size, interval].every(count) || size < 1 || size > 100 || interval > 1440 || draft.interval === "") {
    throw new Error("每批设备数须为 1 至 100，批次间隔须为 0 至 1440 分钟。");
  }
  const installArgs = draft.mode === "silent" ? draft.installArgs.trim() : "";
  const installCodes = draft.mode === "silent" ? draft.installCodes.trim() : "";
  if (draft.mode === "silent" && (!isSilentInstaller(file) || !installArgs ||
      installCodes && !/^-?\d+(?:\s*,\s*-?\d+)*$/.test(installCodes))) {
    throw new Error("静默安装须使用兼容的 Windows 安装包、合法安装参数与退出码。");
  }
  return { name, description: draft.description.trim(), file_id: file.file_id, file_type: file.file_type, upgrade_kind: upgradeKind,
    target: { type: "ids", value: [...new Set(devices.map(item => item.id))].join(",") }, strategy: "manual", batch_size: size,
    batch_interval_minutes: interval, install_args: installArgs, install_success_codes: installCodes };
}
