import { previewPath } from "./client.mjs";

const ops = "/api/v1/ops";
const releases = ops + "/releases";
const devices = ops + "/devices";
const sessions = ops + "/remote-desktop/sessions";
const validID = id => typeof id === "string" && id.length <= 256 && /^[a-zA-Z0-9._-]+$/.test(id) && id !== "." && id !== "..";
const validDeviceID = id => typeof id === "string" && /^[\p{L}\p{M}\p{N}._:-]+$/u.test(id) &&
  id !== "." && id !== ".." && new TextEncoder().encode(id).length <= 256;
const sha = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);

export function taskLink(task, batch) {
  const query = new URLSearchParams({ view: "tasks" });
  if (task) query.set("task_id", task);
  if (batch) query.set("batch_id", batch);
  return previewPath + "?" + query;
}

export function deviceLink(device) {
  const query = new URLSearchParams({ view: "devices" });
  if (device) query.set("device_id", device);
  return previewPath + "?" + query;
}

export function readManagementLink(search, view) {
  const params = new URLSearchParams(search);
  const keys = view === "tasks" ? ["task_id", "batch_id"] : ["device_id"];
  if (params.get("view") !== view || params.getAll("view").length !== 1) return null;
  for (const [key, value] of params) {
    const valid = key === "device_id" ? validDeviceID : validID;
    if (key !== "view" && (!keys.includes(key) || params.getAll(key).length !== 1 || !valid(value))) return null;
  }
  const task = params.get("task_id");
  const batch = params.get("batch_id");
  const device = params.get("device_id");
  if (batch && !task) return null;
  return { task, batch, device, kind: batch ? "batch" : task ? "task" : device ? "device" : view };
}

class ManagementError extends Error {
  constructor(status, payload) {
    super(status === 401 ? "登录会话已失效，请重新登录。" :
      status === 403 ? "当前会话已无此操作权限。" :
      status === 404 ? "当前对象不可见或已不存在。" :
      payload?.message || (status === 409 ? "当前状态发生冲突，请核对后重试。" : "管理服务暂不可用。"));
    this.status = status;
    this.code = typeof payload?.error === "string" ? payload.error : "";
    this.reason = typeof payload?.reason === "string" ? payload.reason : "";
  }
}

export async function request(path, signal, payload, method = payload === undefined ? "GET" : "POST") {
  const write = payload !== undefined;
  const multipart = payload instanceof FormData;
  const response = await fetch(path, {
    method, credentials: "same-origin", mode: "same-origin", redirect: "error", cache: "no-store", signal,
    ...(write && (multipart ? { body: payload } :
      { headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) })),
  });
  const result = await response.json().catch(() => null);
  if (!response.ok) throw new ManagementError(response.status, result);
  if (response.headers.get("Cache-Control") !== "no-store" || !result || typeof result !== "object") {
    throw new Error("管理接口响应无法验证。");
  }
  return { result, status: response.status, canWrite: response.headers.get("X-DeviceOps-Management-Write") === "1" };
}

export async function readManagement(link, page, signal) {
  const taskPath = releases + "/" + link.task;
  switch (link.kind) {
    case "tasks": {
      const query = new URLSearchParams({ ...link.filters, page });
      const { result, canWrite } = await request(releases + "?" + query, signal);
      let files = [];
      let catalogUnavailable = false;
      if (canWrite) {
        try {
          files = (await request(releases + "/draft-files", signal)).result.files;
        } catch (failure) {
          if (signal.aborted || failure.status === 401 || failure.status === 403) throw failure;
          catalogUnavailable = true;
        }
      }
      return { ...result, canWrite, files, catalogUnavailable };
    }
    case "task": {
      const { result, canWrite } = await request(taskPath, signal);
      if (result.task?.task_id !== link.task) throw new Error("任务引用已失效。");
      return { ...result, canWrite };
    }
    case "batch": {
      const { result, canWrite } = await request(taskPath + "/batches/" + link.batch + "?page=" + page, signal);
      if (result.batch?.batch_id !== link.batch || result.batch?.task_id !== link.task) throw new Error("批次引用已失效。");
      return { ...result, canWrite };
    }
    case "devices": {
      const query = new URLSearchParams(link.filters);
      return (await request(devices + (query.size ? "?" + query : ""), signal)).result;
    }
    case "device": {
      const devicePath = devices + "/" + link.device;
      const [device, batches] = await Promise.all([
        request(devicePath, signal), request(devicePath + "/release-batches", signal),
      ]);
      if (device.result.id !== link.device) throw new Error("设备引用已失效。");
      return { device: device.result, batches: batches.result.batches, canWrite: device.canWrite && batches.canWrite };
    }
  }
}

export async function createDraft(payload, signal) {
  const { result } = await request(releases, signal, payload);
  if (!validID(result.task_id) || result.status !== "draft") throw new Error("草稿提交结果无法核对，请刷新任务列表。");
  return result;
}

export async function attendInstall(link, row, signal) {
  if (!validDeviceID(row.device_id)) throw new Error("设备引用无效。");
  const path = releases + "/" + link.task + "/batches/" + link.batch + "/devices/" + row.device_id + "/attend-install";
  const { result } = await request(path, signal, { revision: row.updated_at, attended_timeout_seconds: 3600 });
  if (result.accepted !== true) throw new Error("接管结果无法核对，请刷新批次。");
}

export async function initiateDesktop(device, signal, { selection } = {}) {
  if (!validDeviceID(device)) throw new Error("设备引用无效。");
  if (selection && (!validID(selection.thread_id) || !Number.isSafeInteger(selection.ordinal) || selection.ordinal < 1)) {
    throw new Error("远控选台轮次无效。");
  }
  const body = { device_id: device, entry: "dashboard" };
  if (selection) body.selection = { thread_id: selection.thread_id, ordinal: selection.ordinal };
  const { result } = await request(sessions, signal, body);
  if (result.device?.id !== device || !validID(result.session_id) || !sha(result.challenge_id) ||
      !Number.isInteger(result.expires_in_seconds) || result.expires_in_seconds < 1 || result.expires_in_seconds > 120 ||
      result.status !== "pending") throw new Error("无法验证远程桌面确认请求。");
  return { session: result.session_id, challenge: result.challenge_id, until: Date.now() + result.expires_in_seconds * 1000,
    takeoverAvailable: result.takeover_available === true, device: result.device, message: result.message };
}

export async function confirmDesktop(challenge, signal, { takeover = false } = {}) {
  if (!validID(challenge?.session) || !sha(challenge.challenge) || !Number.isFinite(challenge.until) || Date.now() >= challenge.until) {
    throw Object.assign(new Error("确认凭据已失效。"), { code: "CHALLENGE_INVALID" });
  }
  const payload = { challenge_id: challenge.challenge };
  if (takeover === true && challenge.takeoverAvailable === true) payload.takeover = true;
  const { result } = await request(sessions + "/" + challenge.session + "/confirm", signal, payload);
  if (result.session_id !== challenge.session || result.status !== "active" ||
      !/^\/remote-desktop\/connect\?grant=[a-f0-9]{64}$/.test(result.connect_url)) {
    throw new Error("远程桌面交接链接无法验证。");
  }
  return result.connect_url;
}

export function deviceEndpoint(root, device, suffix = "") {
  if (!validDeviceID(device)) throw new Error("设备引用无效。");
  return root + "/" + encodeURIComponent(device).replaceAll("%3A", ":") + suffix;
}

async function readResult(path, signal) {
  return (await request(path, signal)).result;
}

const groupingDevices = ops + "/grouping/devices";

export async function readDeviceDetail(device, signal) {
  const { result, canWrite } = await request(deviceEndpoint(devices, device), signal);
  if (result.id !== device) throw new Error("设备引用已失效。");
  return { ...result, canWrite };
}

export function readDeviceStats(device, signal, days = 7) {
  return readResult(deviceEndpoint(devices, device, "/stats?") + new URLSearchParams({ days }), signal);
}

export function readDeviceTerminal(device, signal) {
  return readResult(deviceEndpoint(devices, device, "/terminal"), signal);
}

export function readDeviceNetwork(device, signal) {
  return readResult(deviceEndpoint(devices, device, "/terminal/network"), signal);
}

export function readDeviceBatches(device, signal) {
  return readResult(deviceEndpoint(devices, device, "/release-batches"), signal);
}

export function readDeviceGrouping(device, signal) {
  return readResult(deviceEndpoint(groupingDevices, device), signal);
}

export function readDeviceDesktopAudit(device, { page = 1, pageSize = 10 } = {}, signal) {
  return readResult(deviceEndpoint(devices, device, "/remote-desktop-audit?") +
    new URLSearchParams({ page, page_size: pageSize }), signal);
}

export function readDeviceLogs(device, { days = 7, severity, type, limit = 100 } = {}, signal) {
  if (!validDeviceID(device)) throw new Error("设备引用无效。");
  const query = new URLSearchParams({ device_id: device, days, limit });
  if (severity) query.set("severity", severity);
  if (type) query.set("type", type);
  return readResult(ops + "/catalog/logs?" + query, signal);
}

export function readControlledDeviceLabels(signal) {
  return readResult(ops + "/catalog/label-keys", signal);
}

export async function listLabelValues(key, signal) {
  const result = await readResult(ops + "/catalog/label-values?" + new URLSearchParams({ key }), signal);
  const values = result.values ?? [];
  if (result.key !== key || !Array.isArray(values) || result.total !== values.length ||
      !values.every(value => typeof value === "string" && value.length > 0)) {
    throw new Error("受控标签候选值无法核对。");
  }
  return values;
}

export async function updateDeviceLabel(device, { key, value, source }, signal) {
  return (await request(deviceEndpoint(groupingDevices, device, "/labels"), signal, { key, value, source })).result;
}
