import { jarvisPageSize, jarvisRequest } from "../jarvis-business-client.mjs";
import { request } from "../management-client.mjs";

const ops = "/api/v1/ops";
const releases = ops + "/releases";
const releaseSample = 10;
const batchSample = 15;
const recoverySample = 10;
const readConcurrency = 4;
const releaseID = /^[A-Za-z0-9._-]{1,256}$/;
const formalID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const allowedLogSeverity = ["high", "critical"];
const count = value => Number.isSafeInteger(value) && value >= 0;
const validReleaseID = value => typeof value === "string" && releaseID.test(value) && value !== "." && value !== "..";
const jsonRead = async (path, signal) => (await request(path, signal)).result;

async function mapRead(items, read, signal) {
  const result = [];
  for (let start = 0; start < items.length; start += readConcurrency) {
    signal.throwIfAborted();
    result.push(...await Promise.all(items.slice(start, start + readConcurrency).map(read)));
  }
  return result;
}

export async function loadOverviewHealth(signal, read = jsonRead) {
  const data = await read(ops + "/catalog/status", signal);
  const { total, online, offline, error, maintenance } = data;
  if (![total, online, offline, error, maintenance].every(count) || online + offline + error + maintenance > total) {
    throw new Error("设备状态统计无法核对。");
  }
  return { total, online, offline, error, maintenance, onlineRate: total ? 100 * online / total : null };
}

export async function loadPendingEnrollments(signal, read = jsonRead) {
  const data = await read(ops + "/enrollments?status=pending&page=1&page_size=10", signal);
  if (!count(data.counts?.pending)) throw new Error("待审批数量无法核对。");
  return { pending: data.counts.pending };
}

function releaseRows(data, pageSize) {
  const rows = data.tasks;
  if (!Array.isArray(rows) || rows.length > pageSize || !count(data.total) || rows.length > data.total ||
      !rows.every(row => validReleaseID(row?.task_id))) throw new Error("发布任务清单无法核对。");
  return rows;
}

function attendancePriority(task) {
  return task.needs_attended_devices > 0 ? 2 : task.status === "running" || task.status === "paused" ? 1 : 0;
}

export async function loadRunningReleases(signal, read = request) {
  const { result, canWrite } = await read(releases + "?status=running&page=1&page_size=5", signal);
  const rows = releaseRows(result, 5);
  if (!rows.every(row => row.status === "running")) throw new Error("活跃升级筛选无法核对。");
  return { rows, total: result.total, canWrite: canWrite === true };
}

export function releaseProgress(task) {
  const total = task.total_devices;
  const completed = [task.succeeded_devices, task.failed_devices, task.cancelled_devices];
  if (!count(total) || !completed.every(count)) return null;
  const terminal = completed.reduce((sum, value) => sum + value, 0);
  if (terminal > total) return null;
  return { total, terminal, percent: total > 0 ? terminal / total * 100 : null };
}

export async function loadOverviewAttendance(signal, read = jsonRead) {
  const result = await read(releases + "?page=1&page_size=" + releaseSample, signal);
  const tasks = releaseRows(result, releaseSample).toSorted((a, b) => attendancePriority(b) - attendancePriority(a));
  const groups = await mapRead(tasks, async task => {
    const detail = await read(releases + "/" + task.task_id, signal);
    if (detail.task?.task_id !== task.task_id || !Array.isArray(detail.batches) ||
        !detail.batches.every(batch => validReleaseID(batch?.batch_id) && batch.task_id === task.task_id)) {
      throw new Error("发布批次清单无法核对。");
    }
    return detail.batches;
  }, signal);
  const batches = groups.flat();
  const inspected = await mapRead(batches.slice(0, batchSample), async batch => {
    const href = releases + "/" + batch.task_id + "/batches/" + batch.batch_id + "?page=1&page_size=1";
    const detail = await read(href, signal);
    const waiting = detail.status_counts?.needs_attended;
    const attending = detail.status_counts?.attending;
    if (detail.batch?.batch_id !== batch.batch_id || detail.batch?.task_id !== batch.task_id ||
        !count(waiting) || !count(attending)) throw new Error("人工接管状态无法核对。");
    return { batch, waiting, attending };
  }, signal);
  return {
    waiting: inspected.reduce((sum, item) => sum + item.waiting, 0),
    attending: inspected.reduce((sum, item) => sum + item.attending, 0),
    truncated: tasks.length < result.total || inspected.length < batches.length,
    checkedBatches: inspected.length,
    target: inspected.find(item => item.waiting)?.batch ?? inspected.find(item => item.attending)?.batch ?? null,
  };
}

function formalRows(data, key) {
  const rows = data[key];
  if (!Array.isArray(rows) || rows.length > jarvisPageSize ||
      !rows.every(row => typeof row?.id === "string" && formalID.test(row.id) && typeof row.state === "string")) {
    throw new Error("Jarvis 记录清单无法核对。");
  }
  return rows;
}

export async function loadOverviewRecovery(signal, read = jarvisRequest) {
  const rows = formalRows(await read("/recovery", signal), "jobs");
  const proposals = rows.filter(row => row.state === "PROPOSED");
  // An expired proposal can still have a dispatched execution pending reconciliation.
  const approved = rows.filter(row => row.state === "APPROVED" || row.approved_at != null);
  const inspected = await mapRead(approved.slice(0, recoverySample), async row => {
    const detail = await read("/recovery/" + row.id, signal);
    if (detail.id !== row.id || (detail.execution != null && typeof detail.execution.state !== "string")) {
      throw new Error("恢复执行状态无法核对。");
    }
    return detail;
  }, signal);
  const unknown = inspected.filter(row => row.execution?.state === "EFFECT_UNKNOWN");
  return {
    approval: proposals.length, reconciliation: unknown.length,
    truncated: rows.length === jarvisPageSize || inspected.length < approved.length,
    checkedExecutions: inspected.length,
    approvalId: proposals[0]?.id, reconciliationId: unknown[0]?.id,
  };
}

export async function loadOverviewShadow(signal, read = jarvisRequest) {
  const rows = formalRows(await read("/shadow/events", signal), "events");
  const open = rows.filter(row => row.state === "NEEDS_EVIDENCE" || row.state === "ACTIONABLE");
  return { count: open.length, id: open[0]?.id, truncated: rows.length === jarvisPageSize };
}

export async function loadOverviewCanary(signal, read = jarvisRequest) {
  const rows = formalRows(await read("/canary", signal), "plans");
  const observing = rows.filter(row => row.state === "OBSERVING");
  return { count: observing.length, id: observing[0]?.id, truncated: rows.length === jarvisPageSize };
}

export async function loadHighAlerts(signal, read = jsonRead) {
  // The server limits each severity before the alert projection. Query both high
  // severities to avoid low severity rows occupying the unfiltered five slots.
  const groups = await Promise.all(allowedLogSeverity.map(async severity => {
    const data = await read(ops + "/catalog/alerts?limit=5&severity=" + severity, signal);
    if (!Array.isArray(data.alerts) || data.alerts.length > 5 ||
        !data.alerts.every(row => row?.severity === severity && (typeof row.id === "string" || count(row.id)) &&
          typeof row.timestamp === "string" && Number.isFinite(Date.parse(row.timestamp)))) throw new Error("高危告警清单无法核对。");
    return data.alerts;
  }));
  return { rows: groups.flat().sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp) ||
    String(b.id).localeCompare(String(a.id), "en", { numeric: true })).slice(0, 5) };
}
