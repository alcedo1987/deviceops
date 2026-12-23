import { allJarvisItems, jarvisPageSize, jarvisQuery, jarvisRequest } from "../../jarvis-business-client.mjs";
import { consoleHref } from "../../shell/route.mjs";

export const validIncidentID = id => typeof id === "string" &&
  /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(id) &&
  id !== "00000000-0000-0000-0000-000000000000";
const linkFields = ["recovery_id", "canary_id", "shadow_id"];
const validIncident = row => validIncidentID(row?.id) && typeof row.device_id === "string" &&
  typeof row.title === "string" && Number.isSafeInteger(row.revision) && row.revision > 0 &&
  linkFields.every(key => row[key] == null || validIncidentID(row[key]));
const byteLength = value => new TextEncoder().encode(value).byteLength;

function incidentPath(id) {
  if (!validIncidentID(id)) throw new Error("事件引用无效。");
  return "/incidents/" + id;
}

export async function readIncidents({ offset, query }, signal, read = jarvisRequest) {
  const result = await read(jarvisQuery("/incidents", { offset, q: query }), signal);
  if (!Array.isArray(result.incidents) || result.incidents.length > jarvisPageSize ||
      result.offset !== offset || !result.incidents.every(validIncident)) {
    throw new Error("事件列表无法核对。");
  }
  return result.incidents;
}

export async function readIncident(id, signal, read = jarvisRequest) {
  const detail = await read(incidentPath(id), signal);
  const { incident, device, recovery, canary, shadow_oncall, diagnostic_logs } = detail;
  if (!validIncident(incident) || incident.id !== id || device?.id !== incident.device_id ||
      (recovery?.id ?? undefined) !== incident.recovery_id || (canary?.id ?? undefined) !== incident.canary_id ||
      (shadow_oncall?.id ?? undefined) !== incident.shadow_id || !Array.isArray(diagnostic_logs) ||
      !diagnostic_logs.every(log => log.device_id === device.id)) {
    throw new Error("事件详情与关联投影无法核对。");
  }
  const agentSource = agentDraftSource(detail.agent_source);
  return agentSource ? { ...detail, agentSource } : detail;
}

export async function writeIncident({ device, title, summary }, signal, send = jarvisRequest) {
  const deviceID = device?.id;
  const cleanTitle = title.trim();
  if (!deviceID || !cleanTitle || byteLength(cleanTitle) > 200 || byteLength(summary) > 4096) {
    throw new Error("请选择设备并核对标题或摘要长度。");
  }
  const row = await send("/incidents", signal, { device_id: deviceID, title: cleanTitle, summary });
  if (!validIncident(row) || row.device_id !== deviceID) throw new Error("创建回执无法核对。");
  return row;
}

export async function readIncidentChoices(deviceID, signal, read = allJarvisItems) {
  const [jobs, plans, events] = await Promise.all([
    read(jarvisQuery("/recovery", { device_id: deviceID }), "jobs", signal),
    read("/canary", "plans", signal),
    read(jarvisQuery("/shadow/events", { device_id: deviceID }), "events", signal),
  ]);
  return {
    recovery_id: jobs.filter(row => validIncidentID(row.id) && row.device_id === deviceID),
    canary_id: plans.filter(row => validIncidentID(row.id) && row.target_ids?.includes(deviceID)),
    shadow_id: events.filter(row => validIncidentID(row.id) && row.device_id === deviceID),
  };
}

export async function writeIncidentLinks(incident, links, choices, signal, send = jarvisRequest) {
  if (!validIncident(incident) || !linkFields.every(key => links[key] === "" ||
    choices[key]?.some(row => row.id === links[key]))) {
    throw new Error("关联必须来自当前设备的可见候选。");
  }
  const body = Object.fromEntries(linkFields.map(key => [key, links[key]]));
  const row = await send(incidentPath(incident.id) + "/links", signal, { revision: incident.revision, ...body }, "PUT");
  if (!validIncident(row) || row.id !== incident.id || row.device_id !== incident.device_id ||
      row.revision !== incident.revision + 1 || !linkFields.every(key => (row[key] ?? "") === body[key])) {
    throw new Error("关联回执无法核对。");
  }
  return row;
}

export function incidentSource(row) {
  return typeof row.created_by === "string" && row.created_by.trim() ? "人工登记" : "未记录";
}

export function agentDraftSource(source) {
  if (source?.kind !== "agent_draft") return null;
  const href = validIncidentID(source.thread_id) ? consoleHref("agent", null, { id: source.thread_id }) : null;
  return { label: "Agent 调查起草（LangGraph）", href };
}

export function incidentWriteNotice(error) {
  if (error?.status === 409 || error?.status === 404) return "事件或关联记录已变化，请刷新核对最新修订。";
  if (!error?.status || error.status >= 500) return "操作结果暂无法确认，请先刷新并核对记录。";
  if (error.status === 403) return "当前会话无权修改此事件或所选关联。";
  return error.message || "事件操作未完成。";
}
