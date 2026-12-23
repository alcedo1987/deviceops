import { jarvisRequest } from "../../jarvis-business-client.mjs";
import { readDeviceDetail } from "../../management-client.mjs";
import { canAccessConsoleRoute, consoleHref, parseConsoleRoute } from "../../shell/route.mjs";
import { validIncidentID } from "../jarvis/incident-data.mjs";

const destinations = {
  device: { view: "devices", tab: "running", key: "device_id", label: "查看设备" },
  incident: { view: "events", path: "/incidents/", project: "incident", label: "查看事件" },
  recovery: { view: "recovery", path: "/recovery/", label: "查看恢复提案" },
  shadow: { view: "shadow", tab: "events", path: "/shadow/events/", label: "查看影子值守" },
  canary: { view: "canary", path: "/canary/", label: "查看 Canary 评审" },
  agent: { view: "agent", path: "/agent/threads/", label: "查看 Agent 调查" },
};
const fields = new Set(["kind", "entity_type", "id", "focus", "v", "run_id", "seq"]);
const focusOptions = new Set(["detail", "proposal", "health", "evidence"]);
const streamFields = ["v", "run_id", "seq"];

function authorizedTarget(action, session) {
  if (session?.modules?.agentChat !== true || session?.capabilities?.agent_chat !== true ||
      !action || typeof action !== "object" || Array.isArray(action) ||
      !["kind", "entity_type", "id"].every(key => Object.hasOwn(action, key)) ||
      !Object.keys(action).every(key => fields.has(key)) || action.kind !== "open_entity" ||
      typeof action.entity_type !== "string" || !Object.hasOwn(destinations, action.entity_type) ||
      typeof action.id !== "string" || (Object.hasOwn(action, "focus") && !focusOptions.has(action.focus))) return null;

  if (streamFields.some(key => Object.hasOwn(action, key)) &&
      (!streamFields.every(key => Object.hasOwn(action, key)) || action.v !== 1 ||
      !validIncidentID(action.run_id) || action.run_id.length !== 36 || !Number.isSafeInteger(action.seq) || action.seq < 1)) return null;

  const target = destinations[action.entity_type];
  if (target.path && target.view !== "agent" && session.modules.businessJarvis !== true) return null;
  const href = consoleHref(target.view, target.tab, { [target.key ?? "id"]: action.id });
  const route = parseConsoleRoute(href);
  if (!href || route.kind !== "route" || route.view !== target.view || !canAccessConsoleRoute(route, session)) return null;
  return { ...target, href, id: action.id };
}

export function agentActionLink(action, session) {
  const target = authorizedTarget(action, session);
  return target ? { label: target.label, href: target.href } : null;
}

export async function openAgentAction(action, session, signal, navigate,
  { readDevice = readDeviceDetail, readJarvis = jarvisRequest } = {}) {
  const target = authorizedTarget(action, session);
  if (!target || !signal || signal.aborted || typeof navigate !== "function") return false;
  const detail = target.path ? await readJarvis(target.path + target.id, signal) : await readDevice(target.id, signal);
  if (signal.aborted) return false;
  const record = target.project ? detail?.[target.project] : detail;
  if (record?.id !== target.id) throw new Error("关联详情无法核对。");
  return navigate(target.href) !== false;
}

export function handleAgentActionError(error, signal, reportAccessFailure, showUnavailable) {
  if (signal.aborted) return;
  if (error?.status === 401 || error?.status === 403) reportAccessFailure(error.status);
  if (!signal.aborted) showUnavailable();
}
