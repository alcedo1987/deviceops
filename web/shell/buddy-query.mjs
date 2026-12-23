import { request } from "../management-client.mjs";
import { consoleHref } from "./route.mjs";

const queryPath = "/api/v1/ops/jarvis/buddy/query";
const deliveryActions = new Set(["auto_navigate", "suggest_button", "open_remote_picker", "clarify", "handoff_to_console"]);

export const buddyShortcuts = {
  todos: { label: "汇总今天待办", href: consoleHref("overview", null, {}, "#overview-work") },
  devices: { label: "异常和离线设备", href: consoleHref("devices") },
  remote: { label: "远程桌面入口", href: consoleHref("devices"), action: "remote_desktop.session.manage" },
  recovery: { label: "待审批的恢复提案", href: consoleHref("recovery", null, { state: "PROPOSED" }) },
  setup: { label: "快速装机", href: consoleHref("enrollment", "fast"), action: "setup.issue" },
  credentials: { label: "自动化装机密钥", href: consoleHref("enrollment", "credentials") },
  files: { label: "终端拉取文件", href: consoleHref("files", "pulls") },
  release: { label: "升级与下发", href: consoleHref("release", "software") },
  investigation: { label: "查看设备调查", href: consoleHref("recovery") },
};

const deviceParams = new Map([
  ["device_id:eq", "device_id_eq"], ["name:eq", "name_eq"], ["name:contains", "name_contains"],
  ["status:eq", "status"], ["platform:eq", "platform"], ["project_id:eq", "project_id"],
  ["org_node_id:eq", "org_node_id"], ["org_node_id:prefix", "org_node_id"],
]);

export function buddyNavigation(target, filters = []) {
  if (!Object.hasOwn(buddyShortcuts, target)) return null;
  if (target !== "devices") return filters.length === 0 ? buddyShortcuts[target].href : null;
  const params = {};
  for (const { field, op, value } of filters) {
    const key = deviceParams.get(`${field}:${op}`);
    if (!key || Object.hasOwn(params, key) || typeof value !== "string" || !value) return null;
    params[key] = value;
  }
  return consoleHref("devices", null, params);
}

const remotePlatforms = ["android", "windows", "linux", "macos"];
const remoteParams = new Map([
  ["platform:eq", "platform"], ["org_node_id:eq", "orgNodeId"], ["org_node_id:prefix", "orgNodeId"],
  ["project_id:eq", "projectId"], ["device_id:eq", "deviceIdEq"],
  ["name:eq", "nameEq"], ["name:contains", "nameContains"], ["status:eq", "status"],
]);

export function buddyRemoteIntent(filters = []) {
  const intent = {};
  for (const { field, op, value } of filters) {
    const key = remoteParams.get(`${field}:${op}`);
    if (!key || Object.hasOwn(intent, key) || typeof value !== "string" || !value ||
        value.trim() !== value || new TextEncoder().encode(value).length > 256 ||
        /[\p{Cc}\p{Cf}]/u.test(value) ||
        key === "platform" && !remotePlatforms.includes(value) ||
        key === "status" && value !== "online" ||
        key === "orgNodeId" && !/^[a-f0-9]{64}$/.test(value)) return null;
    intent[key] = value;
  }
  const { status, ...selection } = intent;
  return selection;
}

export function buddyOrganizationLabel({ project_name, org_path }) {
  return [project_name, org_path?.join(" / ")].filter(Boolean).join(" · ");
}

export async function askBuddy({ input, editing, organization }, signal, send = request) {
  const { result } = await send(queryPath, signal, {
    input, editing, ...(organization && { organization: { project_id: organization.project_id, org_node_id: organization.org_node_id } }),
  });
  if (!deliveryActions.has(result?.delivery) || typeof result.message !== "string" || !result.message ||
      result.filters != null && (!Array.isArray(result.filters) || result.filters.some(filter => !filter || typeof filter !== "object")) ||
      result.delivery === "clarify" && (!Array.isArray(result.options) || result.options.length === 0 || result.options.some(option =>
        !option || typeof option.project_id !== "string" || !option.project_id || !/^[a-f0-9]{64}$/.test(option.org_node_id) ||
        option.project_name != null && typeof option.project_name !== "string" ||
        option.org_path != null && (!Array.isArray(option.org_path) || !option.org_path.every(part => typeof part === "string" && part)) ||
        !buddyOrganizationLabel(option)))) {
    throw new Error("智能伙伴回复无法核验。");
  }
  return result;
}
