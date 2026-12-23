import { jarvisPageSize, jarvisQuery, jarvisRequest } from "../../jarvis-business-client.mjs";
import { loadOrganizationNodes } from "../../shared/organization-client.mjs";
import { createOffsetPageSource } from "../../shared/pagination.mjs";

export const shadowPredicates = {
  DEVICE_ACTIVITY_STALE: "设备活动超时", DEVICE_ERROR: "设备异常", UNRESOLVED_ALERT: "未处置高危告警",
};
export const shadowStates = { NEEDS_EVIDENCE: "待补证据", ACTIONABLE: "待处置", RESOLVED: "已处置" };
export const shadowOffsetLimit = 10000;

const isText = value => typeof value === "string" && value !== "" && value.trim() === value;
const jarvisIDPattern = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;

export function shadowRuleScope(node) {
  if (node == null) return { project_id: "", label_key: "", label_value: "" };
  if (node.selectable !== true || !isText(node.project_id) || !Array.isArray(node.path)) return null;
  if (node.kind === "project" && node.path.length === 0) return { project_id: node.project_id, label_key: "", label_value: "" };
  const last = node.path.at(-1);
  if (node.kind !== "organization" || !isText(last?.key) || !isText(last?.value)) return null;
  return { project_id: node.project_id, label_key: last.key, label_value: last.value };
}

export function shadowScopeLabel(scope, projectName = scope.project_id, path = []) {
  return scope.project_id ? [projectName || scope.project_id, ...path.map(pair => pair.value)].join(" / ") : "全域";
}

export async function inspectShadowScope(node, signal, load = loadOrganizationNodes) {
  const scope = shadowRuleScope(node);
  if (!scope) throw new Error("请选择当前组织树中的有效范围。");
  if (!scope.label_key) return { scope, label: shadowScopeLabel(scope, node?.name), paths: [], signature: "" };

  const pageSize = 50;
  const seen = new Set();
  const paths = new Map();
  let total;
  let selected = false;
  let label;
  let rootName;
  for (let page = 1; ; page++) {
    signal.throwIfAborted();
    const reply = await load({ projectId: scope.project_id, query: scope.label_value, page, pageSize }, signal);
    signal.throwIfAborted();
    total ??= reply.total;
    // Search can match substrings. Read every result page and require a complete
    // response before deciding there is only one matching ancestor path.
    if (reply.total !== total || reply.items.length !== Math.min(pageSize, total - seen.size)) {
      throw new Error("组织树已变化，请重新核对匹配范围。");
    }
    const root = [...reply.items, ...reply.ancestors].find(item => item.kind === "project" && item.project_id === scope.project_id);
    if (root) {
      if (rootName !== undefined && rootName !== root.name) throw new Error("组织树已变化，请重新核对匹配范围。");
      rootName = root.name;
    }
    for (const item of reply.items) {
      if (seen.has(item.id) || item.project_id !== scope.project_id) throw new Error("组织树已变化，请重新核对匹配范围。");
      seen.add(item.id);
      const last = item.path.at(-1);
      if (item.kind !== "organization" || last?.key !== scope.label_key || last.value !== scope.label_value) continue;
      const ancestry = JSON.stringify(item.path.slice(0, -1).map(({ key, value }) => [key, value]));
      paths.set(ancestry, item.path);
      if (item.id === node.id && item.selectable === true) {
        selected = true;
        label = item.path;
      }
    }
    if (seen.size === total) break;
  }
  if (!selected || rootName === undefined) throw new Error("原选组织已变化，请重新选择并核对实际匹配范围。");
  const ordered = [...paths].sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0);
  return {
    scope, label: shadowScopeLabel(scope, rootName, label),
    paths: ordered.map(([, path]) => shadowScopeLabel(scope, rootName, path)),
    signature: JSON.stringify([scope, rootName, node.id, ordered]),
  };
}

export function shadowRulePayload(values, scope) {
  const name = typeof values.name === "string" ? values.name.trim() : "";
  const { project_id, label_key, label_value } = scope ?? {};
  if (!name || new TextEncoder().encode(name).length > 128 || !Object.hasOwn(shadowPredicates, values.predicate) ||
      !Number.isInteger(values.window_seconds) || values.window_seconds < 60 || values.window_seconds > 604800 ||
      ![project_id, label_key, label_value].every(part => part === "" || isText(part)) ||
      Boolean(label_key) !== Boolean(label_value) || !project_id && label_key) return null;
  return { project_id, label_key, label_value, name, predicate: values.predicate, window_seconds: values.window_seconds, enabled: values.enabled === true };
}

export function shadowScopeSubmission(previous, current, confirmed) {
  return !!previous && previous.signature === current.signature && (current.paths.length < 2 || confirmed === true);
}

export const shadowEventID = id => typeof id === "string" && jarvisIDPattern.test(id);

export function shadowDeviceID(id) {
  return typeof id === "string" && id !== "." && id !== ".." && new TextEncoder().encode(id).length <= 256 &&
    /^[\p{L}\p{M}\p{N}._:-]+$/u.test(id);
}

async function readShadowWindow(path, key, offset, filters, signal) {
  const result = await jarvisRequest(jarvisQuery(path, { ...filters, offset }), signal);
  const items = result[key];
  if (!Array.isArray(items) || items.length > jarvisPageSize || result.offset !== offset ||
      !items.every(item => shadowEventID(item?.id))) throw new Error("影子值守列表响应无法核对。");
  return { items, hasNext: items.length === jarvisPageSize && offset < shadowOffsetLimit };
}

export async function readShadowEvents(offset, signal) {
  if (!Number.isSafeInteger(offset) || offset < 0 || offset > shadowOffsetLimit) throw new Error("观测事件页码无效。");
  return readShadowWindow("/shadow/events", "events", offset, {}, signal);
}

export const readShadowRules = createOffsetPageSource(({ offset }, signal) =>
  readShadowWindow("/shadow/rules", "rules", offset, {}, signal), { windowSize: jarvisPageSize, maxOffset: shadowOffsetLimit });

export const readDeviceShadowRules = createOffsetPageSource(({ offset, targetId }, signal) => {
  if (!shadowDeviceID(targetId)) throw new Error("请选择有效的目标设备。");
  return readShadowWindow("/shadow/device-rules", "rules", offset, { device_id: targetId }, signal);
}, { windowSize: jarvisPageSize, maxOffset: shadowOffsetLimit });

export async function readShadowEvent(id, signal) {
  if (!shadowEventID(id)) throw new Error("观测事件 ID 无效。");
  const event = await jarvisRequest("/shadow/events/" + id, signal);
  if (event.id !== id || !shadowDeviceID(event.device_id) || !shadowEventID(event.rule_id) ||
      !Object.hasOwn(shadowStates, event.state) || !Number.isSafeInteger(event.revision) || event.revision < 1) {
    throw new Error("观测事件详情响应无法核对。");
  }
  return event;
}
