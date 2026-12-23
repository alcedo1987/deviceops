import { normalizePage } from "./shared/pagination.mjs";
import { DEVICE_PLATFORMS } from "./shared/organization-client.mjs";
import { parameterControlTypes, validParameterKey } from "./pages/terminal-policy/parameter-policies-data.mjs";

const catalog = "/api/v1/ops/catalog/terminal-";
const resources = {
  pull: "file-pull-policies", apps: "app-config-profiles", params: "parameter-definitions",
  templates: "parameter-templates", audit: "policy-audit",
};
const auditModules = ["pull", "apps", "params", "templates"];
const auditActions = ["create", "update", "enable", "disable", "delete", "seed"];
const canonicalUUID = value => typeof value === "string" && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value);
const nodeID = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const revision = value => typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value) &&
  (value.length < 19 || value <= "9223372036854775807");
const text = value => typeof value === "string";
const strings = value => Array.isArray(value) && value.every(text);
const wirePlatform = value => text(value) && Object.hasOwn(DEVICE_PLATFORMS, value);
const platforms = value => strings(value) && value.length > 0 && value.every(wirePlatform);
const jsonValue = value => typeof value === "boolean" || text(value) || Number.isFinite(value);
const optionalNumber = value => value == null || Number.isFinite(value);
const validExtensions = value => strings(value) && value.length > 0 && value.length <= 32 &&
  value.every(extension => /^\*\.[a-z0-9]{1,12}$/.test(extension));
const boundedInt = (value, max) => Number.isSafeInteger(value) && value >= 1 && value <= max;
const errors = {
  INVALID_TERMINAL_POLICY: "策略字段校验未通过，请核对路径、范围或参数值。",
  TERMINAL_POLICY_REASON_REQUIRED: "请填写 1–280 个字符的修改原因。",
  TERMINAL_POLICY_NOT_FOUND: "该策略已不存在，请刷新列表。",
  TERMINAL_POLICY_CONFLICT: "同一平台与组织已存在相同规则，请核对后重试。",
  TERMINAL_POLICY_REVISION_CONFLICT: "该记录已被更新。请读取最新版本后重新编辑。",
  TERMINAL_POLICY_ORG_CHANGED: "设备组织已变更，请重新选择可绑定的组织。",
  TERMINAL_PARAMETER_IN_USE: "仍有参数模板引用此定义。请先处理引用。",
  ORG_POLICY_IN_USE: "该组织仍有绑定的策略。",
  NO_POLICY_CHANGE: "尚未修改任何策略字段。",
  REQUEST_TOO_LARGE: "提交内容超过大小限制。",
  CROSS_ORIGIN: "账号安全校验失败，请在当前控制台重新打开表单。",
};

export function policyReasonError(value) {
  const clean = value.trim();
  return !clean || [...clean].length > 280 || /\p{Cc}/u.test(clean) ? "请填写 1–280 个字符的修改原因。" : "";
}

async function request(path, signal, { method = "GET", data, expected = 200 } = {}) {
  const headers = { Accept: "application/json" };
  if (data !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    method, mode: "same-origin", credentials: "same-origin", redirect: "error", cache: "no-store", signal, headers,
    body: data === undefined ? undefined : JSON.stringify(data),
  });
  if (response.status !== expected) {
    const payload = await response.json().catch(() => null);
    const code = typeof payload?.error === "string" ? payload.error : "";
    const message = Object.hasOwn(errors, code) ? errors[code] : "策略服务暂不可用，请重试。";
    throw Object.assign(new Error(message), { status: response.status, code });
  }
  if (!response.headers.get("Cache-Control")?.split(",").some(token => token.trim() === "no-store")) {
    throw new Error("策略响应无法核对。");
  }
  return expected === 204 ? undefined : response.json();
}

function resourcePath(kind) {
  if (!Object.hasOwn(resources, kind)) throw new Error("策略资源无效。");
  return catalog + resources[kind];
}

function itemURL(kind, key) {
  const path = resourcePath(kind);
  if (kind === "params" ? !validParameterKey(key) : !canonicalUUID(key)) throw new Error("策略记录无效。");
  return path + "?" + new URLSearchParams({ [kind === "params" ? "key" : "id"]: key });
}

function policyPage(query = {}) {
  const { page, pageSize } = normalizePage(query);
  return { page, pageSize, params: new URLSearchParams({ page, page_size: pageSize }) };
}

function readPage(payload, key, { page, pageSize }, project) {
  const items = payload?.[key];
  if (payload?.page !== page || payload.page_size !== pageSize || !Number.isSafeInteger(payload.total) ||
      payload.total < 0 || !Array.isArray(items) || items.length > Math.min(pageSize, payload.total)) {
    throw new Error("策略分页响应无法核对。");
  }
  const records = items.map(project);
  if (new Set(records.map(record => record.id ?? record.key)).size !== records.length) throw new Error("策略分页含重复记录。");
  return { items: records, total: payload.total };
}

function limits(row) {
  return canonicalUUID(row?.id) && text(row.name) && revision(row.revision) && validExtensions(row.extensions) &&
    boundedInt(row.max_mb, 100) && boundedInt(row.retention_hours, 168);
}

function readPolicy(kind, row) {
  if (kind === "audit") {
    if (revision(row?.id) && revision(row.revision) && auditModules.includes(row.module) && auditActions.includes(row.action) &&
        [row.actor, row.time, row.summary, row.reason, row.object_key].every(text)) {
      const { id, actor, time, module, action, summary, reason, object_key, revision: value } = row;
      return { id, actor, time, module, action, summary, reason, objectKey: object_key, revision: value };
    }
    throw new Error("策略审计响应无法核对。");
  }
  if (!revision(row?.revision) || !text(row.name) || typeof row.enabled !== "boolean" ||
      (kind === "params" ? !validParameterKey(row.key) : !canonicalUUID(row.id))) throw new Error("策略记录无法核对。");
  const common = { name: row.name, enabled: row.enabled, revision: row.revision };
  if (kind === "pull" && limits(row) && wirePlatform(row.platform) && (row.org_node_id === null || nodeID(row.org_node_id)) && text(row.path)) {
    return { ...common, id: row.id, platform: DEVICE_PLATFORMS[row.platform], nodeId: row.org_node_id ?? "", path: row.path,
      extensions: row.extensions, maxMB: row.max_mb, retentionHours: row.retention_hours };
  }
  if (kind === "apps" && wirePlatform(row.platform) && nodeID(row.org_node_id) && text(row.root) &&
      strings(row.paths) && (row.services == null || strings(row.services))) {
    return { ...common, id: row.id, platform: DEVICE_PLATFORMS[row.platform], nodeId: row.org_node_id, root: row.root,
      paths: row.paths, services: row.services ?? [] };
  }
  if (kind === "params" && Object.hasOwn(parameterControlTypes, row.control_type) && jsonValue(row.default_value) &&
      optionalNumber(row.min_value) && optionalNumber(row.max_value) && (row.options == null || strings(row.options)) &&
      platforms(row.platforms) && text(row.min_agent_version) && typeof row.builtin === "boolean") {
    return { ...common, key: row.key, type: row.control_type, defaultValue: row.default_value, min: row.min_value ?? null,
      max: row.max_value ?? null, options: row.options ?? [], platforms: row.platforms.map(platform => DEVICE_PLATFORMS[platform]),
      minVersion: row.min_agent_version, builtin: row.builtin };
  }
  if (kind === "templates" && row.values && !Array.isArray(row.values) && typeof row.values === "object" &&
      Object.entries(row.values).every(([key, value]) => validParameterKey(key) && jsonValue(value)) &&
      platforms(row.platforms) && text(row.min_agent_version)) {
    return { ...common, id: row.id, values: row.values, platforms: row.platforms.map(platform => DEVICE_PLATFORMS[platform]),
      minVersion: row.min_agent_version };
  }
  throw new Error("策略记录无法核对。");
}

export async function listTerminalPolicies(kind, query, signal) {
  const path = resourcePath(kind);
  const page = policyPage(query);
  const { q, module, enabled } = query ?? {};
  if (typeof q === "string" && q.trim()) page.params.set("q", q.trim());
  if (kind === "audit" && auditModules.includes(module)) page.params.set("module", module);
  if (kind === "params" && enabled === true) page.params.set("enabled", "true");
  const result = await request(path + "?" + page.params, signal);
  return readPage(result, "items", page, row => readPolicy(kind, row));
}

export async function readTerminalPolicy(kind, key, signal) {
  const record = readPolicy(kind, await request(itemURL(kind, key), signal));
  if ((record.id ?? record.key) !== key) throw new Error("策略记录引用已失效。");
  return record;
}

function writeItem(kind, row) {
  const common = { name: row.name, enabled: row.enabled };
  if (kind === "pull") return { ...common, platform: row.platform.toLowerCase(), org_node_id: row.nodeId || null,
    path: row.path, extensions: row.extensions, max_mb: row.maxMB, retention_hours: row.retentionHours };
  if (kind === "apps") return { ...common, platform: row.platform.toLowerCase(), org_node_id: row.nodeId,
    root: row.root, paths: row.paths, services: row.services };
  if (kind === "params") return { ...common, key: row.key, control_type: row.type, default_value: row.defaultValue,
    min_value: ["range", "number"].includes(row.type) ? row.min : null,
    max_value: ["range", "number"].includes(row.type) ? row.max : null, options: row.type === "select" ? row.options : [],
    platforms: row.platforms.map(platform => platform.toLowerCase()), min_agent_version: row.minVersion };
  if (kind === "templates") return { ...common, values: row.values };
  throw new Error("策略资源不可写。");
}

export async function changeTerminalPolicy(kind, { previous, record, reason }, signal) {
  const problem = policyReasonError(reason);
  if (problem) throw new Error(problem);
  const data = { reason: reason.trim() };
  if (record) data.item = writeItem(kind, record);
  if (!previous && record) {
    return readPolicy(kind, await request(resourcePath(kind), signal, { method: "POST", data, expected: 201 }));
  }
  if (!revision(previous?.revision)) throw new Error("策略缺少有效版本，请读取最新数据。");
  const key = previous.id ?? previous.key;
  const path = itemURL(kind, key);
  data.revision = previous.revision;
  if (!record) return request(path, signal, { method: "DELETE", data, expected: 204 });
  const result = readPolicy(kind, await request(path, signal, { method: "PUT", data }));
  if ((result.id ?? result.key) !== key || BigInt(result.revision) <= BigInt(previous.revision)) {
    throw new Error("策略写入结果无法核对，请重新读取。");
  }
  return result;
}

export async function readDeviceTerminalPolicies(deviceID, query, signal) {
  if (typeof deviceID !== "string" || !/^[\p{L}\p{M}\p{N}._:-]+$/u.test(deviceID) ||
      deviceID === "." || deviceID === ".." || new TextEncoder().encode(deviceID).length > 256) throw new Error("设备引用无效。");
  const page = policyPage(query);
  const path = "/api/v1/ops/devices/" + encodeURIComponent(deviceID).replaceAll("%3A", ":") + "/terminal-file-pull-policies?";
  return readPage(await request(path + page.params, signal), "policies", page, row => {
    if (!limits(row)) throw new Error("设备适用白名单无法核对。");
    const { id, name, revision, extensions, max_mb, retention_hours } = row;
    return { id, name, revision, extensions, maxMB: max_mb, retentionHours: retention_hours };
  });
}
