import { hasAction } from "../shell/capabilities.mjs";
import { readP2PWindow } from "../administration-client.mjs";
import { request } from "../management-client.mjs";
import { consoleHref } from "../shell/route.mjs";

export const POLICY_IMPORT_BYTES = 1024 * 1024;
export const P2P_POLL_MS = 10000;
const ops = "/api/v1/ops";
const catalog = ops + "/catalog";
const policyEndpoint = catalog + "/p2p-policies";
const encoder = new TextEncoder();
const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
const nonnegative = value => Number.isFinite(value) && value >= 0;
const positiveID = value => Number.isSafeInteger(value) && value > 0;
const cleanLabel = value => value.length > 0 && encoder.encode(value).length <= 256 && !/\p{Cc}/u.test(value);

export const networks = Object.freeze({ any: "任意", wifi: "Wi-Fi", ethernet: "以太网", cellular: "蜂窝" });
export const booleanOverrides = Object.freeze([
  ["p2p_enabled", "P2P 下载"], ["seeding_enabled", "做种"], ["lan_upload_enabled", "局域网上传"],
  ["wan_upload_enabled", "广域网上传"], ["cellular_seeding_enabled", "蜂窝做种"], ["cellular_download_enabled", "蜂窝下载"],
]);
export const numericOverrides = Object.freeze([
  ["max_upload_kbps", "上传上限（Kbps）", 0], ["max_upload_peers", "上传连接上限", 0],
  ["seeding_ttl_seconds", "做种时长（秒）", 1], ["max_share_ratio", "分享率上限", 0, "any"],
  ["min_file_size_mb_for_p2p", "启用 P2P 的最小文件（MB）", 0],
]);
const policyFields = ["name", "priority", "network", "enabled", "config", "selectors"];
const configFields = [...booleanOverrides, ...numericOverrides].map(([key]) => key);
const paths = Object.freeze({ p2p_primary: "P2P 同伴为主", web_seed_primary: "Web Seed 为主",
  http_fallback_stall: "断流后回退 HTTP", http_fallback_sha_mismatch: "校验失败后回退 HTTP", unspecified: "旧端或未记录" });

export function completionPathLabel(value) {
  return Object.hasOwn(paths, value) ? paths[value] : "其他完成路径";
}

export function monitorSelection(params = {}) {
  const query = new URLSearchParams();
  const from = params.from == null ? "" : String(params.from).trim();
  const to = params.to == null ? "" : String(params.to).trim();
  const window = readP2PWindow(from, to);
  if (!window) return null;
  if (window.mode === "fixed") {
    query.set("from", from);
    query.set("to", to);
  }
  for (const [raw, field] of Object.entries(params)) {
    if (raw === "from" || raw === "to") continue;
    if (!raw.startsWith("label.") || typeof field !== "string") return null;
    const label = raw.slice(6).trim(), value = field.trim();
    if (!cleanLabel(label) || !cleanLabel(value) || query.has("label." + label)) return null;
    query.set("label." + label, value);
  }
  const href = consoleHref("p2p", "monitor", Object.fromEntries(query));
  return href ? { ...window, query, href } : null;
}

export async function readMonitor(selection, signal, send = request) {
  if (!selection) throw new Error("P2P 筛选无效。");
  const query = selection.query.toString();
  const { result } = await send(`${ops}/reports/p2p${query ? "?" + query : ""}`, signal);
  if (!result || !(Date.parse(result.from) < Date.parse(result.to)) || result.paths !== null && !Array.isArray(result.paths)) {
    throw new Error("分发监控响应无法核对。");
  }
  return result;
}

export async function readBandwidth(signal, send = request) {
  const { result } = await send(`${ops}/reports/bandwidth`, signal);
  if (!object(result.config) || !Array.isArray(result.samples)) throw new Error("带宽采样响应无法核对。");
  return result;
}

export function canSeeDistribution(tab, identity) {
  const action = { monitor: "reports.p2p.read", bandwidth: "reports.bandwidth.read", policy: "catalog.read" }[tab];
  return Boolean(action && hasAction(identity, action));
}

export function canWritePolicy(identity, canWrite) {
  return hasAction(identity, "catalog.write") && canWrite === true;
}

export function formatMetric(value) {
  return nonnegative(value) ? value.toLocaleString("zh-CN") : "未采集";
}

export function formatRatio(value) {
  return nonnegative(value) && value <= 1 ? (value * 100).toFixed(2) + "%" : "未采集";
}

export function formatRate(value) {
  return nonnegative(value) ? (value * 8 / 1024 / 1024).toFixed(2) + " Mbps" : "未采集";
}

export function savedTraffic(fact, estimated) {
  if (fact?.estimate !== estimated || !nonnegative(fact.bytes)) return null;
  return { bytes: fact.bytes, basis: typeof fact.basis === "string" ? fact.basis : "" };
}

export function startDistributionPoller({ load, publish, deny, interval = 0, clock = globalThis }) {
  let active = false;
  let blocked = false;
  let timer;
  let pending;

  function pause(clear = false) {
    active = false;
    if (timer !== undefined) clock.clearInterval(timer);
    timer = undefined;
    pending?.abort();
    pending = undefined;
    if (clear) publish(null);
  }

  async function refresh(force = false) {
    if (!active || blocked || pending && !force) return;
    pending?.abort();
    const controller = new AbortController();
    pending = controller;
    try {
      const data = await load(controller.signal);
      if (!controller.signal.aborted) publish({ data });
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error.status === 401 || error.status === 403) {
        blocked = true;
        pause();
        publish({ error });
        deny?.(error.status);
      } else publish({ error });
    } finally {
      if (pending === controller) pending = undefined;
    }
  }

  function resume() {
    if (blocked || active) return;
    active = true;
    if (interval) timer = clock.setInterval(refresh, interval);
    return refresh();
  }
  return { pause, refresh, resume };
}

export async function readFullPolicies(signal, send = request) {
  const { result, canWrite } = await send(policyEndpoint, signal);
  const rows = result.policies ?? [];
  if (!Number.isSafeInteger(result.total) || result.total < 0 || !Array.isArray(rows) || result.total !== rows.length ||
      rows.some(row => !positiveID(row?.id)) || new Set(rows.map(row => row.id)).size !== rows.length) {
    throw new Error("无法核对完整策略集。");
  }
  return { rows, total: result.total, canWrite };
}

// Keep transport projection keys, even zero and false. Server internal fields
// and unknown nested fields can never be emitted by an export.
export function makePolicyExport(snapshot, filter = "") {
  if (filter.trim() || !snapshot || !Array.isArray(snapshot.rows) || snapshot.rows.length !== snapshot.total) {
    throw new Error("请先清除局部筛选并读取完整策略集。");
  }
  const policyForExport = row => {
    if (typeof row.name !== "string" || !dbInteger(row.priority) || !Object.hasOwn(networks, row.network) ||
        typeof row.enabled !== "boolean" || !object(row.config) || row.selectors != null && !Array.isArray(row.selectors)) {
      throw new Error("策略内容无法核对，暂不能生成完整导出。");
    }
    const config = {};
    for (const [key] of booleanOverrides) {
      if (row.config[key] == null) continue;
      if (typeof row.config[key] !== "boolean") throw new Error("策略开关字段无法核对。");
      config[key] = row.config[key];
    }
    for (const [key] of numericOverrides) {
      if (row.config[key] == null) continue;
      if (!Number.isFinite(row.config[key])) throw new Error("策略数值字段无法核对。");
      config[key] = row.config[key];
    }
    const selectors = (row.selectors ?? []).map(({ key, value }) => {
      if (typeof key !== "string" || typeof value !== "string") throw new Error("策略标签字段无法核对。");
      return { key, value };
    });
    return { name: row.name, priority: row.priority, network: row.network, enabled: row.enabled, config, selectors };
  };
  return { replace: false, policies: snapshot.rows.map(policyForExport) };
}

function printable(value, max) {
  return typeof value === "string" && value.trim().length > 0 && Array.from(value.trim()).length <= max && !/\p{Cc}/u.test(value);
}

function dbInteger(value, min = -2147483648) {
  return Number.isInteger(value) && value >= min && value <= 2147483647;
}

export function policyPayload(raw, { allowID = false } = {}) {
  if (!object(raw) || Object.keys(raw).some(key => !policyFields.includes(key) && key !== "id" && key !== "updated_at") ||
      !printable(raw.name, 128) || !dbInteger(raw.priority) || !Object.hasOwn(networks, raw.network) || typeof raw.enabled !== "boolean" ||
      !object(raw.config) || Object.keys(raw.config).some(key => !configFields.includes(key))) {
    throw new Error("请核对策略名称、优先级、网络、启用状态和覆盖配置。");
  }
  if (raw.id != null && (!allowID || !positiveID(raw.id))) throw new Error("仅合并导入允许使用有效的策略 ID 更新现有策略。");
  const config = {};
  for (const [key] of booleanOverrides) {
    const value = raw.config[key];
    if (value == null) continue;
    if (typeof value !== "boolean") throw new Error("开关配置应为布尔值或留空继承。");
    config[key] = value;
  }
  for (const [key, label, min] of numericOverrides) {
    const value = raw.config[key];
    if (value == null) continue;
    const valid = key === "max_share_ratio" ? Number.isFinite(value) && value > 0 && value <= 3.402823466e38 : dbInteger(value, min);
    if (!valid) throw new Error(`${label}数值无效。`);
    config[key] = value;
  }
  const input = raw.selectors ?? [];
  if (!Array.isArray(input)) throw new Error("匹配条件必须是标签键值列表。");
  const selectors = input.map(pair => {
    if (!object(pair) || Object.keys(pair).some(key => key !== "key" && key !== "value") ||
        !printable(pair.key, 64) || !printable(pair.value, 128)) throw new Error("匹配条件须使用完整、有效的标签键和值。");
    return { key: pair.key.trim(), value: pair.value.trim() };
  });
  return { ...(raw.id != null && { id: raw.id }), name: raw.name.trim(), priority: raw.priority, network: raw.network,
    enabled: raw.enabled, config, selectors };
}

export function policySelectors(text) {
  return String(text ?? "").split(/\r?\n/).filter(line => line.trim()).map(line => {
    const delimiter = line.indexOf("=");
    if (delimiter < 1) throw new Error("每个匹配条件请使用 标签键=值 的形式。");
    return { key: line.slice(0, delimiter), value: line.slice(delimiter + 1) };
  });
}

export function parsePolicyImport(text) {
  if (typeof text !== "string" || !text.trim() || encoder.encode(text).length > POLICY_IMPORT_BYTES) {
    throw new Error("请选择或粘贴不超过 1 MiB 的 JSON 策略数据。");
  }
  let parsed;
  try { parsed = JSON.parse(text); } catch { throw new Error("策略内容须为有效的 JSON。"); }
  const data = Array.isArray(parsed) ? { replace: false, policies: parsed } : parsed;
  if (!object(data) || Object.keys(data).some(key => key !== "replace" && key !== "policies") ||
      data.replace !== undefined && typeof data.replace !== "boolean" || !Array.isArray(data.policies) || !data.policies.length) {
    throw new Error("请输入含至少一条策略的 JSON 对象或策略数组。");
  }
  const replace = data.replace ?? false;
  const policies = data.policies.map((row, index) => {
    try { return policyPayload(row, { allowID: !replace }); }
    catch (error) { throw new Error(`第 ${index + 1} 条策略有误。${error.message}`); }
  });
  const encountered = new Set();
  for (const row of policies) {
    if (row.id && encountered.has(row.id)) throw new Error("导入不能重复更新同一个策略 ID。");
    if (row.id) encountered.add(row.id);
  }
  const payload = { replace, policies };
  if (encoder.encode(JSON.stringify(payload)).length > POLICY_IMPORT_BYTES) throw new Error("提交内容超过 1 MiB。");
  return payload;
}

export async function checkControlledPolicyLabels(payload, signal, send = request) {
  const selected = new Set(payload.policies.flatMap(row => row.selectors.map(pair => pair.key)));
  if (!selected.size) return;
  const { result } = await send(`${catalog}/label-keys`, signal);
  if (!Array.isArray(result.keys) && !(result.keys == null && result.total === 0)) throw new Error("受控标签字典暂不可核对。");
  const controlled = (result.keys ?? []).filter(row => row.controlled === true && selected.has(row.key));
  for (const { key } of controlled) {
    const { result: reply } = await send(`${catalog}/label-values?` + new URLSearchParams({ key }), signal);
    if (reply.key !== key || !Array.isArray(reply.values) && !(reply.values == null && reply.total === 0)) throw new Error("受控标签字典暂不可核对。");
    const values = new Set(reply.values ?? []);
    if (payload.policies.some(row => row.selectors.some(pair => pair.key === key && !values.has(pair.value)))) {
      throw new Error(`标签 ${key} 的提交值不在受控字典内。`);
    }
  }
}

export async function writePolicy({ kind, id, payload }, signal, send = request) {
  if (kind === "import") {
    const { result } = await send(`${catalog}/policy-import`, signal, payload);
    if (![result.created, result.updated, result.deleted].every(value => Number.isSafeInteger(value) && value >= 0)) {
      throw new Error("策略导入回执暂无法核对。");
    }
    return result;
  }
  if (kind !== "create" && !positiveID(id) || !["create", "update", "delete"].includes(kind)) throw new Error("策略操作无效。");
  const path = kind === "create" ? policyEndpoint : `${policyEndpoint}?` + new URLSearchParams({ policy_id: String(id) });
  const { result } = await send(path, signal, kind === "delete" ? {} : payload,
    kind === "create" ? "POST" : kind === "update" ? "PUT" : "DELETE");
  if (kind === "delete" ? result.deleted !== true : !positiveID(result.id) || kind === "update" && result.id !== id) {
    throw new Error("策略修改回执暂无法核对。");
  }
  return result;
}
