import { deviceEndpoint } from "../../management-client.mjs";

const devices = "/api/v1/ops/devices";
const dispositions = ["available", "unsupported", "permission_denied", "temporarily_unavailable", "stale", "unknown"];
const processModes = ["off", "counts_only", "aliases"];
const grades = {
  healthy: ["fresh"], watch: ["fresh", "partial"], degraded: ["fresh", "partial"],
  insufficient_data: ["partial", "unknown"], stale: ["stale"],
};
const reasons = ["cpu_pressure", "memory_pressure", "disk_pressure", "peripheral_degraded", "peripheral_failed",
  "coverage_partial", "coverage_low", "sample_stale"];
export const moleAliases = Object.freeze({ 1: "Device Agent" });
const expiresAt = new WeakMap();

const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
const shape = (value, required, optional = []) => object(value) &&
  required.every(key => Object.hasOwn(value, key)) &&
  Object.keys(value).every(key => required.includes(key) || optional.includes(key));
const integer = (value, maximum) => Number.isInteger(value) && value >= 0 && value <= maximum;
const timestamp = value => typeof value === "string" &&
  /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(value) && Number.isFinite(Date.parse(value));
const optional = (value, key, validate) => !Object.hasOwn(value, key) || validate(value[key]);
const oneOf = (...options) => value => options.includes(value);
const basisPoints = value => integer(value, 10_000);
const smallCount = value => integer(value, 20);
const aliasID = value => Number.isInteger(value) && Object.hasOwn(moleAliases, value);

export function molePermissions(identity) {
  const names = Array.isArray(identity?.actions) ? identity.actions : [];
  return {
    read: names.includes("mole.read"),
    readProcesses: names.includes("mole.process.read"),
    manageProcesses: names.includes("mole.process.manage"),
  };
}

export const moleScopeSignal = (signal, session) => session.scopeSignal ? AbortSignal.any([signal, session.scopeSignal]) : signal;
export const moleExpiry = snapshot => expiresAt.get(snapshot);

const check = value => shape(value, ["class_code", "result"], ["count"]) &&
  ["printer", "scanner", "card_reader"].includes(value.class_code) &&
  ["pass", "degraded", "fail", "not_applicable", "unknown"].includes(value.result) && optional(value, "count", smallCount);

const groups = {
  resources: value => shape(value, [], ["cpu_bp", "memory_bp", "disk_bp"]) &&
    Object.keys(value).length > 0 && Object.values(value).every(basisPoints),
  power: value => shape(value, [], ["power_source", "battery_bucket", "battery_health"]) && Object.keys(value).length > 0 &&
    optional(value, "power_source", oneOf("external", "battery", "unknown")) &&
    optional(value, "battery_bucket", oneOf("0-19", "20-49", "50-79", "80-100", "not_applicable", "unknown")) &&
    optional(value, "battery_health", oneOf("normal", "degraded", "unknown")) &&
    (value.battery_bucket !== "not_applicable" || (!Object.hasOwn(value, "battery_health") && value.power_source !== "battery")),
  peripherals: value => shape(value, [], ["checks"]) && optional(value, "checks", rows => Array.isArray(rows) &&
    rows.length <= 3 && rows.every(check) && new Set(rows.map(row => row.class_code)).size === rows.length),
  desktop: value => shape(value, [], ["lock_state", "assist_state"]) && Object.keys(value).length > 0 &&
    optional(value, "lock_state", oneOf("locked", "unlocked", "unknown")) &&
    optional(value, "assist_state", oneOf("active", "inactive", "unknown")),
};

function sampleTime(value) {
  if (!dispositions.includes(value.availability)) return false;
  if (value.availability === "unknown") return value.sampled_at === null && value.received_at === null;
  return timestamp(value.sampled_at) && timestamp(value.received_at);
}

function group(value, validate) {
  return shape(value, ["availability", "sampled_at", "received_at", "values"]) && sampleTime(value) &&
    (value.availability === "available" ? validate(value.values) : shape(value.values, []));
}

function health(value) {
  if (!shape(value, ["score_version", "score", "health_grade", "freshness", "coverage_percent", "reason_codes", "observed_at"]) ||
      value.score_version !== 1 || !Object.hasOwn(grades, value.health_grade) ||
      !grades[value.health_grade].includes(value.freshness) || !integer(value.coverage_percent, 100) ||
      !Array.isArray(value.reason_codes) ||
      !value.reason_codes.every((code, index, codes) => reasons.includes(code) &&
        (index === 0 || reasons.indexOf(code) > reasons.indexOf(codes[index - 1])))) return false;
  const { score, health_grade: grade, freshness, coverage_percent: coverage, observed_at: observed } = value;
  if (observed !== null && !timestamp(observed)) return false;
  if (freshness === "fresh" && coverage !== 100 || freshness === "partial" && (coverage === 0 || coverage === 100) ||
      ["stale", "unknown"].includes(freshness) && coverage !== 0) return false;
  if (grade === "stale" || grade === "insufficient_data") return score === null;
  return integer(score, 100) && coverage >= 60 && timestamp(observed) &&
    grade === (score >= 90 ? "healthy" : score >= 70 ? "watch" : "degraded");
}

function telemetry(value, deviceID) {
  return shape(value, ["device_id", "resources", "power_peripherals", "desktop", "health"]) && value.device_id === deviceID &&
    group(value.resources, groups.resources) && shape(value.power_peripherals, ["power", "peripherals"]) &&
    group(value.power_peripherals.power, groups.power) && group(value.power_peripherals.peripherals, groups.peripherals) &&
    group(value.desktop, groups.desktop) && health(value.health);
}

function processRow(row) {
  return shape(row, ["app_alias_id", "alias", "state"], ["cpu", "rss"]) && aliasID(row.app_alias_id) &&
    row.alias === moleAliases[row.app_alias_id] && ["running", "not_running", "unknown"].includes(row.state) &&
    optional(row, "cpu", oneOf("0-24", "25-49", "50-79", "80-100")) &&
    optional(row, "rss", oneOf("0-63", "64-255", "256-1023", "1024+"));
}

function processes(value, deviceID) {
  if (!shape(value, ["device_id", "availability", "sampled_at", "received_at", "managed_count", "rows"]) ||
      value.device_id !== deviceID || !sampleTime(value) || !Array.isArray(value.rows)) return false;
  if (value.availability !== "available") return value.managed_count === null && value.rows.length === 0;
  return smallCount(value.managed_count) && value.rows.length <= 20 && value.rows.every(processRow) &&
    new Set(value.rows.map(row => row.app_alias_id)).size === value.rows.length;
}

function profileInput(mode, aliases) {
  return processModes.includes(mode) && Array.isArray(aliases) &&
    (mode === "aliases" ? aliases.length > 0 && aliases.length <= 20 && aliases.every(aliasID) &&
      new Set(aliases).size === aliases.length : aliases.length === 0);
}

function profile(value) {
  return shape(value, ["revision", "mode", "alias_ids"]) && integer(value.revision, 2_147_483_647) &&
    (value.revision > 0 || value.mode === "off") && profileInput(value.mode, value.alias_ids);
}

const notices = {
  400: "档案请求无效，请核对选择。", 401: "登录会话已失效。", 403: "当前会话无此设备的遥测权限。",
  404: "当前设备不可见或采集入口未开放。", 409: "档案已变化，请重新读取后确认。",
};

function snapshotExpiry(snapshot, serverNow) {
  const sources = snapshot.resources ? [
    [snapshot.resources, 600_000], [snapshot.power_peripherals.power, 600_000],
    [snapshot.power_peripherals.peripherals, 600_000], [snapshot.desktop, 90_000],
  ] : Array.isArray(snapshot.rows) ? [[snapshot, 180_000]] : [];
  const remaining = sources.filter(([group]) => group.sampled_at && group.availability !== "stale")
    .map(([group, ttl]) => Math.min(Date.parse(group.sampled_at), Date.parse(group.received_at)) + ttl - serverNow);
  if (remaining.length) expiresAt.set(snapshot, performance.now() + Math.max(0, Math.min(...remaining)));
}

async function moleRequest(deviceID, suffix, validate, signal, reader, body) {
  const sentAt = performance.now();
  const response = await reader(deviceEndpoint(devices, deviceID, "/mole" + suffix), {
    method: body ? "PUT" : "GET", credentials: "same-origin", mode: "same-origin", cache: "no-store",
    redirect: "error", signal, headers: { Accept: "application/json", ...(body ? { "Content-Type": "application/json" } : {}) },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  if (!response.ok) throw Object.assign(new Error(notices[response.status] || "Mole 遥测服务暂不可用。"), { status: response.status });
  if (response.status !== 200 || response.headers.get("Cache-Control") !== "no-store") throw new Error("Mole 响应无法核对。");
  const result = await response.json().catch(() => null);
  signal?.throwIfAborted();
  if (!validate(result, deviceID)) throw new Error("Mole 响应无法核对。");
  const serverDate = Date.parse(response.headers.get("Date") ?? "");
  const now = Number.isFinite(serverDate) ? serverDate + 999 + performance.now() - sentAt : Date.now();
  snapshotExpiry(result, now);
  return result;
}

export const readMoleTelemetry = (id, signal, reader = fetch) => moleRequest(id, "", telemetry, signal, reader);
export const readMoleProcesses = (id, signal, reader = fetch) => moleRequest(id, "/processes", processes, signal, reader);
export const readMoleProfile = (id, signal, reader = fetch) => moleRequest(id, "/process-profile", profile, signal, reader);

export function putMoleProfile(id, revision, mode, aliases, signal, reader = fetch) {
  if (!integer(revision, 2_147_483_647) || !profileInput(mode, aliases)) throw new Error(notices[400]);
  const selected = [...aliases].sort((a, b) => a - b);
  const matches = value => profile(value) && value.mode === mode && integer(value.revision - revision, 1) &&
    value.alias_ids.length === selected.length && selected.every((alias, index) => alias === value.alias_ids[index]);
  return moleRequest(id, "/process-profile", matches, signal, reader, { expected_revision: revision, mode, alias_ids: selected });
}
