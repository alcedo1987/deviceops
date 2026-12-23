import schema from "../../contracts/step2_result_schema.json" with { type: "json" };

const utf8 = new TextEncoder();
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const iso = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/;
const record = value => value != null && Object.getPrototypeOf(value) === Object.prototype;
const count = value => Number.isSafeInteger(value) && value >= 0;
const equal = (first, second) => first.length === second.length && first.every((value, index) => value === second[index]);
const exact = (value, keys) => record(value) && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const names = {
  "delivery.device_outcomes": { title: "发布结果", component: "DeliveryOutcomesCard" },
  "telemetry.device_health": { title: "设备健康快照", component: "DeviceHealthCard" },
  "telemetry.fault_events": { title: "故障事件", component: "FaultEventsCard" },
};

export function reportingDataset(id) {
  return typeof id === "string" && Object.hasOwn(names, id) ? names[id] : null;
}

export function reportingField(field) {
  return Object.hasOwn(schema.fields, field) ? schema.fields[field] : null;
}

function text(value, limit) {
  return typeof value === "string" && value.length <= limit && utf8.encode(value).length <= limit &&
    !/[\p{Cc}\p{Cf}\u2028\u2029\ud800-\udfff]/u.test(value);
}

function instant(value) {
  if (typeof value !== "string") return null;
  const parts = iso.exec(value);
  if (!parts || value.startsWith("0000")) return null;
  const wallTime = new Date(parts[1] + "Z");
  if (!Number.isFinite(wallTime.getTime()) || wallTime.toISOString().slice(0, 19) !== parts[1]) return null;
  const milliseconds = Date.parse(parts[1] + parts[3]);
  if (!Number.isFinite(milliseconds)) return null;
  return BigInt(milliseconds) * 1_000_000n + BigInt((parts[2] ?? "").padEnd(9, "0"));
}

function validField(value, field, filter = false) {
  const type = reportingField(field);
  if (value == null) return value === null && type.nullable === true && !filter;
  switch (type.kind) {
    case "uuid": return typeof value === "string" && uuid.test(value);
    case "id": return text(value, (filter ? type.filter_max_bytes : null) ?? type.max_bytes ?? 100) && value.length > 0 && value.trim() === value;
    case "text": return text(value, (filter ? type.filter_max_bytes : null) ?? type.max_bytes ?? 512) && (!filter || value.length > 0 && value.trim() === value);
    case "time": return instant(value) !== null;
    case "enum": return type.values.includes(value);
    case "boolean": return filter ? value === "true" || value === "false" : typeof value === "boolean";
    case "integer": return Number.isSafeInteger(value);
    case "count": return count(value);
    case "number": return Number.isFinite(value) && value >= (type.min ?? -Infinity) && value <= (type.max ?? Infinity);
    default: return false;
  }
}

function validFilters(filters, dataset) {
  if (!Array.isArray(filters) || filters.length > 8) return false;
  const seen = new Set();
  const times = new Map();
  for (const filter of filters) {
    if (!exact(filter, ["field", "op", "value"]) || typeof filter.value !== "string" ||
        !Object.hasOwn(dataset.filters, filter.field) || !dataset.filters[filter.field].includes(filter.op) ||
        !validField(filter.value, filter.field, true)) return false;
    const key = filter.op === "gte" || filter.op === "lt" ? filter.field + ":" + filter.op : filter.field;
    if (seen.has(key)) return false;
    seen.add(key);
    if (filter.op === "gte" || filter.op === "lt") {
      if (!times.has(filter.field)) times.set(filter.field, {});
      times.get(filter.field)[filter.op] = instant(filter.value);
    }
  }
  if (seen.has("outcome") && seen.has("outcome_status")) return false;
  return Array.from(times.entries()).every(([field, {gte, lt}]) =>
    gte != null && lt != null && lt > gte && (field !== "occurred_at" || lt - gte <= 30n * 86_400_000_000_000n));
}

function distinctSubset(items, allowed) {
  return Array.isArray(items) && items.every(item => allowed.includes(item)) && new Set(items).size === items.length;
}

export function projectReportingPlan(value) {
  if (!record(value) || !reportingDataset(value.dataset_id)) return null;
  const dataset = schema.datasets[value.dataset_id];
  const action = value.action;
  const groups = value.group_by ?? [];
  if (value.dataset_version !== dataset.version || value.remote_selection != null && value.remote_selection !== false ||
      !["aggregate", "list", "lookup"].includes(action) || action === "aggregate" && !dataset.groups?.length ||
      action !== "aggregate" && !dataset[action] || !validFilters(value.filters, dataset) ||
      !distinctSubset(value.metrics, dataset.metrics) || !value.metrics.length || !distinctSubset(groups, dataset.groups ?? []) ||
      groups.length > 2 || action !== "aggregate" && groups.length > 0 || !Number.isInteger(value.limit) ||
      value.limit < 1 || value.limit > schema.max_list_rows || action === "lookup" && value.filters.length !== 1) return null;
  return {dataset_id: value.dataset_id, dataset_version: value.dataset_version, action,
    filters: value.filters.map(filter => ({...filter})), group_by: groups.slice(), metrics: value.metrics.slice(), limit: value.limit};
}

function validRows(rows, columns, key) {
  const seen = new Set();
  return rows.every(row => {
    if (!exact(row, columns) || !columns.every(field => validField(row[field], field))) return false;
    const identity = JSON.stringify(key.map(field => row[field]));
    if (seen.has(identity)) return false;
    seen.add(identity);
    return true;
  });
}

function validAggregate(result, plan) {
  if (result.has_more || !plan.group_by.length && result.rows.length !== 0 || result.rows.length > schema.max_group_rows) return false;
  if (!plan.group_by.length) return true;
  if (result.rows.some(row => plan.metrics.some(metric => row[metric] <= 0 || row[metric] > result.totals[metric]))) return false;
  return plan.metrics.every(metric => {
    const total = result.totals[metric];
    const sum = result.rows.reduce((sum, row) => sum + BigInt(row[metric]), 0n);
    return plan.dataset_id === "delivery.device_outcomes" && metric === "device_count"
      ? sum >= BigInt(total) && result.rows.every(row => row[metric] <= total)
      : sum === BigInt(total);
  });
}

export function projectReportingResult(result, plan, turnID) {
  if (!exact(result, ["query_id", "dataset_id", "dataset_version", "metric_version", "result_status", "observed_at",
    "filters", "totals", "columns", "rows", "has_more"]) || result.query_id !== turnID ||
    result.dataset_id !== plan.dataset_id || result.dataset_version !== plan.dataset_version || result.metric_version !== 1 ||
    result.result_status !== "READY" || instant(result.observed_at) === null || typeof result.has_more !== "boolean" ||
    !Array.isArray(result.columns) || !Array.isArray(result.rows) || !record(result.totals) ||
    !validFilters(result.filters, schema.datasets[plan.dataset_id]) ||
    result.filters.length !== plan.filters.length || !result.filters.every((f, i) =>
      f.field === plan.filters[i].field && f.op === plan.filters[i].op && f.value === plan.filters[i].value) ||
    utf8.encode(JSON.stringify(result)).length > schema.max_result_bytes) return null;

  const dataset = schema.datasets[plan.dataset_id];
  const aggregate = plan.action === "aggregate";
  const totals = aggregate ? plan.metrics : dataset.metrics;
  if (!exact(result.totals, totals) || !totals.every(metric => count(result.totals[metric]))) return null;

  const total = result.totals[dataset.row_total];
  const columns = aggregate ? [...plan.group_by, ...plan.metrics] :
    plan.action === "lookup" && total > 1 ? dataset.ambiguous_lookup : dataset[plan.action];
  if (result.columns.length !== columns.length || !result.columns.every((column, i) => {
    const field = columns[i];
    const descriptor = reportingField(field);
    return exact(column, descriptor.unit ? ["field", "label", "unit"] : ["field", "label"]) &&
      column.field === field && column.label === descriptor.label && (column.unit ?? "") === (descriptor.unit ?? "");
  }) || !validRows(result.rows, columns, aggregate ? plan.group_by : dataset.row_key)) return null;
  if (Object.hasOwn(result.totals, "outcome_count") && Object.hasOwn(result.totals, "device_count") &&
      (result.totals.device_count > result.totals.outcome_count || result.rows.some(row => row.device_count > row.outcome_count))) return null;
  if (aggregate ? !validAggregate(result, plan) : result.rows.length > plan.limit || result.rows.length > total ||
    result.has_more !== (result.rows.length < total)) return null;
  return result;
}

export function healthFreshness(result) {
  const sample = result.rows[0]?.telemetry_received_at;
  if (sample == null) return "暂无遥测样本";
  return Date.parse(result.observed_at) - Date.parse(sample) > 10 * 60_000 ? "遥测样本已陈旧" : "最新遥测样本";
}

