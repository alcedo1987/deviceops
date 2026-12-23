import { buddyNavigation, buddyOrganizationLabel } from "../../shell/buddy-query.mjs";

const platforms = {
  windows: "Windows", android: "Android", linux: "Linux", macos: "macOS", unknown: "未上报或其他",
};
const statuses = { online: "在线", offline: "离线", error: "故障", maintenance: "维护中" };
const fieldLabels = { platform: "系统平台", status: "设备状态", device_id: "设备 ID", name: "设备名称", project_id: "项目", org_node_id: "组织" };

export function deviceQueryValue(field, value) {
  return (field === "platform" ? platforms : field === "status" ? statuses : null)?.[value] ?? value;
}

export function deviceQueryConditions(result, display) {
  const filters = result.filters;
  const origins = new Map((display?.conditions ?? []).map(item => [item.field, item.origin]));
  const organization = display?.organization;
  return filters.flatMap(filter => {
    const { field, op, value } = filter;
    const origin = origins.get(field) ?? (field === "org_node_id" ? origins.get("project_id") : null);
    if (field === "project_id" && filters.some(item => item.field === "org_node_id")) return [];
    const label = field === "org_node_id" || field === "project_id" ?
      buddyOrganizationLabel(organization ?? {}) || value : deviceQueryValue(field, value);
    return [{ field, title: op === "contains" && field === "name" ? "设备名称包含" : fieldLabels[field],
      value: label, origin: origin === "inherited" ? "继承自上一轮" : origin === "replaced" ? "替换" : "" }];
  });
}

export function deviceGroupRows(result) {
  const fields = result.columns.map(column => column.field).filter(field => field === "platform" || field === "status");
  const available = [...result.rows];
  if (fields.length === 1 && fields[0] === "platform") {
    const observed = new Set(available.map(row => row.platform));
    const fixed = result.filters.find(filter => filter.field === "platform")?.value;
    for (const platform of fixed ? [fixed] : Object.keys(platforms)) {
      if (!observed.has(platform)) available.push({ platform, device_count: 0 });
    }
  }
  const rows = available.sort((a, b) => b.device_count - a.device_count);
  return { fields, rows };
}

export function deviceUnknownPlatformNote(result) {
  if (!result.columns.some(column => column.field === "platform")) return null;
  const unknown = result.rows.reduce((sum, row) => sum + (row.platform === "unknown" ? row.device_count : 0), 0);
  if (unknown <= 0) return null;

  const definition = "“未上报或其他”包含未填写或未归类到 Windows、Android、Linux、macOS 的平台值。";
  const platform = result.filters.find(filter => filter.field === "platform")?.value;
  if (platform === "unknown") {
    return `本次按“未上报或其他”筛选。${definition}`;
  }
  const allUnknown = !platform && !result.has_more && unknown === result.totals.device_count &&
    result.rows.every(row => row.platform === "unknown" || Object.hasOwn(platforms, row.platform) && row.device_count === 0);
  return allUnknown ? `本次范围内的设备均归入“未上报或其他”。${definition}` : definition;
}

export function deviceGroupHref(filters, fields, row) {
  const group = fields.filter(key => key === "platform" ? Object.hasOwn(platforms, row[key]) :
    key === "status" && Object.hasOwn(statuses, row[key]));
  if (group.length !== fields.length) return null;
  return buddyNavigation("devices", [
    ...filters.filter(filter => !group.includes(filter.field)),
    ...group.map(field => ({ field, op: "eq", value: row[field] })),
  ]);
}

export function deviceUnknownPlatformHref(result, query, fields = ["platform"], row = {platform: "unknown"}) {
  const { filters } = result;
  const planned = query?.filters;
  if (!Array.isArray(filters) || !Array.isArray(planned) || filters.length !== planned.length ||
      !fields.includes("platform") || row.platform !== "unknown") return null;

  const seen = new Set();
  for (const filter of filters) {
    if (!filter) return null;
    const { field, op, value } = filter;
    if (!Object.hasOwn(fieldLabels, field) || seen.has(field) ||
        (op !== "eq" && (field !== "name" || op !== "contains")) ||
        typeof value !== "string" || !value || value.trim() !== value ||
        /[\p{Cc}\p{Cf}]/u.test(value) || new TextEncoder().encode(value).length > 256 ||
        (fields.includes(field) && value !== row[field]) ||
        !planned.some(item => item?.field === field && item.op === op && item.value === value)) return null;
    seen.add(field);
  }
  if (seen.has("org_node_id") && !seen.has("project_id")) return null;
  return deviceGroupHref(filters, fields, row);
}
