import { request } from "../management-client.mjs";
import { loadOrganizationDevices } from "../shared/organization-client.mjs";
import { consoleHref } from "../shell/route.mjs";

export const logWindow = 200;
export const logTypes = { hardware: "硬件故障", software: "软件故障", network: "网络故障", medicine_stock: "库存告警" };
export const alertSeverities = ["high", "critical"];
const catalogPath = "/api/v1/ops/catalog/";
const alertFragment = "#alert/";

export const alertTitle = row => row.message || (Object.hasOwn(logTypes, row.type) ? logTypes[row.type] : row.type) || "设备告警";

export function alertHref(id, params = {}) {
  return consoleHref("alerts", "alerts", params, alertFragment + encodeURIComponent(id));
}

export function selectedAlertID(hash) {
  if (!hash?.startsWith(alertFragment)) return "";
  try { return decodeURIComponent(hash.slice(alertFragment.length)); }
  catch { return ""; }
}

export async function readAlertLogWindow({ tab, filters }, signal, read = request, readDevices = loadOrganizationDevices) {
  const { days, severity, type, deviceID, organizationID } = filters;
  const alerts = tab === "alerts";
  const readRows = async level => {
    const query = new URLSearchParams({ limit: logWindow });
    if (deviceID) query.set("device_id", deviceID);
    if (level) query.set("severity", level);
    if (!alerts) {
      query.set("days", days);
      if (type) query.set("type", type);
    }
    const { result } = await read(catalogPath + tab + "?" + query, signal);
    const rows = result[tab];
    if (!Array.isArray(rows) || rows.length > logWindow || rows.length !== result.total ||
        !rows.every(row => (typeof row?.id === "string" && row.id || Number.isSafeInteger(row?.id)) &&
          typeof row.device_id === "string" && Number.isFinite(Date.parse(row.timestamp)))) {
      throw new Error("日志响应无法核对。");
    }
    return rows;
  };
  const windows = await Promise.all((alerts && !severity ? alertSeverities : [severity]).map(readRows));
  let items = windows.flat();
  let capped = windows.some(rows => rows.length === logWindow);
  if (alerts) {
    const cutoff = Date.now() - days * 86_400_000;
    items = items.filter(row => Date.parse(row.timestamp) >= cutoff && (!type || row.type === type));
  }
  if (organizationID && items.length) {
    const matchingDeviceIDs = new Set();
    const candidates = new Set(items.map(row => row.device_id));
    const pageSize = 50;
    const maxPages = 20;
    for (let page = 1; page <= maxPages; page++) {
      const scope = await readDevices({ orgNodeId: organizationID, page, pageSize }, signal);
      for (const device of scope.items) if (candidates.has(device.id)) matchingDeviceIDs.add(device.id);
      if (page * pageSize >= scope.total || matchingDeviceIDs.size === candidates.size) break;
      if (page === maxPages) capped = true;
    }
    items = items.filter(row => matchingDeviceIDs.has(row.device_id));
  }
  items.sort((first, second) => Date.parse(second.timestamp) - Date.parse(first.timestamp) ||
    String(second.id).localeCompare(String(first.id), "en", { numeric: true }));
  return { items, total: items.length, capped };
}

export function filterAlertLogRows(rows, status, keyword) {
  const term = keyword.trim().toLocaleLowerCase();
  return rows.filter(row => (!status || row.resolved === (status === "resolved")) && (!term ||
    [row.device_id, row.message, row.type, Object.hasOwn(logTypes, row.type) ? logTypes[row.type] : ""]
      .some(value => typeof value === "string" && value.toLocaleLowerCase().includes(term))));
}
