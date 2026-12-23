import { previewPath } from "./client.mjs";
import { request } from "./management-client.mjs";

export const administrationViews = ["enrollments", "enrollment-keys", "bandwidth", "p2p"];
const ops = "/api/v1/ops";
const paths = {
  enrollments: ops + "/enrollments",
  "enrollment-keys": ops + "/enrollment-keys",
  bandwidth: ops + "/reports/bandwidth",
  p2p: ops + "/reports/p2p",
};
const filters = {
  enrollments: ["status", "device_id", "installer_key_id", "batch_label", "label_key", "label_value", "org_node_id", "q"],
  "enrollment-keys": ["batch_label", "label_key", "label_value", "include_revoked"],
  p2p: ["from", "to"],
  bandwidth: [],
};

function filterAllowed(view, key) {
  return filters[view]?.includes(key) || view === "p2p" && /^label\..+$/.test(key);
}

export function administrationLink(view, values = []) {
  const query = new URLSearchParams({ view });
  for (const [key, value] of values) {
    if (value !== "" && filterAllowed(view, key)) query.set(key, value);
  }
  return previewPath + "?" + query;
}

const stamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
export function readP2PWindow(from, to) {
  if (!from && !to) return { mode: "rolling" };
  if (!stamp.test(from) || !stamp.test(to) || !(Date.parse(from) < Date.parse(to))) return null;
  return { mode: "fixed", from, to };
}

export function readAdministrationLink(view, search) {
  const query = new URLSearchParams(search);
  if (!administrationViews.includes(view) || query.getAll("view").length !== 1 || query.get("view") !== view) return null;
  query.delete("view");
  for (const [key, value] of query) {
    if (!filterAllowed(view, key) || query.getAll(key).length !== 1 || new TextEncoder().encode(value).length > 256) return null;
  }
  if (view === "p2p") {
    const hasBounds = query.has("from") || query.has("to");
    if (hasBounds && readP2PWindow(query.get("from"), query.get("to"))?.mode !== "fixed") return null;
  }
  return query;
}

function pathWithQuery(path, query) {
  return path + (query.size ? "?" + query : "");
}

export function readAdministration(view, query, signal) {
  if (!Object.hasOwn(paths, view)) throw new Error("管理页链接无效。");
  return request(pathWithQuery(paths[view], query), signal);
}

export const enrollmentAction = (type, device) => paths.enrollments + (device ? "/" + encodeDeviceID(device) : "") + "/" + type;
export const keyPath = (id, action) => paths["enrollment-keys"] + (id ? "/" + encodeURIComponent(id) : "") + (action ? "/" + action : "");
// Go's canonical path encoding leaves ':' in legacy device identifiers.
function encodeDeviceID(id) {
  return encodeURIComponent(id).replaceAll("%3A", ":");
}

export function oneTimeReceipt(response) {
  if (response?.one_time !== true) return null;
  if (typeof response.installer_key === "string" && response.installer_key && response.key?.id) {
    return { label: "一次性装机密钥", value: response.installer_key, id: response.key.id };
  }
  return null;
}

// Clearing the receipt invalidates any asynchronous response from the old view.
export function createReceiptVault() {
  let generation = 0;
  let receipt = null;
  return {
    ticket: () => generation,
    read: () => receipt,
    clear() { receipt = null; generation++; },
    publish(ticket, candidate) {
      if (ticket !== generation || !candidate) return false;
      receipt = candidate;
      return true;
    },
  };
}
