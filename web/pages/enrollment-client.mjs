import { hasAction } from "../shell/capabilities.mjs";
import { enrollmentAction, keyPath, oneTimeReceipt } from "../administration-client.mjs";
import { request } from "../management-client.mjs";

export const enrollmentStatuses = {
  pending: "待审批", active: "已生效", rejected: "已拒绝", revoked: "已吊销",
};
export const enrollmentFilterKeys = ["q", "org_node_id", "status", "device_id", "installer_key_id", "batch_label", "label_key", "label_value"];
export const credentialFilterKeys = ["batch_label", "label_key", "label_value", "include_revoked"];
export const credentialReadLimit = 500;
export const receiptLifetimeMs = 120_000;

const enrollmentsPath = "/api/v1/ops/enrollments";
const encoder = new TextEncoder();
const text = value => typeof value === "string" && value.trim() === value && value !== "";
const boundedText = (value, max) => text(value) && encoder.encode(value).length <= max && !value.includes("\0");
const integer = value => Number.isSafeInteger(value) && value >= 0;

export function enrollmentPermissions(identity, canWrite) {
  const manage = canWrite === true && hasAction(identity, "enrollment.manage");
  return { approve: canWrite === true && hasAction(identity, "enrollment.approve"), decide: manage, manageKeys: manage };
}

export function enrollmentFilters(params, keys) {
  return Object.fromEntries(keys.flatMap(key => typeof params[key] === "string" && params[key] !== "" ? [[key, params[key]]] : []));
}

export async function readEnrollmentPage({ page, pageSize, filters }, signal) {
  const query = new URLSearchParams({ ...enrollmentFilters(filters, enrollmentFilterKeys), page, page_size: pageSize });
  const { result, canWrite } = await request(enrollmentsPath + "?" + query, signal);
  if (!Array.isArray(result.enrollments) || !integer(result.total) || result.page !== page || result.page_size !== pageSize ||
      typeof result.require_short_code !== "boolean" || !Object.keys(enrollmentStatuses).every(status => integer(result.counts?.[status]))) {
    throw new Error("注册审批列表响应无法验证。");
  }
  return { items: result.enrollments, total: result.total, counts: result.counts, requireShortCode: result.require_short_code, canWrite };
}

export async function readCredentialCatalog({ filters }, signal) {
  const query = new URLSearchParams({ ...enrollmentFilters(filters, credentialFilterKeys), limit: credentialReadLimit });
  const { result, canWrite } = await request(keyPath() + "?" + query, signal);
  if (!Array.isArray(result.installer_keys) || result.total !== result.installer_keys.length) throw new Error("装机密钥列表响应无法验证。");
  return { items: result.installer_keys, total: result.total, canWrite };
}

export function validOrganizationOverride(node) {
  return node?.selectable === true && node.kind !== "project" && boundedText(node.project_id, 64) &&
    Array.isArray(node.dimensions) && Array.isArray(node.path) && node.path.length > 0 && node.path.length <= 64 &&
    node.path.length === node.dimensions.length && new Set(node.dimensions).size === node.dimensions.length &&
    node.path.every((pair, index) => pair?.key === node.dimensions[index] && boundedText(pair.key, 64) && boundedText(pair.value, 128));
}

export function enrollmentApprovalPayload(ids, { shortCode = "", requireShortCode = false, organization } = {}) {
  if (!Array.isArray(ids) || ids.length === 0 || new Set(ids).size !== ids.length || !ids.every(id => boundedText(id, 256))) return null;
  if (requireShortCode && (ids.length !== 1 || !boundedText(shortCode, 64))) return null;
  if (organization != null && (ids.length !== 1 || !validOrganizationOverride(organization))) return null;
  return {
    device_ids: ids,
    ...(requireShortCode && { short_code: shortCode }),
    ...(organization && { override_project_id: organization.project_id,
      override_labels: organization.path.map(({ key, value }) => ({ key, value })) }),
  };
}

export function enrollmentOrganization(row) {
  const path = row.target_org?.path;
  if (Array.isArray(path) && path.length && path.every(pair => text(pair?.key) && text(pair.value))) {
    return { label: path.map(pair => pair.value).join(" / "), complete: true };
  }
  if (text(row.LabelKey) && text(row.LabelValue)) return { label: `${row.LabelKey}=${row.LabelValue}`, complete: false };
  return { label: "未登记", complete: false };
}

export function writeEnrollment(action, ids, body, signal) {
  return request(enrollmentAction(action, action === "revoke" ? ids[0] : undefined), signal, body);
}

export function writeCredential(action, id, body, signal) {
  return request(keyPath(id, action === "create" ? undefined : action), signal, body);
}

export async function readCredentialEvents({ targetId }, signal) {
  const { result } = await request(keyPath(targetId, "events"), signal);
  const items = result.events === null ? [] : result.events;
  if (!Array.isArray(items) || result.total !== items.length) throw new Error("装机密钥审计响应无法验证。");
  return { items, total: items.length };
}

export function renderInstallerKeyReceipt(view, receipt, platform = "linux") {
  if (view === "raw") return receipt.value;
  if (view === "config") return JSON.stringify({
    server_host: "enrollment.example.invalid", server_port: 9090,
    installer_key_id: receipt.id, installer_key: receipt.value,
    enrollment_token_file: "./enrollment-token.json", enrollment_status_file: "./enrollment-status.json",
  }, null, 2);
  if (view === "headless") return platform === "windows"
    ? "& '.\\device-agent.exe' -c '.\\config.json'"
    : "./device-agent -c './config.json'";
  return "";
}

export function installerKeyReceipt(result, { oldId, now = Date.now() } = {}) {
  const receipt = oneTimeReceipt(result);
  if (!receipt || typeof receipt.id !== "string" || !/^[a-f0-9]{64}$/.test(receipt.value) ||
      !/^[A-Za-z0-9._-]{1,128}$/.test(receipt.id) || receipt.id === "." || receipt.id === ".." ||
      oldId !== undefined && (result.rotated !== true || result.old_id !== oldId || receipt.id === oldId)) return null;
  return { ...receipt, expiresAt: now + receiptLifetimeMs };
}

export function installerKeyReceiptSeconds(receipt, now = Date.now()) {
  return receipt && Number.isFinite(receipt.expiresAt) ? Math.max(0, Math.ceil((receipt.expiresAt - now) / 1000)) : 0;
}
