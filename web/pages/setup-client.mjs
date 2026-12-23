import { hasGlobalAction } from "../shell/capabilities.mjs";
import { request } from "../management-client.mjs";
import { uploadArtifact } from "../shared/file-catalog-client.mjs";
import { normalizePage } from "../shared/pagination.mjs";
import { normalizeSetupCode } from "../setup-public-client.mjs";

const root = "/api/v1/ops/setup";
const platforms = ["windows", "macos", "linux", "android"];
const stages = ["pull", "verify", "install", "pending", "complete", "failed"];
const approvalModes = ["manual", "auto"];
const kitModes = ["auto", "single"];
const encoder = new TextEncoder();
const uuid = value => typeof value === "string" && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value) &&
  value !== "00000000-0000-0000-0000-000000000000";
const sha = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const nodeID = sha;
const optional = (value, predicate) => value == null || value === "" || predicate(value);
const validCount = value => Number.isSafeInteger(value) && value >= 0;
const positive = value => Number.isSafeInteger(value) && value > 0;
const date = value => typeof value === "string" && Number.isFinite(Date.parse(value)) && !value.startsWith("0001-");
const text = (value, cap) => typeof value === "string" && encoder.encode(value).length <= cap && !/\p{Cc}/u.test(value);
const named = (value, cap) => text(value, cap) && value.trim() !== "";
const range = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;

export const validSetupArtifactSignature = value => typeof value === "string" && /^[A-Za-z0-9_-]{86}$/.test(value);

export function validSetupOrganization(node) {
  return node?.kind === "organization" && node.selectable === true && nodeID(node.id) && named(node.project_id, 64) &&
    Array.isArray(node.path) && node.path.length > 0 && node.path.every(pair => named(pair?.key, 64) && named(pair?.value, 128));
}

export function setupCanAuto(identity) {
  return hasGlobalAction(identity, "setup.issue");
}

function badResult() { return new Error("装机服务响应无法核对。"); }

export function setupQuery(kind, query = {}) {
  if (!["kits", "codes", "sessions"].includes(kind)) throw new Error("装机列表类型无效。");
  const { page, pageSize } = normalizePage(query);
  const filters = query.filters ?? {};
  const params = new URLSearchParams({ page, page_size: pageSize });
  const org = query.targetId ?? filters.org_node_id;
  if (org) {
    if (!nodeID(org)) throw new Error("组织引用无效。");
    params.set("org_node_id", org);
  }
  if (filters.platform) {
    if (kind === "codes" || !platforms.includes(filters.platform)) throw new Error("终端平台无效。");
    params.set("platform", filters.platform);
  }
  if (kind === "sessions") {
    if (filters.code_id) {
      if (!uuid(filters.code_id)) throw new Error("安全码引用无效。");
      params.set("code_id", filters.code_id);
    }
    if (filters.stage) {
      if (!["active", ...stages].includes(filters.stage)) throw new Error("装机阶段无效。");
      params.set("stage", filters.stage);
    }
    if (filters.q) {
      if (!text(filters.q, 256)) throw new Error("装机搜索词无效。");
      params.set("q", filters.q.trim());
    }
  }
  return root + "/" + kind + "?" + params;
}

function isKit(row) {
  return uuid(row?.file_id) && named(row.file_name, 255) && named(row.artifact_version, 128) &&
    range(row.file_size, 1, 100 * 1024 * 1024) && sha(row.sha256) && platforms.includes(row.platform) &&
    row.purpose === "installer_bundle" && row.purpose_source === "explicit" && row.setup_only === true;
}

function isCode(row) {
  return uuid(row?.code_id) && nodeID(row.org_node_id) && named(row.organization, 1024) && date(row.expires_at) &&
    range(row.max_uses, 1, 100) && range(row.used, 0, row.max_uses) && positive(row.version) &&
    kitModes.includes(row.kit_mode) && approvalModes.includes(row.approval_mode) && optional(row.revoked_at, date) &&
    !Object.hasOwn(row, "code");
}

function isSession(row) {
  return uuid(row?.install_session_id) && uuid(row.code_id) && nodeID(row.org_node_id) && named(row.organization, 1024) &&
    platforms.includes(row.platform) && stages.includes(row.stage) && positive(row.version) && date(row.updated_at) &&
    optional(row.device_id, value => named(value, 100)) && optional(row.device_name, value => named(value, 255)) &&
    optional(row.approved_at, date) && optional(row.first_heartbeat_at, date) &&
    (row.kit == null || named(row.kit?.name, 255) && named(row.kit.version, 128) &&
      range(row.kit.size, 1, 100 * 1024 * 1024) && sha(row.kit.sha256)) &&
    (row.requires_short_code == null || typeof row.requires_short_code === "boolean") &&
    (row.stage !== "complete" || date(row.approved_at) && date(row.first_heartbeat_at) &&
      Date.parse(row.first_heartbeat_at) >= Date.parse(row.approved_at));
}

async function readPage(kind, query, signal, read) {
  const { pageSize } = normalizePage(query);
  const { result, canWrite } = await read(setupQuery(kind, query), signal);
  const validator = { kits: isKit, codes: isCode, sessions: isSession }[kind];
  const key = { kits: "file_id", codes: "code_id", sessions: "install_session_id" }[kind];
  if (!Array.isArray(result.items) || !validCount(result.total) || result.items.length > Math.min(result.total, pageSize) ||
      !result.items.every(validator) || new Set(result.items.map(row => row[key])).size !== result.items.length) throw badResult();
  const counts = result.counts && typeof result.counts === "object" && !Array.isArray(result.counts) &&
    Object.values(result.counts).every(validCount) ? result.counts : undefined;
  return { items: result.items, total: result.total, canWrite: canWrite === true, counts };
}

export const loadSetupCodePage = (query, signal, read = request) => readPage("codes", query, signal, read);
export const loadSetupSessionPage = (query, signal, read = request) => readPage("sessions", query, signal, read);
export const loadSetupKits = (query, signal, read = request) => readPage("kits", query, signal, read);

export async function readSetupSession(id, signal, read = request) {
  if (!uuid(id)) throw new Error("会话引用无效。");
  const { result } = await read(root + "/sessions/" + id, signal);
  if (!isSession(result.session) || result.session.install_session_id !== id ||
      !Array.isArray(result.events) || result.events.length > 500 ||
      !result.events.every(event => (positive(event?.event_id) || uuid(event?.event_id)) &&
        named(event.event_type, 64) && date(event.occurred_at) &&
        optional(event.stage_before, value => stages.includes(value)) && optional(event.stage_after, value => stages.includes(value)) &&
        optional(event.detail_code, value => text(value, 128)))) throw badResult();
  return result;
}

export function setupIssuePayload({ target, mode, file, approval, ttl, quota, identity }) {
  if (!validSetupOrganization(target) || !kitModes.includes(mode) || !approvalModes.includes(approval) ||
      approval === "auto" && !setupCanAuto(identity) || !range(ttl, 1, 60) || !range(quota, 1, 100) ||
      mode === "single" && !isKit(file)) return null;
  return { org_node_id: target.id, kit_mode: mode, approval_mode: approval, ttl_minutes: ttl, max_uses: quota,
    ...(mode === "single" && { file_id: file.file_id }) };
}

export async function issueSetupCode(payload, signal, send = request) {
  const { result } = await send(root + "/codes", signal, payload, "POST");
  const code = normalizeSetupCode(result.code);
  if (!code || !uuid(result.code_id) || !date(result.expires_at)) throw badResult();
  return { code: code.slice(0, 3) + "-" + code.slice(3), id: result.code_id, expiresAt: result.expires_at };
}

export async function revokeSetupCode(row, signal, send = request) {
  if (!isCode(row) || row.revoked_at) throw new Error("安全码引用无效。");
  const { result } = await send(root + "/codes/" + row.code_id + "/revoke", signal, { expected_version: row.version }, "POST");
  if (result.revoked !== true) throw badResult();
}

export function setupApprovalPayload(rows, reason, shortCodes, override) {
  if (!Array.isArray(rows) || rows.length < 1 || rows.length > 100 || !named(reason, 250) ||
      override && (rows.length !== 1 || !validSetupOrganization(override)) ||
      new Set(rows.map(row => row?.install_session_id)).size !== rows.length ||
      !rows.every(row => isSession(row) && row.stage === "pending" && !date(row.approved_at) &&
        (!row.requires_short_code || named(shortCodes?.[row.install_session_id], 64)))) return null;
  return { items: rows.map(row => ({ install_session_id: row.install_session_id, expected_version: row.version,
    ...(row.requires_short_code && { device_short_code: shortCodes[row.install_session_id] }) })), reason,
    ...(override && { override_org_node_id: override.id }) };
}

export async function approveSetupSessions(body, signal, send = request) {
  const { result } = await send(root + "/sessions/approve", signal, body, "POST");
  if (result.approved !== body.items.length) throw badResult();
  return result.approved;
}

export async function uploadSetupKit(details, target, signal, send = request) {
  if (!validSetupOrganization(target)) throw new Error("请选择可用设备组织。");
  if (!validSetupArtifactSignature(details.artifactSignature)) throw new Error("请输入批准的装机套件签名。");
  return uploadArtifact(details, signal, async (_, requestSignal, form) => {
    form.set("org_node_id", target.id);
    form.set("project_id", target.project_id);
    form.set("org_path", JSON.stringify(target.path.map(({ key, value }) => ({ key, value }))));
    form.set("artifact_signature", details.artifactSignature);
    const response = await send(root + "/kits", requestSignal, form, "POST");
    if (!isKit(response.result)) throw Object.assign(badResult(), { uncertain: true });
    return response;
  });
}
