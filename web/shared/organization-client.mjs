import { request } from "../management-client.mjs";
import { normalizePage } from "./pagination.mjs";

const treePath = "/api/v1/ops/catalog/organization-tree";
const devicePath = "/api/v1/ops/devices";
const nodeID = id => typeof id === "string" && /^[a-f0-9]{64}$/.test(id);
const hasText = value => typeof value === "string" && value.trim() !== "";
const isPath = path => Array.isArray(path) && path.every(pair => hasText(pair?.key) && hasText(pair?.value));
const textOrAbsent = value => value == null || typeof value === "string";
export const DEVICE_STATUSES = Object.freeze(["online", "offline", "error", "maintenance"]);
export const DEVICE_PLATFORMS = Object.freeze({ windows: "Windows", android: "Android", linux: "Linux", macos: "macOS" });

export function normalizeDevicePlatform(value) {
  const platform = typeof value === "string" ? value.trim().toLowerCase() : "";
  switch (platform) {
    case "win": return "windows";
    case "and": return "android";
    case "mac":
    case "darwin": return "macos";
    default: return Object.hasOwn(DEVICE_PLATFORMS, platform) ? platform : "";
  }
}

export function devicePlatformLabel(value) {
  return DEVICE_PLATFORMS[normalizeDevicePlatform(value)] ?? "未上报";
}

export function normalizeDeviceLabelFilter(label) {
  const { key, value } = label ?? {};
  if (typeof key !== "string" || typeof value !== "string" ||
      [key, value].some(part => /[\p{Cc}\p{Cs}]/u.test(part))) return null;
  const normalized = { key: key.trim(), value: value.trim() };
  const encoder = new TextEncoder();
  if (!normalized.key || !normalized.value || encoder.encode(normalized.key).length > 128 ||
      encoder.encode(normalized.value).length > 256) return null;
  return normalized;
}

function queryPage(query) {
  const { page, pageSize } = normalizePage(query);
  return new URLSearchParams({ page: String(page), page_size: String(pageSize) });
}

function searchText(value) {
  const search = typeof value === "string" ? value.trim() : "";
  if (new TextEncoder().encode(search).length > 256 || /\p{Cc}/u.test(search)) {
    throw new Error("搜索词最多 256 字节，且不能含控制字符。");
  }
  return search;
}

export function organizationTreeURL({ projectId, parentId, query, ...pagination } = {}) {
  const params = queryPage(pagination);
  if (projectId) {
    if (!hasText(projectId) || [...projectId].length > 64 || searchText(projectId) !== projectId) throw new Error("组织项目无效。");
    params.set("project_id", projectId);
  }
  if (parentId) {
    if (!nodeID(parentId)) throw new Error("上级组织无效。");
    params.set("parent_id", parentId);
  }
  const search = searchText(query);
  if (search) params.set("q", search);
  return treePath + "?" + params;
}

export function devicePageURL({ orgNodeId, platform, status, keyword, label, nameEq, nameContains, deviceIdEq, projectId, knownRemotePlatforms, ...pagination } = {}) {
  const params = queryPage(pagination);
  if (orgNodeId) {
    if (!nodeID(orgNodeId)) throw new Error("设备组织无效。");
    params.set("org_node_id", orgNodeId);
  }
  if (platform) {
    const normalized = platform === "unknown" ? platform : normalizeDevicePlatform(platform);
    if (!normalized) throw new Error("设备平台无效。");
    params.set("platform", normalized);
  }
  if (status) {
    if (!DEVICE_STATUSES.includes(status)) throw new Error("设备状态无效。");
    params.set("status", status);
  }
  if (knownRemotePlatforms === true) params.set("remote_platforms", "1");
  const search = searchText(keyword);
  if (search) params.set("keyword", search);
  for (const [key, value] of Object.entries({ name_eq: nameEq, name_contains: nameContains, device_id_eq: deviceIdEq, project_id: projectId })) {
    if (value == null || value === "") continue;
    if (!hasText(value) || /\p{Cc}/u.test(value) || new TextEncoder().encode(value).length > 256) throw new Error("设备筛选无效。");
    if (key === "project_id" && [...value].length > 64) throw new Error("设备项目无效。");
    params.set(key, value);
  }
  if (label !== undefined) {
    const condition = normalizeDeviceLabelFilter(label);
    if (!condition) throw new Error("标签条件无效。");
    params.set("label." + condition.key, condition.value);
  }
  return devicePath + "?" + params;
}

function isNode(node) {
  return nodeID(node?.id) && (node.parent_id === null || nodeID(node.parent_id)) &&
    hasText(node.project_id) && typeof node.name === "string" &&
    ["project", "organization"].includes(node.kind) && Array.isArray(node.dimensions) &&
    node.dimensions.every(hasText) && isPath(node.path) && Number.isSafeInteger(node.device_count) &&
    node.device_count >= 0 && typeof node.has_children === "boolean" && typeof node.selectable === "boolean";
}

function readPage(result, key, query, validateItem) {
  const { page, pageSize } = normalizePage(query);
  if (result.page !== page || result.page_size !== pageSize || !Number.isSafeInteger(result.total) ||
      result.total < 0 || !Array.isArray(result[key]) || result[key].length > Math.min(pageSize, result.total) ||
      !result[key].every(validateItem) || new Set(result[key].map(item => item.id)).size !== result[key].length) {
    throw new Error("分页响应无法核对。");
  }
  return { items: result[key], total: result.total, page, pageSize };
}

export async function loadOrganizationNodes(query, signal, read = request) {
  const { result } = await read(organizationTreeURL(query), signal);
  const projection = readPage(result, "nodes", query, isNode);
  if (!Array.isArray(result.ancestors) || !result.ancestors.every(isNode)) throw new Error("组织路径无法核对。");
  return { ...projection, ancestors: result.ancestors };
}

export async function loadOrganizationDevices(query, signal, read = request) {
  const { result } = await read(devicePageURL(query), signal);
  const page = readPage(result, "devices", query, device => hasText(device?.id) &&
    isPath(device.organization_path) && textOrAbsent(device.name) && textOrAbsent(device.status) && textOrAbsent(device.platform));
  return { ...page, items: page.items.map(device => ({ ...device, platform: normalizeDevicePlatform(device.platform) })) };
}

export function searchOrganizationForest(nodes, ancestors) {
  const entries = new Map(ancestors.map(node => [node.id, { node, children: [] }]));
  for (const node of nodes) entries.set(node.id, { node, children: [] });
  const roots = [];
  for (const entry of entries.values()) {
    const parent = entries.get(entry.node.parent_id);
    if (parent && parent.node.project_id === entry.node.project_id &&
        parent.node.path.length < entry.node.path.length) {
      parent.children.push(entry);
    } else {
      roots.push(entry);
    }
  }
  return roots;
}

export function canSelectOrganizationNode(node, { allowProjectRoot = true, selectable, purpose } = {}) {
  return node.selectable === true && (allowProjectRoot || node.kind !== "project") &&
    (!selectable || selectable(node, purpose) === true);
}

export function deviceOrganizationText(device) {
  if (device.organization_path.length) return device.organization_path.map(pair => pair.value).join(" / ");
  if (device.organization_candidates?.length) return "多条可见组织路径";
  return device.organization_project_id ? "当前项目未归组" : "未上报";
}

export function deviceOrganizationCandidates(device) {
  if (device.organization_path.length || !Array.isArray(device.organization_candidates)) return undefined;
  const paths = device.organization_candidates.filter(candidate => hasText(candidate?.project_id) && isPath(candidate.path));
  if (!paths.length) return undefined;
  return paths.map(candidate => candidate.project_id + " · " +
    (candidate.path.map(pair => pair.value).join(" / ") || "当前项目未归组")).join("\n");
}

export function deviceOrganizationBreadcrumbs(device, projectNames) {
  const candidates = device.organization_project_id || device.organization_path.length ?
    [{ project_id: device.organization_project_id, path: device.organization_path }] : device.organization_candidates;
  const paths = (Array.isArray(candidates) ? candidates : []).filter(candidate => isPath(candidate?.path));
  if (!paths.length) return ["未上报"];
  const grouped = paths.filter(candidate => candidate.path.length > 0);

  return (grouped.length ? grouped : paths).map(({ project_id, path }) => {
    const projectName = projectNames && Object.hasOwn(projectNames, project_id) ? projectNames[project_id] : undefined;
    const labels = path.length ? path.map(pair => pair.value) : ["当前项目未归组"];
    if (hasText(projectName)) labels.unshift(projectName);
    return labels.join(" / ");
  });
}
