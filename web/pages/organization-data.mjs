import { request } from "../management-client.mjs";
import { loadOrganizationDevices } from "../shared/organization-client.mjs";
import { hasAction, hasGlobalAction } from "../shell/capabilities.mjs";

const catalog = "/api/v1/ops/catalog/";
const deviceLabelBatch = "/api/v1/ops/grouping/batch-label";
const nodePattern = /^[a-f0-9]{64}$/;
const devicePattern = /^[\p{L}\p{M}\p{N}._:-]+$/u;
const encoder = new TextEncoder();
export const LABEL_KINDS = Object.freeze({ dimension: "维度", free: "自由标签", system: "系统标签" });
const dimensionLabels = {
  customer: "客户", region: "区域", city: "城市", site: "站点", zone: "区域",
  brand: "品牌", district: "大区", store: "门店", floor: "楼层", group: "集团",
  province: "省份", company: "公司", depot: "场站", station: "站点", line: "线路", route: "线路", fleet: "车队",
};

export function organizationDimensionLabel(key, description) {
  if (Object.hasOwn(dimensionLabels, key)) return dimensionLabels[key];
  return typeof description === "string" && /\p{Script=Han}/u.test(description) ? description.trim() : key;
}

export function canReadOrganization(session, tab = "tree") {
  return session?.modules?.profileOnly !== true && (tab === "tree" ? hasAction(session?.identity, "device.organization.read") :
    hasGlobalAction(session?.identity, "catalog.read"));
}

export function canWriteOrganization(session) {
  return session?.modules?.profileOnly !== true && hasGlobalAction(session?.identity, "catalog.write");
}

export function organizationQuery(value) {
  const text = typeof value === "string" ? value.trim() : "";
  if (encoder.encode(text).length > 256 || /\p{Cc}/u.test(text)) return null;
  return text;
}

function field(value, label, limit, { trim = true, optional = false } = {}) {
  const original = typeof value === "string" ? value : "";
  const checked = trim ? original.trim() : original;
  if ((!optional && checked.trim() === "") || encoder.encode(checked).length > limit ||
      /\p{Cc}/u.test(checked)) throw new Error(label + "格式无效。");
  return checked;
}

export function organizationNodeName(value) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed && encoder.encode(trimmed).length <= 128 && !/\p{Cc}/u.test(value) ? trimmed : null;
}

function projectID(value) {
  const id = field(value, "项目 ID", 256, { trim: false });
  if ([...id].length > 64) throw new Error("项目 ID 最多 64 个字符。");
  return id;
}

export function buildProjectPayload({ id, display_name, dimensions }, labelKeys) {
  if (!Array.isArray(dimensions)) throw new Error("请按顺序填写项目维度。");
  const keys = dimensions.map(key => field(key, "维度键", 64, { trim: false }));
  const registered = new Set(labelKeys.filter(row => row.kind === "dimension").map(row => row.key));
  if (new Set(keys).size !== keys.length || keys.some(key => !registered.has(key))) {
    throw new Error("项目维度须来自标签字典，且同一键不可重复。");
  }
  const name = field(display_name, "项目名称", 512);
  if ([...name].length > 128) throw new Error("项目名称最多 128 个字符。");
  return { id: projectID(id), display_name: name, dimensions: keys };
}

function chooseControlled(keys, key, { dimension = false } = {}) {
  if (!keys.some(row => row.key === key && row.controlled === true && (!dimension || row.kind === "dimension"))) {
    throw new Error(dimension ? "预建节点只能使用按项目顺序定义的受控维度。" : "请选择已登记的受控标签键。");
  }
}

export function buildOrganizationPath(project, path, keys, valuesByKey, { createLeafValue = false } = {}) {
  if (!project || !Array.isArray(project.dimensions) || !Array.isArray(path) || !path.length ||
      path.length > project.dimensions.length) throw new Error("请选择项目，并连续填写至少一个维度。");
  const seen = new Set();
  const verifiedPath = path.map((pair, index) => {
    if (pair?.key !== project.dimensions[index] || seen.has(pair.key)) {
      throw new Error("组织路径须按项目维度顺序，从首级连续填写。");
    }
    chooseControlled(keys, pair.key, { dimension: true });
    const creatingLeaf = createLeafValue && index === path.length - 1;
    const registered = valuesByKey.get(pair.key);
    if (!creatingLeaf && (!Array.isArray(registered) || !registered.includes(pair.value))) {
      throw new Error("请选择已登记的受控维度值。");
    }
    seen.add(pair.key);
    const value = creatingLeaf ? organizationNodeName(pair.value) : field(pair.value, "维度值", 128, { trim: false });
    if (value === null) throw new Error("节点名称格式无效。");
    return { key: field(pair.key, "维度键", 64, { trim: false }), value };
  });
  return { project_id: projectID(project.project_id ?? project.id), path: verifiedPath,
    ...(createLeafValue && { create_leaf_value: true }) };
}

export function buildBatchLabelPayload(selected, key, value, keys, values) {
  if (!Array.isArray(selected) || !selected.length) throw new Error("请逐台选择需要归组的设备。");
  const deviceIDs = selected.map(item => typeof item === "string" ? item : item?.id);
  if (!deviceIDs.every(id => typeof id === "string" && devicePattern.test(id) && id !== "." && id !== ".." &&
      encoder.encode(id).length <= 256)) throw new Error("提交包含无效的设备 ID。");
  chooseControlled(keys, key);
  if (!Array.isArray(values) || !values.includes(value)) throw new Error("请选择已登记的受控标签值。");
  return { device_ids: [...new Set(deviceIDs)], key: field(key, "标签键", 64, { trim: false }),
    value: field(value, "标签值", 128, { trim: false }), source: "manual" };
}

export function buildLabelKeyPayload({ key, kind, controlled, description }) {
  if (!Object.hasOwn(LABEL_KINDS, kind) || typeof controlled !== "boolean") throw new Error("请确认标签类型和取值约束。");
  return { key: field(key, "标签键", 64, { trim: false }), kind, controlled,
    description: field(description, "说明", 200, { optional: true }) };
}

function readList(result, name, check) {
  const rows = result[name] ?? [];
  if (!Array.isArray(rows) || result.total !== rows.length || !rows.every(check)) throw new Error("目录回执无法核对。");
  return rows;
}

export async function loadProjects(signal, read = request) {
  const { result } = await read(catalog + "projects", signal);
  return readList(result, "projects", row => typeof row?.id === "string" && typeof row.display_name === "string" &&
    (row.dimensions == null || Array.isArray(row.dimensions) && row.dimensions.every(key => typeof key === "string")))
    .map(row => ({ ...row, dimensions: row.dimensions ?? [] }));
}

export async function loadLabelKeys(signal, read = request) {
  const { result } = await read(catalog + "label-keys", signal);
  return readList(result, "keys", row => typeof row?.key === "string" && Object.hasOwn(LABEL_KINDS, row.kind) && typeof row.controlled === "boolean");
}

export function loadOrganizationMembers({ page, pageSize, filters }, signal) {
  return loadOrganizationDevices({ page, pageSize, orgNodeId: filters.orgNodeId }, signal);
}

function unknown() {
  return Object.assign(new Error("保存回执无法核对。"), { uncertain: true });
}

export async function registerOrganizationPath(payload, signal, write = request) {
  const { result } = await write(catalog + "organization-tree", signal, payload);
  const { node, created } = result;
  const matchesPath = Array.isArray(node?.path) && node.path.length === payload.path.length &&
    payload.path.every((pair, index) => pair.key === node.path[index]?.key && pair.value === node.path[index]?.value);
  if (!nodePattern.test(node?.id ?? "") || node.kind !== "organization" || node.project_id !== payload.project_id ||
      node.selectable !== true || !matchesPath || typeof created !== "boolean") throw unknown();
  return result;
}

export async function batchLabelDevices(payload, signal, write = request) {
  const { result } = await write(deviceLabelBatch, signal, payload);
  if (![result.matched, result.updated].every(count => Number.isSafeInteger(count) && count >= 0) ||
      result.updated > result.matched || result.matched > payload.device_ids.length) throw unknown();
  return result;
}

export async function saveProject(payload, signal, write = request) {
  const { result } = await write(catalog + "projects", signal, payload);
  if (result.saved !== true || result.id !== payload.id) throw unknown();
}

export async function deleteProject(id, signal, write = request) {
  const path = catalog + "projects?" + new URLSearchParams({ project_id: projectID(id) });
  const { result } = await write(path, signal, {}, "DELETE");
  if (result.deleted !== true) throw unknown();
}

export async function saveLabelKey(payload, signal, write = request) {
  const { result } = await write(catalog + "label-keys", signal, payload);
  if (result.saved !== true || result.key !== payload.key) throw unknown();
}

export async function deleteLabelKey(key, signal, write = request) {
  const path = catalog + "label-keys?" + new URLSearchParams({ key: field(key, "标签键", 64, { trim: false }) });
  const { result } = await write(path, signal, {}, "DELETE");
  if (result.deleted !== true) throw unknown();
}

export async function saveLabelValue(key, value, signal, write = request) {
  const path = catalog + "label-values?" + new URLSearchParams({ key: field(key, "标签键", 64, { trim: false }) });
  const payload = { value: field(value, "标签值", 128) };
  const { result } = await write(path, signal, payload);
  if (result.saved !== true || result.key !== key || result.value !== payload.value) throw unknown();
}

export async function deleteLabelValue(key, value, signal, write = request) {
  const path = catalog + "label-values?" + new URLSearchParams({
    key: field(key, "标签键", 64, { trim: false }), value: field(value, "标签值", 128, { trim: false }),
  });
  const { result } = await write(path, signal, {}, "DELETE");
  if (result.deleted !== true) throw unknown();
}
