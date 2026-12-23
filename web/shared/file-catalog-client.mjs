import { actionScope } from "../shell/capabilities.mjs";
import { request } from "../management-client.mjs";
import { DEVICE_PLATFORMS } from "./organization-client.mjs";
import { normalizePage } from "./pagination.mjs";

const catalog = "/api/v1/ops/catalog";
const files = catalog + "/files";
const idPattern = /^[A-Za-z0-9._-]{1,256}$/;
const digestPattern = /^[a-f0-9]{64}$/;
const extensionPattern = /\.([a-z0-9]{1,16})$/i;
const windowsExtensions = new Set(["exe", "msi", "msix", "msixbundle", "zip"]);
const encoder = new TextEncoder();

export const MAX_ARTIFACT_BYTES = 100 * 1024 * 1024;
export const ARTIFACT_PURPOSES = Object.freeze({
  installer_bundle: "装机套件",
  business_app: "业务软件",
  device_agent: "DeviceAgent 客户端",
  business_config: "业务配置文件",
  ota_firmware: "系统与固件包（OTA）",
});
export const ARTIFACT_TYPES = Object.freeze({ apk: "APK", system: "系统文件", windows_app: "Windows 应用包" });
export const ARTIFACT_SCOPES = Object.freeze({ global_shared: "全局共享", legacy_global: "历史全局", restricted: "组织分区" });
export const ARTIFACT_PURPOSE_SOURCES = Object.freeze({ explicit: "显式声明", legacy_fallback: "兼容推断", unknown: "未登记" });

const validID = id => typeof id === "string" && idPattern.test(id) && id !== "." && id !== "..";
const validCount = value => Number.isSafeInteger(value) && value >= 0;
const plainText = (value, max) => typeof value === "string" && encoder.encode(value).length <= max && !/\p{Cc}/u.test(value);

function fieldText(value, max, label) {
  if (!plainText(value, max)) throw new Error(label + "格式无效。");
  return value;
}

export function cleanFileFilters(filters = {}) {
  const keys = ["file_type", "purpose", "platform", "target_model", "q", "scope_mode", "scope_key", "scope_value"];
  return Object.fromEntries(keys.flatMap(key => filters[key] ? [[key, filters[key]]] : []));
}

export function fileCatalogURL({ page, pageSize, filters } = {}) {
  const normalized = normalizePage({ page, pageSize });
  const values = cleanFileFilters(filters);
  const { file_type, purpose, platform, scope_mode, scope_key, scope_value } = values;
  if (file_type && !Object.hasOwn(ARTIFACT_TYPES, file_type) || purpose && !Object.hasOwn(ARTIFACT_PURPOSES, purpose) ||
      platform && !Object.hasOwn(DEVICE_PLATFORMS, platform) || scope_mode && !Object.hasOwn(ARTIFACT_SCOPES, scope_mode) ||
      scope_value && !scope_key || scope_key && scope_mode && scope_mode !== "restricted") {
    throw new Error("文件筛选条件无效。");
  }
  if (values.q) values.q = fieldText(values.q, 256, "搜索词").trim();
  if (values.target_model) values.target_model = fieldText(values.target_model, 128, "适配型号").trim();
  if (scope_key) fieldText(scope_key, 64, "分区标签键");
  if (scope_value) fieldText(scope_value, 128, "分区标签值");
  const params = new URLSearchParams({ page: normalized.page, page_size: normalized.pageSize, ...values });
  return files + "?" + params;
}

function isFileRow(row) {
  return validID(row?.file_id) && typeof row.file_name === "string" && validCount(row.file_size) &&
    typeof row.file_type === "string" && Object.hasOwn(ARTIFACT_SCOPES, row.scope_mode) &&
    (row.scope_mode !== "restricted" || plainText(row.scope_key, 64) && plainText(row.scope_value, 128)) &&
    (row.sha256 == null || typeof row.sha256 === "string") &&
    (row.platform == null || Object.hasOwn(DEVICE_PLATFORMS, row.platform)) &&
    (row.purpose == null || Object.hasOwn(ARTIFACT_PURPOSES, row.purpose)) &&
    Object.hasOwn(ARTIFACT_PURPOSE_SOURCES, row.purpose_source) &&
    (row.artifact_version == null || typeof row.artifact_version === "string") &&
    (row.target_models == null || Array.isArray(row.target_models) && row.target_models.every(model => plainText(model, 128)));
}

export async function loadFileCatalog(query, signal, read = request) {
  const { page, pageSize } = normalizePage(query);
  const { result, canWrite } = await read(fileCatalogURL(query), signal);
  const items = result.files;
  if (result.page !== page || result.page_size !== pageSize || !validCount(result.total) ||
      !Array.isArray(items) || items.length > Math.min(pageSize, result.total) || !items.every(isFileRow) ||
      new Set(items.map(file => file.file_id)).size !== items.length) {
    throw new Error("文件目录响应无法核对。");
  }
  return { items, total: result.total, canWrite: canWrite === true };
}

export function artifactDownloadHref(id) {
  return validID(id) ? catalog + "/file-download?" + new URLSearchParams({ file_id: id }) : null;
}

export function isArtifactDigest(value) {
  return typeof value === "string" && digestPattern.test(value);
}

export function artifactPartition(node) {
  const pair = node?.path?.at(-1);
  if (node?.selectable !== true || node.kind !== "organization" ||
      !pair?.key || !pair?.value || !plainText(pair.key, 64) || !plainText(pair.value, 128) ||
      pair.key !== pair.key.trim() || pair.value !== pair.value.trim()) return null;
  return { scope_mode: "restricted", scope_key: pair.key, scope_value: pair.value };
}

export function partitionAllowed(identity, partition, action = "file.read") {
  if (!partition || !Object.hasOwn(ARTIFACT_SCOPES, partition.scope_mode) ||
      partition.scope_mode === "restricted" && (!partition.scope_key || !partition.scope_value)) return false;
  const scope = actionScope(identity, action);
  if (scope?.global) return true;
  if (partition.scope_mode !== "restricted") return scope != null && action === "file.read" && partition.scope_mode === "global_shared";
  return scope?.partitions?.some(({ key, value }) => key === partition.scope_key && value === partition.scope_value) === true;
}

export function canEditArtifact(identity, file) {
  return partitionAllowed(identity, file, "file.metadata.write");
}

function normalizeMetadata({ purpose, platform, target_models, artifact_version }, requiredPurpose) {
  if ((requiredPurpose || purpose) && !Object.hasOwn(ARTIFACT_PURPOSES, purpose)) throw new Error("请选择制品用途。");
  if (platform && !Object.hasOwn(DEVICE_PLATFORMS, platform)) throw new Error("适配平台无效。");
  const models = target_models ?? [];
  if (!Array.isArray(models) || models.length > 64) throw new Error("最多登记 64 个适配型号。");
  const normalizedModels = models.map(model => fieldText(model, 128, "适配型号").trim());
  if (normalizedModels.some(model => !model) || new Set(normalizedModels).size !== normalizedModels.length) {
    throw new Error("适配型号不能为空或重复。");
  }
  if (purpose === "ota_firmware" && (!platform || !normalizedModels.length)) throw new Error("OTA 必须登记适配平台和型号。");
  if (purpose !== "ota_firmware" && normalizedModels.length) throw new Error("适配型号仅用于 OTA 制品。");
  return {
    purpose: purpose || null, platform: platform || null, target_models: normalizedModels,
    artifact_version: fieldText(artifact_version ?? "", 128, "制品版本").trim() || null,
  };
}

function validateAgainstFileType(metadata, fileType) {
  if (metadata.platform && (fileType === "apk" && metadata.platform !== "android" ||
      fileType === "windows_app" && metadata.platform !== "windows")) throw new Error("适配平台与交付格式不匹配。");
  if ((metadata.purpose === "ota_firmware" || metadata.purpose === "business_config") && fileType !== "system") {
    throw new Error("配置与 OTA 制品需要系统文件格式。");
  }
}

function fileExtension(name) {
  if (!plainText(name, 255) || name === "" || name === "." || name === ".." || /[/\\"]/u.test(name)) {
    throw new Error("文件名无效。");
  }
  const extension = extensionPattern.exec(name)?.[1].toLowerCase();
  if (name.includes(".") && !extension) throw new Error("文件扩展名无效。");
  return extension ?? "";
}

function uploadMetadata(metadata, name, requested) {
  const extension = fileExtension(name);
  const normalized = normalizeMetadata(metadata, true);
  let expected = "system";
  if (normalized.purpose !== "ota_firmware" && normalized.purpose !== "business_config") {
    if (extension === "apk") expected = "apk";
    else if (windowsExtensions.has(extension)) {
      const installerZIP = extension === "zip" && requested === "system" && normalized.purpose === "installer_bundle";
      if (!installerZIP && (extension !== "zip" || normalized.platform === "windows" ||
          !normalized.platform && requested === "windows_app")) expected = "windows_app";
    }
  }
  if (requested && requested !== expected) throw new Error("指定的交付格式与文件扩展名或用途不匹配。");
  validateAgainstFileType(normalized, expected);
  return { ...normalized, fileType: expected };
}

function assertFileBytes(file) {
  if (!file || typeof file.arrayBuffer !== "function" || !validCount(file.size)) throw new Error("请选择一个文件。");
  if (file.size > MAX_ARTIFACT_BYTES) throw new Error("文件不能超过 100 MiB。");
  fileExtension(file.name);
}

export async function digestArtifact(file, signal, crypto = globalThis.crypto) {
  assertFileBytes(file);
  signal?.throwIfAborted();
  if (!crypto?.subtle) throw new Error("请使用 HTTPS 或本机回环地址计算 SHA-256。");
  const bytes = await file.arrayBuffer();
  signal?.throwIfAborted();
  if (bytes.byteLength !== file.size) throw new Error("文件读取长度异常，请重新选择。");
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  signal?.throwIfAborted();
  const hex = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
  if (!isArtifactDigest(hex)) throw new Error("无法核对 SHA-256。");
  return hex;
}

function normalizePartition({ scope_mode, scope_key = "", scope_value = "" }) {
  if (!Object.hasOwn(ARTIFACT_SCOPES, scope_mode)) throw new Error("请选择文件分区。");
  if (scope_mode === "restricted") {
    if (!scope_key || !scope_value || scope_key.trim() !== scope_key || scope_value.trim() !== scope_value) {
      throw new Error("请选择一个明确的组织标签分区。");
    }
    fieldText(scope_key, 64, "分区标签键");
    fieldText(scope_value, 128, "分区标签值");
    return { scope_mode, scope_key, scope_value };
  }
  if (scope_key || scope_value) throw new Error("全局文件不可绑定组织标签。");
  return { scope_mode };
}

function requestMismatch(message) {
  return Object.assign(new Error(message), { uncertain: true });
}

function deliveryPlatform(fileType) {
  return fileType === "apk" ? "android" : fileType === "windows_app" ? "windows" : null;
}

export async function uploadArtifact({ file, digest, fileType, metadata, partition }, signal, send = request) {
  assertFileBytes(file);
  if (!isArtifactDigest(digest)) throw new Error("请先完成文件 SHA-256 校验。");
  const expected = uploadMetadata(metadata, file.name, fileType);
  const scope = normalizePartition(partition);
  const form = new FormData();
  form.append("file", file, file.name);
  form.append("sha256", digest);
  form.append("purpose", expected.purpose);
  if (fileType) form.append("file_type", fileType);
  if (expected.platform) form.append("platform", expected.platform);
  if (expected.artifact_version) form.append("artifact_version", expected.artifact_version);
  if (expected.target_models.length) form.append("target_models", JSON.stringify(expected.target_models));
  for (const [key, value] of Object.entries(scope)) form.append(key, value);
  const { result } = await send(files, signal, form, "POST");
  const platform = expected.platform ?? deliveryPlatform(expected.fileType);
  if (!isFileRow(result) || result.sha256 !== digest || result.file_size !== file.size || result.file_name !== file.name ||
      result.file_type !== expected.fileType || result.purpose !== expected.purpose || result.purpose_source !== "explicit" ||
      (result.platform ?? null) !== platform || (result.artifact_version ?? null) !== expected.artifact_version ||
      JSON.stringify(result.target_models ?? []) !== JSON.stringify(expected.target_models) ||
      !Object.entries(scope).every(([key, value]) => result[key] === value)) {
    throw requestMismatch("上传回执无法核对。请刷新文件库对账后再决定是否重试。");
  }
  return result;
}

export function artifactEditFields(file) {
  return {
    purpose: file.purpose_source === "explicit" ? file.purpose ?? "" : "",
    platform: file.platform ?? "",
    target_models: file.target_models ?? [],
    artifact_version: file.artifact_version ?? "",
  };
}

export async function patchArtifactMetadata(file, draft, signal, send = request) {
  if (!validID(file?.file_id)) throw new Error("文件引用无效。");
  const current = normalizeMetadata(artifactEditFields(file), false);
  const next = normalizeMetadata(draft, false);
  validateAgainstFileType(next, file.file_type);
  const patch = Object.fromEntries(Object.keys(next).filter(key => JSON.stringify(next[key]) !== JSON.stringify(current[key]))
    .map(key => [key, key === "target_models" && !next[key].length ? null : next[key]]));
  if (!Object.keys(patch).length) throw new Error("没有需要保存的元数据更改。");
  const { result } = await send(files + "?" + new URLSearchParams({ file_id: file.file_id }), signal, patch, "PATCH");
  const immutable = ["file_id", "file_name", "file_size", "file_type", "sha256", "scope_mode", "scope_key", "scope_value"];
  const fallback = file.file_type === "system" ? "installer_bundle" : deliveryPlatform(file.file_type) ? "business_app" : null;
  const expectedPurpose = next.purpose ?? fallback;
  const source = next.purpose ? "explicit" : fallback ? "legacy_fallback" : "unknown";
  if (!isFileRow(result) || !immutable.every(key => (result[key] ?? "") === (file[key] ?? "")) ||
      (result.purpose ?? null) !== expectedPurpose || result.purpose_source !== source ||
      (result.platform ?? null) !== (next.platform ?? deliveryPlatform(file.file_type)) ||
      (result.artifact_version ?? null) !== next.artifact_version ||
      JSON.stringify(result.target_models ?? []) !== JSON.stringify(next.target_models)) {
    throw requestMismatch("元数据回执无法核对。请刷新文件库对账。");
  }
  return result;
}

export function artifactMismatchReasons(file, { purpose, platform, targetModels = [], targetScope } = {}) {
  const reasons = [];
  if (purpose && file.purpose !== purpose) reasons.push("用途不匹配，需要" + (ARTIFACT_PURPOSES[purpose] || purpose));
  if (["installer_bundle", "device_agent", "ota_firmware"].includes(purpose) && file.purpose === purpose &&
      file.purpose_source !== "explicit") reasons.push("该用途需要显式登记");
  const devices = targetScope?.devices ?? [];
  const platforms = [...new Set([platform, ...devices.map(device => device.platform)].filter(Boolean))];
  if (platforms.some(value => value !== file.platform)) reasons.push(file.platform ?
    "平台不匹配，目标为 " + platforms.map(value => DEVICE_PLATFORMS[value] ?? value).join(" / ") : "制品未登记适配平台");
  if (targetModels.some(model => !file.target_models?.includes(model))) reasons.push("适配硬件型号未覆盖所选目标");
  if (targetScope?.requireOrganizationMatch) {
    const matches = file.scope_mode === "global_shared" || file.scope_mode === "restricted" &&
      targetScope.labels?.some(pair => pair.key === file.scope_key && pair.value === file.scope_value);
    if (!matches) reasons.push("文件分区未覆盖所选组织");
  } else if (file.scope_mode === "restricted" && targetScope) {
    const outside = labels => labels?.some(pair => pair.key === file.scope_key && pair.value !== file.scope_value) &&
      !labels.some(pair => pair.key === file.scope_key && pair.value === file.scope_value);
    if (outside(targetScope.labels) || devices.some(device => outside(device.organization_path))) {
      reasons.push("文件分区未覆盖全部目标终端");
    }
  }
  if (!isArtifactDigest(file.sha256)) reasons.push("缺少可核对的完整 SHA-256");
  return reasons;
}
