export const MAX_ORIGINAL_BYTES = 64 * 1024;
export const ED25519_SIGNATURE_BYTES = 64;
export const ED25519_PUBLIC_KEY_BYTES = 32;

const lowercaseSHA = /^[a-f0-9]{64}$/;
const base64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const uuid = "[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}";
const rawOriginalPath = new RegExp("^/api/v1/ops/jarvis/recovery/" + uuid + "/proposal$");

export function isSHA256(text) {
  return typeof text === "string" && lowercaseSHA.test(text);
}

function byteView(bytes) {
  if (bytes instanceof ArrayBuffer) return new Uint8Array(bytes);
  if (ArrayBuffer.isView(bytes)) return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  throw new Error("无法读取原始字节。");
}

export function encodeMaterialBase64(bytes) {
  const view = byteView(bytes);
  let binary = "";
  for (let offset = 0; offset < view.length; offset += 8192) {
    binary += String.fromCharCode(...view.subarray(offset, offset + 8192));
  }
  return btoa(binary);
}

export function decodeMaterialBase64(value, { min = 1, max = MAX_ORIGINAL_BYTES, label = "原件" } = {}) {
  if (typeof value !== "string") throw new Error(label + "须为标准 Base64。");
  const compact = value.trim().replace(/[\r\n]/g, "");
  if (compact.length > Math.ceil(max / 3) * 4 || !base64.test(compact)) {
    throw new Error(label + "须为标准 Base64，且长度须在允许范围内。");
  }
  const bytes = Uint8Array.from(atob(compact), char => char.charCodeAt(0));
  if (bytes.byteLength < min || bytes.byteLength > max || encodeMaterialBase64(bytes) !== compact) {
    throw new Error(min === max ? `${label}必须恰好为 ${max} 字节。` : `${label}须为 ${min}–${max} 字节的标准 Base64。`);
  }
  return bytes;
}

async function sourceBytes(source, { min, max, label }, signal) {
  signal?.throwIfAborted();
  if (source?.mode === "base64") return decodeMaterialBase64(source.value, { min, max, label });
  const file = source?.file;
  if (!file || !Number.isSafeInteger(file.size) || file.size < min || file.size > max ||
      typeof file.arrayBuffer !== "function") {
    throw new Error(min === max ? `${label}必须恰好为 ${max} 字节。` : `${label}须为 ${min}–${max} 字节。`);
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  signal?.throwIfAborted();
  if (bytes.byteLength !== file.size) throw new Error(label + "读取不完整，请重新选择。");
  return bytes;
}

function freezeJSON(value) {
  const pending = [value];
  while (pending.length) {
    const entry = pending.pop();
    if (entry && typeof entry === "object") {
      Object.freeze(entry);
      for (const child of Object.values(entry)) pending.push(child);
    }
  }
  return value;
}

export async function inspectOriginal(bytes, { expectedSHA256, requireDigest = false, signal,
  crypto = globalThis.crypto, validateJSON, allowBOM = false } = {}) {
  signal?.throwIfAborted();
  const view = byteView(bytes);
  if (view.byteLength < 1 || view.byteLength > MAX_ORIGINAL_BYTES) {
    throw new Error("原件须为 1–65536 字节。");
  }
  const original = view.slice();
  if ((requireDigest || expectedSHA256 != null) && !isSHA256(expectedSHA256)) {
    throw new Error("缺少可核对的完整 64 位 SHA-256。");
  }
  if (!crypto?.subtle) throw new Error("请使用 HTTPS 或本机回环地址计算 SHA-256。");
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", original));
  signal?.throwIfAborted();
  const sha256 = Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
  if (!isSHA256(sha256)) throw new Error("无法核对原件 SHA-256。");
  if (expectedSHA256 && sha256 !== expectedSHA256) throw new Error("原件 SHA-256 与登记摘要不一致。");

  let rawText, json, formattedText;
  try {
    rawText = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(original);
    const jsonText = allowBOM && rawText.startsWith("\ufeff") ? rawText.slice(1) : rawText;
    json = JSON.parse(jsonText);
    if (!json || Array.isArray(json) || typeof json !== "object") throw new Error();
    formattedText = JSON.stringify(json, null, 2);
  } catch {
    throw new Error("原件须为可核对的 UTF-8 JSON 对象。");
  }
  json = freezeJSON(json);
  validateJSON?.(json);
  return Object.freeze({
    originalBase64: encodeMaterialBase64(original), rawText, formattedText, sha256, json,
    verified: !!expectedSHA256,
  });
}

export async function preflightOriginalMaterial(source, options = {}) {
  const original = await sourceBytes(source, { min: 1, max: MAX_ORIGINAL_BYTES, label: "原件" }, options.signal);
  return inspectOriginal(original, options);
}

export async function preflightSignatureMaterial(source, signal) {
  const bytes = await sourceBytes(source, {
    min: ED25519_SIGNATURE_BYTES, max: ED25519_SIGNATURE_BYTES, label: "Ed25519 签名",
  }, signal);
  signal?.throwIfAborted();
  return encodeMaterialBase64(bytes);
}

export async function preflightSignedMaterial({ original, signature }, options = {}) {
  const [inspected, signatureBase64] = await Promise.all([
    preflightOriginalMaterial(original, options),
    preflightSignatureMaterial(signature, options.signal),
  ]);
  options.signal?.throwIfAborted();
  return Object.freeze({ ...inspected, signatureBase64 });
}

export async function readRawOriginal(source, options = {}, read = globalThis.fetch) {
  if (typeof source !== "string" || !rawOriginalPath.test(source)) throw new Error("原件地址无效。");
  if (!isSHA256(options.expectedSHA256)) throw new Error("缺少可核对的完整 64 位 SHA-256。");
  options.signal?.throwIfAborted();
  const response = await read(source, {
    method: "GET", mode: "same-origin", credentials: "same-origin", redirect: "error", cache: "no-store", signal: options.signal,
  });
  if (!response.ok) {
    throw Object.assign(new Error(response.status === 401 ? "登录会话已失效。" :
      response.status === 403 ? "当前账号无权查看原件。" : "暂无法读取原件。"), { status: response.status });
  }
  const type = response.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase();
  const size = Number(response.headers.get("Content-Length"));
  if (response.headers.get("Cache-Control") !== "no-store" || type !== "application/json" || size > MAX_ORIGINAL_BYTES) {
    throw new Error("原件响应无法安全核对。");
  }
  return inspectOriginal(await response.arrayBuffer(), { ...options, requireDigest: true, allowBOM: true });
}
