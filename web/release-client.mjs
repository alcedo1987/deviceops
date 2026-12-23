import { read } from "./client.mjs";
import { bindReleaseSurface, belongsTo, releaseSurface, validReference, validateReviewIndex } from "./release-catalog.mjs";

const base = "/api/v1/ops/release-review";
export function reviewURL(view, ref) {
  const q = new URLSearchParams({ view });
  if (validReference(ref)) {
    q.set("id", ref.id);
    q.set("revision", ref.revision);
    q.set("sha256", ref.sha256);
  }
  return "/dashboard/recovery-preview?" + q;
}

export function reviewLink(search) {
  const q = new URLSearchParams(search);
  const bound = ["id", "revision", "sha256"];
  if (!bound.some(key => q.has(key))) return null;
  const ref = { id: q.get("id"), revision: Number(q.get("revision")), sha256: q.get("sha256") };
  return validReference(ref) && bound.every(key => q.getAll(key).length === 1) &&
    q.get("revision") === String(ref.revision) ? ref : {};
}

export async function reviewIndex(signal) {
  const response = await read(base + "/catalog", signal);
  if (response.headers.get("Cache-Control") !== "no-store") throw new Error("评审缓存策略不符");
  return validateReviewIndex(await response.json());
}

function resource(view, ref, original) {
  if (!validReference(ref) || !["canary", "catalog"].includes(view)) throw new Error("发布评审引用无效");
  const q = new URLSearchParams({ revision: ref.revision, sha256: ref.sha256 });
  return base + "/" + (view === "canary" ? "plans" : "catalog") + "/" + ref.id +
    (original ? "/original" : "") + "?" + q;
}

export async function reviewDetail(view, ref, signal) {
  const response = await read(resource(view, ref, false), signal);
  if (response.headers.get("Cache-Control") !== "no-store") throw new Error("评审缓存策略不符");
  const data = await response.json();
  if (!belongsTo(data, ref)) throw new Error("评审引用已失效");
  return bindReleaseSurface(view, releaseSurface(view, data));
}

export async function reviewOriginal(view, ref, signal) {
  if (!globalThis.crypto?.subtle) throw new Error("当前环境无法核验原件");
  const response = await read(resource(view, ref, true), signal);
  if (response.headers.get("Content-Type") !== "text/plain; charset=utf-8" ||
    response.headers.get("Cache-Control") !== "no-store") throw new Error("原件响应格式不符");
  const bytes = await response.arrayBuffer();
  if (!bytes.byteLength || bytes.byteLength > 65536) throw new Error("原件长度无效");
  const digest = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
    b => b.toString(16).padStart(2, "0")).join("");
  if (digest !== ref.sha256) throw new Error("原件 SHA-256 与当前引用不一致");
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
}
