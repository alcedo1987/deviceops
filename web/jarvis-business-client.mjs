import { request } from "./management-client.mjs";

const root = "/api/v1/ops/jarvis";
const idPattern = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const trackPattern = /^[a-z0-9][a-z0-9._-]{0,79}$/;
export const jarvisPageSize = 100;

export async function jarvisRequest(path, signal, data, method) {
  return (await request(root + path, signal, data, method)).result;
}

export function jarvisQuery(path, query) {
  const params = new URLSearchParams(Object.entries(query).filter(([, value]) => value !== ""));
  return params.size ? path + "?" + params : path;
}

export function jarvisSelection(view, search) {
  const params = new URLSearchParams(search);
  if (view === "catalog") {
    const track = params.get("track") || "";
    const sequence = params.get("sequence") || "";
    if (trackPattern.test(track) && /^[1-9][0-9]{0,15}$/.test(sequence) && Number.isSafeInteger(Number(sequence))) {
      return "/catalog/" + encodeURIComponent(track) + "/" + sequence;
    }
    return "";
  }
  const id = params.get("id");
  if (!idPattern.test(id ?? "")) return "";
  const group = view === "shadow" ? "shadow/events" : view;
  return "/" + group + "/" + id;
}

export async function readProposal(path, expected, signal) {
  const response = await fetch(root + path + "/proposal", {
    credentials: "same-origin", mode: "same-origin", redirect: "error", cache: "no-store", signal,
  });
  if (!response.ok) throw Object.assign(new Error("无法读取提案原件。"), { status: response.status });
  if (response.headers.get("Cache-Control") !== "no-store" || !response.headers.get("Content-Type")?.startsWith("application/json")) {
    throw new Error("提案原件响应无法验证。");
  }
  if (!globalThis.crypto?.subtle) throw new Error("请在 HTTPS 或本机回环地址校验提案摘要。");
  const bytes = await response.arrayBuffer();
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  const sha = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, "0")).join("");
  if (sha !== expected) throw new Error("提案原件的 SHA-256 与记录不一致。");
  return { sha, text: new TextDecoder("utf-8", { fatal: true }).decode(bytes) };
}

export async function allJarvisItems(path, key, signal) {
  const all = [];
  for (let offset = 0; offset <= 10000; offset += jarvisPageSize) {
    const rows = (await jarvisRequest(path + (path.includes("?") ? "&" : "?") + "offset=" + offset, signal))[key];
    all.push(...rows);
    if (rows.length < jarvisPageSize) return all;
  }
  throw new Error("数据超出选择器的浏览范围，请缩小筛选条件。");
}
