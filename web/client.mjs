import { makeCaseSurface, validateCaseSurface } from "./case-catalog.mjs";
import { recoveryView, validDigest, validEvent } from "./catalog.mjs";

export const previewPath = "/dashboard/recovery-preview";
export const recoveryPath = "/dashboard/recovery";
const endpoint = "/api/v1/ops/recovery";

export function readLink(search) {
  const params = new URLSearchParams(search);
  const id = params.get("event_id") ?? "";
  const version = params.get("version") ?? "";
  return { id, version, valid: (!id || validEvent(id)) && (!version || validEvent(id) && validDigest(version)) };
}

export function eventLink(path, id, version) {
  const q = new URLSearchParams();
  if (validEvent(id)) q.set("event_id", id);
  if (validEvent(id) && validDigest(version)) q.set("version", version);
  return path + (q.size ? "?" + q : "");
}

export class ReadError extends Error {
  constructor(status) {
    super({
      401: "当前会话已失效，请重新登录。",
      403: "当前会话没有查看此内容的权限。",
      404: "当前事件不可见。请核对事件引用与权限。",
      409: "原件已变化或当前证据不足，请刷新事件。",
    }[status] || "恢复账本暂不可用，请重试。");
    this.status = status;
  }
}

export async function read(path, signal) {
  const response = await fetch(path, {
    method: "GET", mode: "same-origin", credentials: "same-origin", redirect: "error", cache: "no-store", signal,
  });
  if (!response.ok) throw new ReadError(response.status);
  return response;
}

export async function readList(signal) {
  const data = await (await read(endpoint, signal)).json();
  if (!Array.isArray(data?.jobs) || data.jobs.length > 100) throw new Error("恢复列表格式无效");
  const jobs = data.jobs.map(job => recoveryView(job));
  if (new Set(jobs.map(job => job.id)).size !== jobs.length) throw new Error("恢复列表含重复事件");
  return jobs;
}

export async function readDetail(id, signal) {
  if (!validEvent(id)) throw new Error("事件引用无效");
  const response = await read(endpoint + "/" + id, signal);
  const job = recoveryView(await response.json(), id);
  return {
    job, canReadOriginal: response.headers.get("X-DeviceOps-Proposal-Original") === "1",
    canReadCases: response.headers.get("X-DeviceOps-Scoped-Cases") === "1",
  };
}

export async function readOriginal(id, expected, signal) {
  if (!validEvent(id) || !validDigest(expected) || !globalThis.crypto?.subtle) {
    throw new Error("当前环境无法核验原件，需 HTTPS 或本机环回。");
  }
  const response = await read(endpoint + "/" + id + "/proposal?version=" + expected, signal);
  if (response.headers.get("Content-Type") !== "text/plain; charset=utf-8") throw new Error("原件格式无效");
  const bytes = await response.arrayBuffer();
  if (bytes.byteLength === 0 || bytes.byteLength > 8192) throw new Error("原件长度无效");
  const actual = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
    byte => byte.toString(16).padStart(2, "0")).join("");
  if (actual !== expected) throw new Error("原件 SHA-256 与事件版本不一致。");
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
}

export async function approveRecovery(id, version, signal) {
  if (!validEvent(id) || !validDigest(version)) throw new Error("批准引用无效。");
  const response = await fetch(endpoint + "/approve", {
    method: "POST", mode: "same-origin", credentials: "same-origin", redirect: "error", cache: "no-store",
    headers: { "Content-Type": "application/json" }, body: JSON.stringify({ event_id: id, proposal_sha: version }), signal,
  });
  if (response.status !== 200) {
    const failure = new ReadError(response.status);
    if (response.status === 403) failure.message = "当前会话没有批准权限，请重新登录或联系管理员。";
    if (response.status === 409) {
      const data = await response.json().catch(() => null);
      failure.message = ({
        PROPOSAL_DIGEST_MISMATCH: "提案摘要已变更，请打开当前版本并重新核对原件。",
        APPROVAL_EXPIRED_OR_BUSY: "提案已过期、已审批，或目标已有未处理的恢复任务。请核对最新账本。",
        TARGET_UNAVAILABLE: "目标当前不可用，请核对最新账本。",
        PROPOSAL_EVIDENCE_UNAVAILABLE: "当前账本缺少可验证的提案原件。",
        APPROVAL_DENIED: "该提案不允许恢复操作。",
      })[data?.error] ?? "审批条件已变更，请核对最新账本。";
    }
    throw failure;
  }
  const job = recoveryView(await response.json(), id);
  if (job.version !== version || job.state === "PROPOSED") throw new Error("审批回读与已核对的提案不符。");
  return job;
}

export async function readCases(id, version, signal) {
  if (!validEvent(id) || !validDigest(version)) throw new Error("案例事件引用无效");
  const response = await read(endpoint + "/" + id + "/cases?version=" + version, signal);
  if (response.headers.get("Cache-Control") !== "no-store") throw new Error("案例缓存策略不符");
  const data = await response.json();
  if (!data || Object.keys(data).length !== 3 || data.eventId !== id || data.version !== version) {
    throw new Error("案例引用已失效。");
  }
  const message = makeCaseSurface(id, { notice: "none", cards: data.cards });
  validateCaseSurface(message);
  return message;
}
