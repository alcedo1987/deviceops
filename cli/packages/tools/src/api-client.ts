// ============================================================
// api-client.ts - DeviceOps 运维 HTTP API 客户端（Slice 1）
// ============================================================
// ADR-20260603-01 / β：chat 工具直连 Go server 的 /api/v1/ops/* 端点，
// 取代经 execSync 调 bin/device-ctl。HTTP API 是唯一正源。
//   - DEVICEOPS_API_BASE_URL  默认 http://127.0.0.1:8080
//   - DEVICEOPS_API_BASIC_AUTH  可选 "user:pass"（生产/非本机鉴权）
// ============================================================

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const apiBaseUrl = (process.env.DEVICEOPS_API_BASE_URL || "http://127.0.0.1:8080").replace(/\/+$/, "");

// token 持久化文件（Slice 4 浏览器登录写入；api-client 读取）。
export const tokenFile = path.join(os.homedir(), ".deviceops", "token");

export function loadPersistedToken(): string | undefined {
  try {
    return fs.readFileSync(tokenFile, "utf-8").trim() || undefined;
  } catch {
    return undefined;
  }
}

export function savePersistedToken(token: string): void {
  fs.mkdirSync(path.dirname(tokenFile), { recursive: true, mode: 0o700 });
  fs.writeFileSync(tokenFile, token, { mode: 0o600 });
}

export function deletePersistedToken(): void {
  try {
    fs.rmSync(tokenFile, { force: true });
  } catch {
    // 登出时清理本地 token 失败不应把 REPL 带崩。
  }
}

// token 解析顺序：env DEVICEOPS_API_TOKEN → 持久化文件(~/.deviceops/token) → Basic 回退。
function authHeaders(): Record<string, string> {
  const token = process.env.DEVICEOPS_API_TOKEN?.trim() || loadPersistedToken();
  if (token) return { Authorization: "Bearer " + token };
  const cred = process.env.DEVICEOPS_API_BASIC_AUTH?.trim();
  if (!cred) return {};
  return { Authorization: "Basic " + Buffer.from(cred).toString("base64") };
}

export class DeviceOpsAPIError extends Error {
  constructor(action: string, readonly status: number, readonly code?: string, reason?: string) {
    const http = `HTTP ${status}${code ? ` / ${code}` : ""}`;
    super(`${action}失败：${reason ? `${reason}（${http}）` : http}`);
    this.name = "DeviceOpsAPIError";
  }
}

async function readAPIResponse(response: Response, action: string): Promise<any> {
  const text = await response.text();
  let data: any;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!response.ok) {
    const code = typeof data?.error === "string" ? data.error : undefined;
    const reason = typeof data?.message === "string" ? data.message : undefined;
    throw new DeviceOpsAPIError(action, response.status, code, reason);
  }
  return data;
}

export function apiErrorDetails(error: unknown): Record<string, unknown> {
  return error instanceof DeviceOpsAPIError ? { status: error.status, code: error.code } : {};
}

// apiGet：GET 一个 /api/v1/ops 端点，返回解析后的 JSON。
// 失败时抛出带可读中文的 Error（工具层 catch 成 content，chat 能看懂）。
export async function apiGet(
  path: string,
  query?: Record<string, string | number | undefined>
): Promise<any> {
  const url = new URL(apiBaseUrl + path);
  if (query) {
    for (const [k, v] of Object.entries(query)) {
      if (v !== undefined && v !== null && `${v}` !== "") url.searchParams.set(k, `${v}`);
    }
  }

  let resp: Response;
  try {
    resp = await fetch(url.toString(), {
      headers: { Accept: "application/json", ...authHeaders() }
    });
  } catch (e: any) {
    throw new Error(
      `无法连接 DeviceOps API (${apiBaseUrl})：${e?.message || e}。请确认 server 已启动（make dev 或 device-ctl serve）。`
    );
  }

  return readAPIResponse(resp, `API ${path}`);
}

// apiPost：POST 一个 /api/v1/ops 端点（写操作/入队）。非 2xx → 抛带可读 message 的 Error
// （例如 batch reboot 未确认时 server 返回 400 + 预览说明，工具层 catch 后回给 chat）。
export async function apiPost(path: string, body?: unknown): Promise<any> {
  let resp: Response;
  try {
    resp = await fetch(apiBaseUrl + path, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json", ...authHeaders() },
      body: body === undefined ? undefined : JSON.stringify(body)
    });
  } catch (e: any) {
    throw new Error(
      `无法连接 DeviceOps API (${apiBaseUrl})：${e?.message || e}。请确认 server 已启动（make dev 或 device-ctl serve）。`
    );
  }

  return readAPIResponse(resp, `API ${path}`);
}

// apiUpload：multipart 上传本地文件到一个端点（如 /api/v1/files/upload）。
// 不手设 Content-Type —— 交给 fetch 按 FormData 自动带 multipart boundary。
export async function apiUpload(
  endpoint: string,
  filePath: string,
  fields: Record<string, string> = {}
): Promise<any> {
  let buf: Buffer;
  try {
    buf = fs.readFileSync(filePath);
  } catch (e: any) {
    throw new Error(`读取文件失败 (${filePath})：${e?.message || e}`);
  }
  const form = new FormData();
  // Buffer → 新建 Uint8Array(ArrayBuffer 背书)以满足 Blob 的 BlobPart 类型。
  form.append("file", new Blob([new Uint8Array(buf)]), path.basename(filePath));
  for (const [k, v] of Object.entries(fields)) {
    if (v !== undefined && v !== null && `${v}` !== "") form.append(k, `${v}`);
  }

  let resp: Response;
  try {
    resp = await fetch(apiBaseUrl + endpoint, {
      method: "POST",
      headers: { Accept: "application/json", ...authHeaders() },
      body: form
    });
  } catch (e: any) {
    throw new Error(
      `无法连接 DeviceOps API (${apiBaseUrl})：${e?.message || e}。请确认 server 已启动（make dev 或 device-ctl serve）。`
    );
  }

  return readAPIResponse(resp, `上传 ${endpoint}`);
}
