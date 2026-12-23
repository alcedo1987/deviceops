// ============================================================
// login_gate.ts - chat REPL 登录门 + 登出
// ============================================================

import {
  apiBaseUrl,
  deletePersistedToken,
  loadPersistedToken,
  tokenFile,
} from "@terminal-agent/tools";
import { checkServerReachable, loginFlow } from "./login.js";

export type LoginGateDeps = {
  baseUrl?: string;
  loadToken?: () => string | undefined;
  login?: (baseUrl: string) => Promise<string>;
  validate?: (token: string, baseUrl: string) => Promise<boolean>;
  reachable?: (baseUrl: string) => Promise<boolean>;
  log?: (message: string) => void;
};

export type LogoutDeps = {
  baseUrl?: string;
  loadToken?: () => string | undefined;
  deleteToken?: () => void;
  revoke?: (token: string, baseUrl: string) => Promise<boolean>;
};

export type LoginStatus =
  | { authenticated: true; token: string }
  | { authenticated: false; reason: "missing" | "invalid" };

// whoami 校验结果短 TTL 缓存:避免未认证提问路径每条消息都打 /api/v1/auth/whoami。
// TTL 故意很短(默认 5s):既挡住高频重复请求,又不让被吊销的 token 长时间残留为"有效"。
// 仅缓存确定性结果(200=true / 401=false);网络错误或非预期状态码不缓存(向上抛)。
const whoamiCacheTtlMs = 5000;
type ValidateCacheEntry = { ok: boolean; at: number };
const validateCache = new Map<string, ValidateCacheEntry>();

// clearValidateCache:清空缓存(测试用,也可在 /logout 后调用以立即失效)。
export function clearValidateCache(): void {
  validateCache.clear();
}

export type ValidateTokenOpts = {
  ttlMs?: number;
  now?: () => number;
  fetchImpl?: typeof fetch;
};

export async function validateToken(
  token: string,
  baseUrl = apiBaseUrl,
  opts: ValidateTokenOpts = {}
): Promise<boolean> {
  const ttlMs = opts.ttlMs ?? whoamiCacheTtlMs;
  const now = opts.now ?? Date.now;
  const doFetch = opts.fetchImpl ?? fetch;

  const cacheKey = `${baseUrl}\n${token}`;
  const hit = validateCache.get(cacheKey);
  const t = now();
  if (hit && t - hit.at < ttlMs) {
    return hit.ok;
  }

  let resp: Response;
  try {
    resp = await doFetch(baseUrl + "/api/v1/auth/whoami", {
      method: "GET",
      headers: { Accept: "application/json", Authorization: "Bearer " + token },
    });
  } catch (e: any) {
    throw new Error(
      `无法连接 DeviceOps server (${baseUrl})：${e?.message || e}。请先启动 server 后重试。`
    );
  }
  if (resp.status === 401) {
    validateCache.set(cacheKey, { ok: false, at: now() });
    return false;
  }
  if (!resp.ok) {
    throw new Error(`校验登录态失败：HTTP ${resp.status}`);
  }
  validateCache.set(cacheKey, { ok: true, at: now() });
  return true;
}

export async function checkLoginStatus(deps: Pick<LoginGateDeps, "baseUrl" | "loadToken" | "validate"> = {}): Promise<LoginStatus> {
  const baseUrl = deps.baseUrl || apiBaseUrl;
  const loadToken = deps.loadToken || loadPersistedToken;
  const validate = deps.validate || validateToken;

  const current = loadToken();
  if (!current) {
    return { authenticated: false, reason: "missing" };
  }
  if (await validate(current, baseUrl)) {
    return { authenticated: true, token: current };
  }
  return { authenticated: false, reason: "invalid" };
}

export async function ensureLoggedIn(deps: LoginGateDeps = {}): Promise<string> {
  const baseUrl = deps.baseUrl || apiBaseUrl;
  const loadToken = deps.loadToken || loadPersistedToken;
  const login = deps.login || loginFlow;
  const validate = deps.validate || validateToken;
  const reachable = deps.reachable || checkServerReachable;
  const log = deps.log || console.log;

  const current = loadToken();
  if (current) {
    if (await validate(current, baseUrl)) {
      return current;
    }
    log("🔐 本地登录已失效或已过期,需要重新登录。");
  } else {
    log("🔐 进入 chat 前需要先登录 DeviceOps。");
  }

  if (!(await reachable(baseUrl))) {
    throw new Error(
      `无法连接 DeviceOps server (${baseUrl})。\n` +
        `请先启动 server,再重试 chat:\n` +
        `  make dev            # 或\n` +
        `  ./bin/device-ctl serve --http-port 8080\n` +
        `(如 server 在别处,设 DEVICEOPS_API_BASE_URL)`
    );
  }

  const token = await login(baseUrl);
  if (!(await validate(token, baseUrl))) {
    throw new Error(`登录后 token 仍未通过 server 校验,请重试。token 文件: ${tokenFile}`);
  }
  return token;
}

export async function revokeToken(token: string, baseUrl = apiBaseUrl): Promise<boolean> {
  try {
    const resp = await fetch(baseUrl + "/api/v1/auth/logout", {
      method: "POST",
      headers: { Accept: "application/json", Authorization: "Bearer " + token },
    });
    return resp.ok;
  } catch {
    return false;
  }
}

export async function logoutCurrentSession(deps: LogoutDeps = {}): Promise<{ revoked: boolean; hadToken: boolean }> {
  const baseUrl = deps.baseUrl || apiBaseUrl;
  const loadToken = deps.loadToken || loadPersistedToken;
  const deleteToken = deps.deleteToken || deletePersistedToken;
  const revoke = deps.revoke || revokeToken;

  const token = loadToken();
  let revoked = false;
  if (token) {
    revoked = await revoke(token, baseUrl);
  }
  deleteToken();
  clearValidateCache(); // 立即失效缓存,防止刚吊销的 token 在 TTL 内仍被判为有效
  return { revoked, hadToken: Boolean(token) };
}
