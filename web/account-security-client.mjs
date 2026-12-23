const account = "/api/v1/ops/auth";
const sessionID = value => typeof value === "string" && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value);

const errorMessages = {
  CURRENT_PASSWORD_INVALID: "当前口令不正确。",
  INVALID_PASSWORD: "口令不符合要求，请核对后重试。",
  PASSWORD_RATE_LIMITED: "尝试次数过多，请稍后再试。",
  PASSWORD_STATE_CHANGED: "口令状态已变更，请核对当前口令后重试。",
  SESSION_NOT_FOUND: "该会话已不可用，已重新查询。",
  CURRENT_SESSION_LOGOUT_REQUIRED: "当前会话请使用退出会话。",
  CROSS_ORIGIN: "账号安全请求未通过同源校验。",
};

async function accountRequest(path, signal, { method = "GET", payload, expected = 200 } = {}) {
  const headers = { Accept: "application/json" };
  if (payload !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(account + path, {
    method, mode: "same-origin", credentials: "same-origin", redirect: "error", cache: "no-store", signal, headers,
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  if (response.status !== expected) {
    const failure = await response.json().catch(() => null);
    const code = typeof failure?.error === "string" ? failure.error : "";
    const message = Object.hasOwn(errorMessages, code) ? errorMessages[code] : "账号安全服务暂不可用，请稍后重试。";
    throw Object.assign(new Error(message), { status: response.status, code });
  }
  if (response.headers.get("Cache-Control") !== "no-store") throw new Error("账号安全响应无法核对。");
  return expected === 204 ? undefined : response.json();
}

export async function readAccountSessions({ page, pageSize }, signal) {
  const result = await accountRequest("/sessions?" + new URLSearchParams({ page, page_size: pageSize }), signal);
  if (!sessionID(result?.current_session_id) || result.page !== page || result.page_size !== pageSize ||
      !Number.isSafeInteger(result.total) || result.total < 0 || !Array.isArray(result.sessions) ||
      result.sessions.length > Math.min(pageSize, result.total) || !result.sessions.every(row =>
        sessionID(row?.session_id) && row.current === (row.session_id === result.current_session_id) &&
        ["browser", "cli", "legacy_human"].includes(row.kind) &&
        [row.client_summary, row.client_ip_prefix, row.created_at, row.last_seen_at, row.expires_at]
          .every(value => value == null || typeof value === "string"))) {
    throw new Error("会话列表无法核对，请重试。");
  }
  const items = result.sessions.map(({ session_id, kind, current, client_summary, client_ip_prefix, created_at, last_seen_at, expires_at }) =>
    ({ session_id, kind, current, client_summary, client_ip_prefix, created_at, last_seen_at, expires_at }));
  return { items, total: result.total };
}

export async function changeAccountPassword(current, next, confirmation, signal) {
  const result = await accountRequest("/password", signal, {
    method: "POST", payload: { current_password: current, new_password: next, confirm_password: confirmation },
  });
  if (result?.changed !== true || result.session_rotated !== true ||
      !Number.isSafeInteger(result.revoked_sessions) || result.revoked_sessions < 0) {
    throw new Error("无法确认改密结果，请重新登录后核对。");
  }
}

export function revokeAccountSession(id, signal) {
  if (!sessionID(id)) throw new Error("会话引用无效。");
  return accountRequest("/sessions/" + id, signal, { method: "DELETE", expected: 204 });
}
