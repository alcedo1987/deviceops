const settingsPath = "/api/v1/ops/ai/settings";
const settingsTestPath = "/api/v1/ops/ai/settings/test";

export class AISettingsError extends Error {
  constructor(message, { status = 0, code = "" } = {}) {
    super(message);
    this.name = "AISettingsError";
    this.status = status;
    this.code = code;
  }
}

async function sendJSON(url, { method = "GET", body, signal, onAccessFailure } = {}) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(url, {
    method,
    credentials: "same-origin",
    cache: "no-store",
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
  });
  if (response.status === 401 || response.status === 403) {
    const payload = await response.json().catch(() => null);
    const code = payload?.error || payload?.code || "";
    if (response.status === 401 || code !== "CONFIG_LOCKED") {
      onAccessFailure?.(response.status);
    }
    throw new AISettingsError(payload?.message || (response.status === 401 ? "登录会话已失效。" : "无权访问或配置已锁定。"), {
      status: response.status,
      code,
    });
  }
  const payload = await response.json().catch(() => null);
  if (!response.ok || !payload || typeof payload !== "object") {
    throw new AISettingsError(payload?.message || "请求失败，请检查配置后重试。", {
      status: response.status,
      code: payload?.error || payload?.code || "",
    });
  }
  return payload;
}

export function readAISettings({ signal, onAccessFailure } = {}) {
  return sendJSON(settingsPath, { method: "GET", signal, onAccessFailure });
}

export function saveAISettings(payload, { signal, onAccessFailure } = {}) {
  return sendJSON(settingsPath, { method: "PUT", body: payload, signal, onAccessFailure });
}

export function testAISettings(payload, { signal, onAccessFailure } = {}) {
  return sendJSON(settingsTestPath, { method: "POST", body: payload, signal, onAccessFailure });
}

export function applyProviderPreset(current, preset) {
  if (!preset) return current;
  return {
    ...current,
    provider: preset.id,
    base_url: preset.id === "custom" ? current.base_url : preset.base_url,
    model: preset.id === "custom" ? current.model : preset.model,
  };
}
