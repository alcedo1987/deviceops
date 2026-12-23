const states = new Set(["online", "offline", "error", "maintenance", "unknown"]);

export function intelligenceURL(base: string): URL {
  const url = new URL(base);
  if (!["http:", "https:"].includes(url.protocol) || url.hostname !== "127.0.0.1" ||
      url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
    throw new Error("智能工具需要显式的 IPv4 环回网关基址");
  }
  return url;
}

export function createSummaryReader(base: string, credential: string, request = fetch) {
  const origin = intelligenceURL(base).origin;
  if (!/^intelligence1_[a-f0-9]{64}$/.test(credential)) {
    throw new Error("智能工具需要专用服务凭据");
  }
  return async (signal?: AbortSignal) => {
    const response = await request(origin + "/api/v1/ops/intelligence/summary", {
      method: "GET",
      redirect: "error",
      headers: { Authorization: "Bearer " + credential, Accept: "application/json" },
      signal,
    }).catch(() => { throw new Error("摘要网关不可用"); });
    if (!response.ok) throw new Error("摘要请求未获准");
    const data = await response.json().catch(() => null) as null | { state?: unknown };
    if (!data || typeof data.state !== "string" || !states.has(data.state)) {
      throw new Error("摘要格式无效");
    }
    return { state: data.state };
  };
}
