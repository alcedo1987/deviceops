const targets = new Map([["tasks", "/dashboard/"], ["p2p", "/dashboard/p2p"],
  ["enrollments", "/dashboard/enrollments"], ["enrollment-keys", "/dashboard/enrollment-keys"]]);

export async function requestBoard(page, send = fetch) {
  if (!targets.has(page)) throw Error("不支持此大屏。");
  const reply = await send("/dashboard/share-request", {
    method: "POST", credentials: "same-origin", redirect: "error", cache: "no-store",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({page}),
  });
  if (!reply.ok) throw Error(reply.status === 401 ? "请重新登录后确认。" : "暂时无法签发，请核对权限和服务状态。");
  const { url } = await reply.json();
  const prefix = targets.get(page) + "?grant=";
  if (typeof url !== "string" || !url.startsWith(prefix) || !/^[A-Za-z0-9_-]+$/.test(url.slice(prefix.length))) {
    throw Error("分享链接无效。");
  }
  return url;
}
