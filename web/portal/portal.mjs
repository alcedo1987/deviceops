import { requestBoard } from "./share.mjs";

const status = document.querySelector("[role=status]");
const share = document.querySelector("#share");
if (share) {
  const page = new URLSearchParams(location.search).get("page");
  const titles = new Map([["tasks", "发布任务"], ["p2p", "P2P 监控"], ["enrollments", "注册审批"], ["enrollment-keys", "装机密钥"]]);
  if (titles.has(page)) {
    document.querySelector("h1").textContent = "打开" + titles.get(page) + "大屏";
    share.disabled = false;
    share.onclick = async () => {
      share.disabled = true;
      try {
        location.replace(await requestBoard(page));
      } catch (error) {
        status.textContent = error.message;
        share.disabled = false;
      }
    };
  } else status.textContent = "不支持此大屏。";
}
if (document.querySelector("#rd")) {
  fetch("connection", { credentials: "same-origin", redirect: "error", cache: "no-store" })
    .then(async response => {
      const body = await response.json();
      if (!response.ok) throw Error("会话失效，请返回控制台重新连接。");
      if (!body.url) { status.textContent = "会话已就绪，隧道或 guacd 未配置。"; return; }
      const url = new URL(body.url, location.origin);
      if (!["http:", "https:"].includes(url.protocol)) throw Error("连接地址无效。");
      location.replace(url.href);
    }).catch(() => { status.textContent = "连接失败，请返回控制台重新发起远程桌面预检。"; });
}
const login = document.querySelector("#login");
if (login && location.pathname.startsWith("/dashboard/")) {
  const query = new URLSearchParams(location.search);
  query.delete("grant");
  const path = location.pathname + (query.size ? "?" + query : "");
  login.href = "/login?redirect=" + encodeURIComponent(path);
}
