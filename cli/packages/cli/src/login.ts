// ============================================================
// login.ts - 浏览器引导登录（真实鉴权 Slice 4 · ADR-20260604-01 D10）
// ============================================================
// gh/vercel 式 loopback 流程:起本机临时端口 → 开浏览器到 server /login → 用户网页登录
// → server 302 回调 http://127.0.0.1:<port>/cb?token=xxx → 本进程收下 token → 持久化。
// ============================================================

import http from "node:http";
import { spawn } from "node:child_process";
import { apiBaseUrl, savePersistedToken, tokenFile } from "@terminal-agent/tools";

const loginTimeoutMs = 5 * 60 * 1000;
const staleCallbackGraceMs = 10 * 60 * 1000;

function openBrowser(url: string): void {
  const platform = process.platform;
  try {
    if (platform === "darwin") spawn("open", [url], { stdio: "ignore", detached: true }).unref();
    else if (platform === "win32") spawn("cmd", ["/c", "start", "", url], { stdio: "ignore", detached: true }).unref();
    else spawn("xdg-open", [url], { stdio: "ignore", detached: true }).unref();
  } catch {
    /* 打不开浏览器时下面会打印 URL 供手动打开 */
  }
}

// checkServerReachable：探一下 server 是否在监听(任何 HTTP 响应都算可达;连接错误=没起)。
export async function checkServerReachable(baseUrl: string): Promise<boolean> {
  try {
    await fetch(baseUrl + "/login", { method: "GET" });
    return true;
  } catch {
    return false;
  }
}

// renderLoginPage：纯函数,生成 loopback 回调页 HTML(无副作用,可单测)。
export function renderLoginPage(title: string, body: string): string {
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <title>${title}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 48px; line-height: 1.6; color: #202124; }
    main { max-width: 640px; }
    code { background: #f1f3f4; padding: 2px 6px; border-radius: 4px; }
  </style>
</head>
<body><main>${body}</main></body>
</html>`;
}

// CallbackOutcome:回调请求的判定结果(纯数据,便于单测)。
export type CallbackOutcome =
  | { kind: "not-found" }
  | { kind: "expired"; html: string }
  | { kind: "success"; token: string; html: string }
  | { kind: "missing-token" };

// resolveCallback:纯函数,根据 path/token/是否超时决定回调处理结果(含超时友好页 HTML)。
export function resolveCallback(input: { pathname: string; token: string | null; expired: boolean }): CallbackOutcome {
  if (input.pathname !== "/cb") {
    return { kind: "not-found" };
  }
  if (input.expired) {
    return {
      kind: "expired",
      html: renderLoginPage(
        "DeviceOps 登录已超时",
        "<h2>登录已超时</h2><p>本次登录窗口已超过 5 分钟,为了安全起见已失效。</p><p>请回到终端,输入 <code>/login</code> 重新发起登录。</p><p>这个页面可以关闭。</p>"
      ),
    };
  }
  if (input.token) {
    return {
      kind: "success",
      token: input.token,
      html: renderLoginPage(
        "DeviceOps 登录成功",
        "<h2>登录成功</h2><p>token 已保存,可以关闭本页并返回 chat。</p>"
      ),
    };
  }
  return { kind: "missing-token" };
}

// loginFlow：返回 token（同时已持久化到 ~/.deviceops/token）。
export async function loginFlow(baseUrl = apiBaseUrl): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    let expired = false;
    let settled = false;
    let staleCloseTimer: NodeJS.Timeout | undefined;

    function finishWithToken(token: string) {
      settled = true;
      if (staleCloseTimer) clearTimeout(staleCloseTimer);
      server.close();
      clearTimeout(timer);
      savePersistedToken(token);
      resolve(token);
    }

    function writeHTML(res: http.ServerResponse, html: string): void {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(html);
    }

    const server = http.createServer((req, res) => {
      const u = new URL(req.url || "/", "http://127.0.0.1");
      const token = u.searchParams.get("token");
      const outcome = resolveCallback({ pathname: u.pathname, token, expired });
      switch (outcome.kind) {
        case "not-found":
          res.writeHead(404);
          res.end();
          return;
        case "expired":
          writeHTML(res, outcome.html);
          return;
        case "success":
          writeHTML(res, outcome.html);
          finishWithToken(outcome.token);
          return;
        case "missing-token":
          settled = true;
          server.close();
          clearTimeout(timer);
          reject(new Error("回调未携带 token"));
          return;
      }
    });

    const timer = setTimeout(() => {
      expired = true;
      if (!settled) {
        settled = true;
        reject(new Error("登录超时(5 分钟),请在 chat 中输入 /login 重新发起登录"));
      }
      server.unref();
      staleCloseTimer = setTimeout(() => server.close(), staleCallbackGraceMs);
      staleCloseTimer.unref();
    }, loginTimeoutMs);

    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      const loginUrl = `${baseUrl}/login?redirect=${encodeURIComponent(`http://127.0.0.1:${port}/cb`)}`;
      console.log(`🔐 正在打开浏览器登录…\n   若未自动打开,请手动访问:\n   ${loginUrl}`);
      openBrowser(loginUrl);
    });
  });
}

// runLogin：CLI `login` 子命令入口。
export async function runLogin(): Promise<void> {
  // 前置检查:server 没起就别开浏览器(否则浏览器会落到 connection refused 页)。
  if (!(await checkServerReachable(apiBaseUrl))) {
    console.error(
      `❌ 无法连接 DeviceOps server (${apiBaseUrl})。\n` +
        `   请先启动 server,再重试 login:\n` +
        `     make dev            # 或\n` +
        `     ./bin/device-ctl serve --http-port 8080\n` +
        `   (如 server 在别处,设 DEVICEOPS_API_BASE_URL)`
    );
    process.exitCode = 1;
    return;
  }
  try {
    console.log("➡️  请在本次弹出的浏览器标签内完成登录(5 分钟内有效;勿用旧标签)。");
    await loginFlow();
    console.log(`✅ 登录成功,token 已保存到 ${tokenFile}`);
  } catch (e: any) {
    console.error(`❌ 登录失败: ${e?.message || e}`);
    process.exitCode = 1;
  }
}
