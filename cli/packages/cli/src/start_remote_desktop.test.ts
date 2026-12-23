// ============================================================
// start_remote_desktop.test.ts — S2b chat 远程桌面入口守卫（ADR-20260614-04 D5）
// ============================================================
// 守卫 start_remote_desktop 工具:
//   - 走服务端强制两步(发起 /sessions → confirm 带 challenge_id)→ 返回绝对会话 URL + 有效期;
//   - 非 operator(服务端 403)→ 工具不抛、返回 ok=false 可读错误,且【不】进入 confirm 步(反转 guard);
//   - headless(DEVICEOPS_NO_BROWSER=1)→ 不弹窗,opened=false,回退打印 URL;
//   - 缺 device_id / confirm 缺 connect_url → ok=false;
//   - SYSTEM_PROMPT 含远程/远控→start_remote_desktop 且与 open_dashboard 边界清晰。
//
// 反转证明:若工具跳过 confirm 直接返回,「两次 fetch + confirm 带 challenge_id」一条立即 FAIL。
// ============================================================

process.env.DEVICEOPS_NO_BROWSER = "1";

import assert from "node:assert/strict";
import { test, beforeEach, afterEach } from "node:test";
import { createRemoteDesktopTools, apiBaseUrl } from "@terminal-agent/tools";
import { SYSTEM_PROMPT } from "./prompts.js";

const realFetch = globalThis.fetch;
let calls: { url: string; body: any }[] = [];

function resp(obj: any, ok = true, status = 200) {
  return { ok, status, async text() { return JSON.stringify(obj); } } as any;
}

// 正常两步:发起返回 challenge,confirm 返回 connect_url。
function stubTwoStep() {
  calls = [];
  globalThis.fetch = (async (url: any, init: any) => {
    const u = String(url);
    const body = init?.body ? JSON.parse(init.body) : undefined;
    calls.push({ url: u, body });
    if (u.endsWith("/api/v1/remote-desktop/sessions")) {
      return resp({ session_id: "sess-1", challenge_id: "chal-1", status: "pending" });
    }
    if (/\/api\/v1\/remote-desktop\/sessions\/.+\/confirm$/.test(u)) {
      return resp({ session_id: "sess-1", status: "active", connect_url: "/remote-desktop/connect?grant=nonce-xyz", expires_in_seconds: 900 });
    }
    return resp({}, false, 404);
  }) as any;
}

beforeEach(() => { calls = []; });
afterEach(() => { globalThis.fetch = realFetch; });

function tool() {
  return createRemoteDesktopTools().find((t) => t.name === "start_remote_desktop")!;
}

// ─── 两步流程 → 绝对 URL + 有效期 ─────────────────────────
test("start_remote_desktop 走两步(发起+confirm)并返回绝对 URL + 有效期", async () => {
  stubTwoStep();
  const res: any = await tool().execute("c1", { device_id: "DEV-001" });

  assert.equal(calls.length, 2, "应两步:发起 + confirm");
  assert.ok(calls[0].url.endsWith("/api/v1/remote-desktop/sessions"), "第一步应 POST /sessions");
  assert.equal(calls[0].body.device_id, "DEV-001", "发起应带 device_id");
  assert.equal(calls[0].body.entry, "chat", "入口应标 chat");
  assert.ok(/\/sessions\/sess-1\/confirm$/.test(calls[1].url), "第二步应 confirm 该 session");
  assert.equal(calls[1].body.challenge_id, "chal-1", "confirm 应带 challenge_id(二次确认护栏)");

  assert.equal(res.details.ok, true);
  assert.equal(res.details.url, apiBaseUrl + "/remote-desktop/connect?grant=nonce-xyz", "应拼成绝对 connect_url");
  assert.ok(/^https?:\/\//i.test(res.details.url), "URL 应以 http(s):// 开头");
  assert.ok(/15 分钟/.test(res.content[0].text), "应转告有效期约 15 分钟");
});

// ─── 非 operator(服务端 403)→ ok=false 且不进 confirm ─────
test("非 operator 发起被服务端 403 拒,工具 ok=false 且不进入 confirm", async () => {
  calls = [];
  globalThis.fetch = (async (url: any, init: any) => {
    const u = String(url);
    calls.push({ url: u, body: init?.body ? JSON.parse(init.body) : undefined });
    if (u.endsWith("/api/v1/remote-desktop/sessions")) {
      return resp({ error: "FORBIDDEN", message: "无写操作权限（需 operator 或 admin 角色）" }, false, 403);
    }
    return resp({}, false, 500);
  }) as any;

  const res: any = await tool().execute("c2", { device_id: "DEV-001" });
  assert.equal(res.details.ok, false, "越权应 ok=false 而非抛出");
  assert.ok(/失败|权限/.test(res.content[0].text), "应给出可读中文错误");
  // 反转 guard:发起被拒后不应再走 confirm
  assert.equal(calls.length, 1, "403 后不应进入 confirm 步");
});

// ─── headless 兜底:不弹窗,回退 URL 文字 ───────────────────
test("headless(DEVICEOPS_NO_BROWSER=1)下不弹窗,opened=false 且回退打印 URL", async () => {
  stubTwoStep();
  const res: any = await tool().execute("c3", { device_id: "DEV-001" });
  assert.equal(res.details.ok, true);
  assert.equal(res.details.opened, false, "headless 下不应唤起浏览器");
  assert.ok(res.content[0].text.includes(apiBaseUrl + "/remote-desktop/connect?grant=nonce-xyz"), "回退文案应含可手动打开的 URL");
});

// ─── 缺 device_id / confirm 缺 connect_url → ok=false ──────
test("缺 device_id → ok=false 且不发请求", async () => {
  stubTwoStep();
  const res: any = await tool().execute("c4", {});
  assert.equal(res.details.ok, false, "缺 device_id 应 ok=false");
  assert.equal(calls.length, 0, "缺 device_id 不应发任何请求");
});

test("confirm 未返回 connect_url → ok=false", async () => {
  calls = [];
  globalThis.fetch = (async (url: any, init: any) => {
    const u = String(url);
    calls.push({ url: u, body: init?.body ? JSON.parse(init.body) : undefined });
    if (u.endsWith("/api/v1/remote-desktop/sessions")) {
      return resp({ session_id: "s", challenge_id: "c" });
    }
    return resp({ session_id: "s", status: "active" }); // confirm 无 connect_url
  }) as any;
  const res: any = await tool().execute("c5", { device_id: "DEV-001" });
  assert.equal(res.details.ok, false, "confirm 缺 connect_url 应 ok=false");
});

// ─── SYSTEM_PROMPT 分流规则 ───────────────────────────────
test("SYSTEM_PROMPT 含远程/远控→start_remote_desktop 且与 open_dashboard 边界清晰", () => {
  assert.ok(SYSTEM_PROMPT.includes("start_remote_desktop"), "提示词应提及 start_remote_desktop 工具");
  assert.ok(/远程桌面|远控|远程上/.test(SYSTEM_PROMPT), "提示词应含远程/远控触发语");
  // 与 open_dashboard 边界:同段须点名两者区分(只读看 vs 真桌面控制)
  assert.ok(
    SYSTEM_PROMPT.includes("open_dashboard") && /真桌面控制|键鼠|高危/.test(SYSTEM_PROMPT),
    "提示词应说清 open_dashboard(只读看)与 start_remote_desktop(真控制)边界"
  );
});
