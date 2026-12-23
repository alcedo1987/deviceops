// ============================================================
// enrollment_chat.test.ts - chat 设备注册审批工具守卫
// ============================================================
// 覆盖:
//   - list_pending_enrollments 命中待审批列表端点并带默认 status=pending;
//   - approve/reject/revoke 写操作 confirm=false 只预览、不发请求;
//   - confirm=true 命中既有 ops API;
//   - viewer/降权 token 被服务端 403 时工具返回 ok=false;
//   - list_enrollment_keys 不暴露 installer key 明文。
// ============================================================

import assert from "node:assert/strict";
import { test, beforeEach, afterEach } from "node:test";
import { createDeviceManagementTools, createEnrollmentTools } from "@terminal-agent/tools";
import { SYSTEM_PROMPT } from "./prompts.js";

const realFetch = globalThis.fetch;
let calls: { url: string; method: string; body: any }[] = [];

function resp(obj: any, ok = true, status = 200) {
  return { ok, status, async text() { return JSON.stringify(obj); } } as any;
}

beforeEach(() => { calls = []; });
afterEach(() => { globalThis.fetch = realFetch; });

function tool(name: string) {
  return createEnrollmentTools().find((t) => t.name === name)!;
}

test("enrollment 工具注册到总工具集且无重名", () => {
  const names = createDeviceManagementTools().map((t) => t.name);
  for (const n of ["list_pending_enrollments", "approve_enrollment", "reject_enrollment", "revoke_enrollment", "list_enrollment_keys"]) {
    assert.ok(names.includes(n), `总工具集应包含 ${n}`);
  }
  assert.equal(new Set(names).size, names.length, "总工具集不应有重名工具");
});

test("list_pending_enrollments 默认查 status=pending 并返回关键字段", async () => {
  globalThis.fetch = (async (url: any, init: any) => {
    calls.push({ url: String(url), method: init?.method || "GET", body: undefined });
    return resp({
      enrollments: [{
        DeviceID: "mac-abc",
        ShortCode: "Q6D7-T9K7",
        BatchLabel: "batch-a",
        LabelKey: "site",
        LabelValue: "hospital-a",
        Platform: "macos",
        OSArch: "arm64",
        AgentVersion: "1.0.0",
        HardwareFingerprintHash: "1234567890abcdef",
        ClientIP: "127.0.0.1",
        Hostname: "ops-mac",
        FirstSeenAt: "2026-06-20T10:00:00Z"
      }],
      total: 1
    });
  }) as any;

  const res: any = await tool("list_pending_enrollments").execute("c1", { batch_label: "batch-a" });
  assert.equal(res.details.ok, true);
  assert.equal(calls.length, 1);
  assert.ok(calls[0].url.includes("/api/v1/ops/enrollments"), calls[0].url);
  assert.ok(calls[0].url.includes("status=pending"), "默认应查询 pending");
  assert.ok(calls[0].url.includes("batch_label=batch-a"), "应透传 batch_label 过滤");
  assert.match(res.content[0].text, /mac-abc/);
  assert.match(res.content[0].text, /Q6D7-T9K7/);
  assert.match(res.content[0].text, /hospital-a/);
});

test("approve/reject/revoke 未 confirm 时只返回预览且不发请求", async () => {
  globalThis.fetch = (async () => {
    throw new Error("preview mode must not call fetch");
  }) as any;

  const approve: any = await tool("approve_enrollment").execute("c2", { device_id: "dev-1" });
  const reject: any = await tool("reject_enrollment").execute("c3", { batch_label: "batch-a", reason: "误装" });
  const revoke: any = await tool("revoke_enrollment").execute("c4", { device_id: "dev-2", reason: "退场" });

  for (const res of [approve, reject, revoke]) {
    assert.equal(res.details.ok, true);
    assert.equal(res.details.preview, true);
    assert.match(res.content[0].text, /待确认\(未执行\)/);
  }
});

test("approve/reject/revoke confirm=true 命中既有 ops API", async () => {
  globalThis.fetch = (async (url: any, init: any) => {
    const body = init?.body ? JSON.parse(init.body) : undefined;
    calls.push({ url: String(url), method: init?.method || "GET", body });
    if (String(url).endsWith("/api/v1/ops/enrollments/approve")) return resp({ approved: 1 });
    if (String(url).endsWith("/api/v1/ops/enrollments/reject")) return resp({ rejected: 2 });
    if (String(url).includes("/api/v1/ops/enrollments/dev-3/revoke")) return resp({ revoked: true, device_id: "dev-3" });
    return resp({}, false, 404);
  }) as any;

  const approve: any = await tool("approve_enrollment").execute("c5", { device_id: "dev-1", confirm: true });
  const reject: any = await tool("reject_enrollment").execute("c6", { batch_label: "batch-a", reason: "误装", confirm: true });
  const revoke: any = await tool("revoke_enrollment").execute("c7", { device_id: "dev-3", reason: "退场", confirm: true });

  assert.equal(approve.details.ok, true);
  assert.equal(reject.details.ok, true);
  assert.equal(revoke.details.ok, true);
  assert.equal(calls.length, 3);
  assert.ok(calls[0].url.endsWith("/api/v1/ops/enrollments/approve"));
  assert.deepEqual(calls[0].body.device_ids, ["dev-1"]);
  assert.ok(calls[1].url.endsWith("/api/v1/ops/enrollments/reject"));
  assert.equal(calls[1].body.batch_label, "batch-a");
  assert.equal(calls[1].body.reason, "误装");
  assert.ok(calls[2].url.includes("/api/v1/ops/enrollments/dev-3/revoke"));
});

test("viewer 触发写端点 403 时工具返回 ok=false 且不吞错误", async () => {
  globalThis.fetch = (async (url: any, init: any) => {
    calls.push({ url: String(url), method: init?.method || "GET", body: init?.body ? JSON.parse(init.body) : undefined });
    return resp({ error: "FORBIDDEN", message: "无写操作权限（需 operator 或 admin 角色）" }, false, 403);
  }) as any;

  const res: any = await tool("approve_enrollment").execute("c8", { device_id: "dev-1", confirm: true });
  assert.equal(res.details.ok, false);
  assert.equal(calls.length, 1);
  assert.match(res.content[0].text, /权限|operator|admin/);
});

test("list_enrollment_keys 只读且脱敏 installer key 明文字段", async () => {
  globalThis.fetch = (async (url: any, init: any) => {
    calls.push({ url: String(url), method: init?.method || "GET", body: undefined });
    return resp({
      installer_key: "ik_secret_should_not_leak",
      installer_keys: [{
        id: "ik-demo",
        installer_key: "ik_nested_secret_should_not_leak",
        secret_plaintext: "plain",
        SecretHash: "hash",
        status: "active",
        expires_at: "2026-07-20T00:00:00Z",
        remaining_enrollments: 3,
        enroll_count: 1,
        batch_label: "batch-a"
      }]
    });
  }) as any;

  const res: any = await tool("list_enrollment_keys").execute("c9", { batch_label: "batch-a" });
  const rendered = JSON.stringify(res);
  assert.equal(res.details.ok, true);
  assert.ok(calls[0].url.includes("/api/v1/ops/enrollment-keys"), calls[0].url);
  assert.ok(calls[0].url.includes("batch_label=batch-a"), "应透传 key 过滤");
  assert.match(res.content[0].text, /ik-demo/);
  assert.doesNotMatch(rendered, /ik_secret_should_not_leak|ik_nested_secret_should_not_leak|plain|hash/);
});

test("SYSTEM_PROMPT 提示注册审批能力与明文密钥边界", () => {
  assert.match(SYSTEM_PROMPT, /设备注册审批|待审批/);
  assert.ok(SYSTEM_PROMPT.includes("list_pending_enrollments"), "提示词应提及 list_pending_enrollments");
  assert.ok(SYSTEM_PROMPT.includes("approve_enrollment") && SYSTEM_PROMPT.includes("reject_enrollment"), "提示词应提及审批/拒绝工具");
  assert.match(SYSTEM_PROMPT, /绝不回显 installer key 明文|密钥签发仍走 dashboard 或 CLI/);
});
