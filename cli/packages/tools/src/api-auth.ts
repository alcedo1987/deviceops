// ============================================================
// api-auth.ts - chat 授权管理工具（直连 HTTP API · Slice 3）
// ============================================================
// 取代 go-cli.ts 的 auth_whoami / auth_grant / auth_revoke。
// 注意：server 端这些端点目前是 stub（无持久化，对标原 CLI），见 RV-20260604-25。
// 本片迁完后 chat 全工具统一走 API，go-cli.ts 退役。
// ============================================================

import { Type } from "@sinclair/typebox";
import type { AgentTool } from "@mariozechner/pi-agent-core";
import { apiGet, apiPost } from "./api-client.js";

function ok(data: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }], details: { ok: true } };
}
function fail(e: any) {
  return { content: [{ type: "text" as const, text: `操作失败：${e?.message || e}` }], details: { ok: false } };
}

// ─── auth_whoami ──────────────────────────────────────────
export function createApiAuthWhoamiTool(): AgentTool {
  return {
    name: "auth_whoami",
    label: "查看当前用户",
    description: "查看当前登录用户信息（用户、角色、区域权限）。直连运维 API。",
    parameters: Type.Object({}),
    async execute() {
      try {
        return ok(await apiGet("/api/v1/ops/auth/whoami"));
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── auth_grant ───────────────────────────────────────────
export function createApiAuthGrantTool(): AgentTool {
  return {
    name: "auth_grant",
    label: "授权用户",
    description: "授权用户访问指定区域/设备/角色。user 必填。直连运维 API。",
    parameters: Type.Object({
      user: Type.String({ description: "目标用户ID（必填）" }),
      region: Type.Optional(Type.String({ description: "授权区域" })),
      device: Type.Optional(Type.String({ description: "授权设备ID" })),
      role: Type.Optional(Type.String({ description: "授权角色" }))
    }),
    async execute(_id: string, input: any) {
      try {
        return ok(await apiPost("/api/v1/ops/auth/grant", input));
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── auth_revoke ──────────────────────────────────────────
export function createApiAuthRevokeTool(): AgentTool {
  return {
    name: "auth_revoke",
    label: "撤销授权",
    description: "撤销用户的访问权限。user 必填。直连运维 API。",
    parameters: Type.Object({
      user: Type.String({ description: "目标用户ID（必填）" }),
      region: Type.Optional(Type.String({ description: "撤销区域" })),
      device: Type.Optional(Type.String({ description: "撤销设备ID" }))
    }),
    async execute(_id: string, input: any) {
      try {
        return ok(await apiPost("/api/v1/ops/auth/revoke", input));
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// 3 个授权 API 工具（取代 go-cli 的 auth 工具）。
export function createApiAuthTools(): AgentTool[] {
  return [createApiAuthWhoamiTool(), createApiAuthGrantTool(), createApiAuthRevokeTool()];
}
