// ============================================================
// api-actions.ts - chat 操作类设备工具（直连 HTTP API · Slice 2）
// ============================================================
// 取代 go-cli.ts 的 reboot / firmware_check / firmware_upgrade / batch_reboot
// （execSync bin/device-ctl）。写操作 POST 到 /api/v1/ops/*，server 入队指令。
// 危险操作（reboot / batch_reboot）的描述里提示需先与用户确认;批量重启在
// server 侧还有 confirm 护栏（confirm=false 会返回预览，工具把说明回给 chat）。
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

// ─── reboot_device（危险）──────────────────────────────────
export function createApiRebootTool(): AgentTool {
  return {
    name: "reboot_device",
    label: "重启设备",
    description: "重启单台设备（危险操作，请先向用户确认设备 ID 再调用）。设备需在线。直连运维 API。",
    parameters: Type.Object({
      device_id: Type.String({ description: "设备ID" }),
      force: Type.Optional(Type.Boolean({ description: "强制重启" }))
    }),
    async execute(_id: string, input: any) {
      try {
        return ok(await apiPost(`/api/v1/ops/devices/${encodeURIComponent(input.device_id)}/reboot`, { force: !!input.force }));
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── firmware_check（只读扫描）─────────────────────────────
export function createApiFirmwareCheckTool(): AgentTool {
  return {
    name: "firmware_check",
    label: "检查固件更新",
    description: "扫描设备固件版本，列出可升级的设备（可按区域筛选）。直连运维 API。",
    parameters: Type.Object({ region: Type.Optional(Type.String({ description: "按区域筛选" })) }),
    async execute(_id: string, input: any) {
      try {
        return ok(await apiGet("/api/v1/ops/firmware/check", input));
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── firmware_upgrade ─────────────────────────────────────
export function createApiFirmwareUpgradeTool(): AgentTool {
  return {
    name: "firmware_upgrade",
    label: "升级固件",
    description: "升级单台设备固件（设备需在线）。目标版本只由服务端平台 firmware catalog 决定；未登记真实 adapter 的平台会拒绝请求。直连运维 API。",
    parameters: Type.Object({
      device_id: Type.String({ description: "设备ID" }),
      schedule: Type.Optional(Type.String({ description: "计划升级时间，如 02:00" }))
    }),
    async execute(_id: string, input: any) {
      try {
        return ok(
          await apiPost(`/api/v1/ops/devices/${encodeURIComponent(input.device_id)}/firmware/upgrade`, {
            schedule: input.schedule
          })
        );
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── batch_reboot（危险 · 需 confirm）──────────────────────
export function createApiBatchRebootTool(): AgentTool {
  return {
    name: "batch_reboot",
    label: "批量重启",
    description:
      "按区域批量重启在线设备（高危）。必须指定 region;先以 confirm=false 调用查看将影响的设备数,向用户确认后再以 confirm=true 执行。直连运维 API。",
    parameters: Type.Object({
      region: Type.String({ description: "目标区域（必填）" }),
      confirm: Type.Optional(Type.Boolean({ description: "确认执行;false/不填则只返回预览" }))
    }),
    async execute(_id: string, input: any) {
      try {
        return ok(await apiPost("/api/v1/ops/batch/reboot", { region: input.region, confirm: !!input.confirm }));
      } catch (e) {
        // confirm=false 时 server 返回 400 + 预览说明，会走到这里，原样回给 chat。
        return fail(e);
      }
    }
  };
}

// 4 个操作类 API 工具（取代 go-cli 同名操作工具）。
export function createApiActionTools(): AgentTool[] {
  return [
    createApiRebootTool(),
    createApiFirmwareCheckTool(),
    createApiFirmwareUpgradeTool(),
    createApiBatchRebootTool()
  ];
}
