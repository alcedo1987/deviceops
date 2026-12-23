// ============================================================
// api-devices.ts - chat 只读设备工具（直连 HTTP API · Slice 1）
// ============================================================
// 取代 go-cli.ts 里的 8 个只读工具（execSync bin/device-ctl）。
// 数据全部来自 Go server /api/v1/ops/*，因此自动拿到正确的 online/offline
// （server 端已做判活派生 RV-21/22）。操作类见 api-actions、授权见 api-auth。
// ============================================================

import { Type } from "@sinclair/typebox";
import type { AgentTool } from "@mariozechner/pi-agent-core";
import { statusToChinese } from "@terminal-agent/core";
import { apiGet } from "./api-client.js";

// 统一把 execute 包一层：成功返回 JSON 文本，失败返回可读错误（chat 能看懂）。
function ok(data: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }], details: { ok: true } };
}
function fail(e: any) {
  return { content: [{ type: "text" as const, text: `查询失败：${e?.message || e}` }], details: { ok: false } };
}

function zhStatus(s: string): string {
  return statusToChinese[s as keyof typeof statusToChinese] || s;
}

// ─── 1. list_devices ──────────────────────────────────────
export function createApiListDevicesTool(): AgentTool {
  return {
    name: "list_devices",
    label: "查询设备列表",
    description: "查询和筛选设备列表，可按区域、状态、类型和关键字搜索。直连运维 API。",
    parameters: Type.Object({
      region: Type.Optional(Type.String({ description: "区域，如华东、华南、华北、西南、华中" })),
      status: Type.Optional(Type.String({ description: "设备状态: online/offline/error/maintenance" })),
      type: Type.Optional(Type.String({ description: "设备类型" })),
      keyword: Type.Optional(Type.String({ description: "设备名称或地址关键字" }))
    }),
    async execute(_id: string, input: any) {
      try {
        const data = await apiGet("/api/v1/ops/devices", input);
        const list = (data.devices || []).slice(0, 20).map((d: any) => ({
          设备编号: d.id,
          设备名称: d.name,
          区域: d.region,
          设备状态: zhStatus(d.status),
          固件: d.firmware,
          最后心跳: d.last_heartbeat
        }));
        return ok({ 摘要: `共 ${data.total} 台设备`, 设备列表: list });
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── 2. device_info ───────────────────────────────────────
export function createApiDeviceInfoTool(): AgentTool {
  return {
    name: "device_info",
    label: "查看设备详情",
    description: "查看单台设备详情及真实观测可用性；未采集或过期会明确显示 unavailable/stale。直连运维 API。",
    parameters: Type.Object({ device_id: Type.String({ description: "设备ID，如 DEV-001" }) }),
    async execute(_id: string, input: any) {
      try {
        const d = await apiGet(`/api/v1/ops/devices/${encodeURIComponent(input.device_id)}`);
        return ok({ ...d, 状态: zhStatus(d.status) });
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── 3. device_stats ──────────────────────────────────────
export function createApiDeviceStatsTool(): AgentTool {
  return {
    name: "device_stats",
    label: "查看设备统计",
    description: "查看时间窗内真实遥测样本；空窗或旧客户端会明确显示 unavailable。直连运维 API。",
    parameters: Type.Object({
      device_id: Type.String({ description: "设备ID" }),
      days: Type.Optional(Type.Number({ description: "统计天数，默认 7" }))
    }),
    async execute(_id: string, input: any) {
      try {
        return ok(await apiGet(`/api/v1/ops/devices/${encodeURIComponent(input.device_id)}/stats`, { days: input.days }));
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── 4. terminal_info ─────────────────────────────────────
export function createApiTerminalInfoTool(): AgentTool {
  return {
    name: "terminal_info",
    label: "查看终端硬件信息",
    description: "查看 agent 上报的真实 CPU/内存/存储/系统信息及 available/partial/unavailable/stale 状态。直连运维 API。",
    parameters: Type.Object({ device_id: Type.String({ description: "设备ID" }) }),
    async execute(_id: string, input: any) {
      try {
        return ok(await apiGet(`/api/v1/ops/devices/${encodeURIComponent(input.device_id)}/terminal`));
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── 5. terminal_network ──────────────────────────────────
export function createApiTerminalNetworkTool(): AgentTool {
  return {
    name: "terminal_network",
    label: "查看终端网络状态",
    description: "查看 agent 上报的真实网络指纹及 available/partial/unavailable/stale 状态，不补模拟信号/VPN。直连运维 API。",
    parameters: Type.Object({ device_id: Type.String({ description: "设备ID" }) }),
    async execute(_id: string, input: any) {
      try {
        return ok(await apiGet(`/api/v1/ops/devices/${encodeURIComponent(input.device_id)}/terminal/network`));
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── 6. device_logs ───────────────────────────────────────
export function createApiLogsTool(): AgentTool {
  return {
    name: "device_logs",
    label: "查看故障日志",
    description: "查询设备故障/事件日志，可按设备、严重程度、类型、时间筛选。直连运维 API。",
    parameters: Type.Object({
      device_id: Type.Optional(Type.String({ description: "设备ID" })),
      severity: Type.Optional(Type.String({ description: "严重程度: low/medium/high/critical" })),
      type: Type.Optional(Type.String({ description: "故障类型: hardware/software/network/medicine_stock" })),
      days: Type.Optional(Type.Number({ description: "最近几天" })),
      limit: Type.Optional(Type.Number({ description: "返回条数" }))
    }),
    async execute(_id: string, input: any) {
      try {
        return ok(await apiGet("/api/v1/ops/logs", input));
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── 7. monitor_status ────────────────────────────────────
export function createApiMonitorStatusTool(): AgentTool {
  return {
    name: "monitor_status",
    label: "设备状态概览",
    description: "查看全部设备的状态概览（在线/离线/故障/维护中计数）。直连运维 API。",
    parameters: Type.Object({}),
    async execute() {
      try {
        const d = await apiGet("/api/v1/ops/monitor/status");
        return ok({ 总数: d.total, 在线: d.online, 离线: d.offline, 故障: d.error, 维护中: d.maintenance });
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── 8. monitor_alerts ────────────────────────────────────
export function createApiMonitorAlertsTool(): AgentTool {
  return {
    name: "monitor_alerts",
    label: "查看告警",
    description: "查看高/严重级别告警，可按设备、严重程度筛选。直连运维 API。",
    parameters: Type.Object({
      device_id: Type.Optional(Type.String({ description: "设备ID" })),
      severity: Type.Optional(Type.String({ description: "严重程度: high/critical" })),
      limit: Type.Optional(Type.Number({ description: "返回条数" }))
    }),
    async execute(_id: string, input: any) {
      try {
        return ok(await apiGet("/api/v1/ops/monitor/alerts", input));
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// 8 个只读 API 工具（取代 go-cli 的只读工具）。
export function createApiReadTools(): AgentTool[] {
  return [
    createApiListDevicesTool(),
    createApiDeviceInfoTool(),
    createApiDeviceStatsTool(),
    createApiTerminalInfoTool(),
    createApiTerminalNetworkTool(),
    createApiLogsTool(),
    createApiMonitorStatusTool(),
    createApiMonitorAlertsTool()
  ];
}
