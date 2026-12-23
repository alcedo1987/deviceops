// ============================================================
// api-p2p.ts - chat P2P 只读可视化工具（直连 HTTP API · ADR-20260613-02 S1）
// ============================================================
// 让 chat 能自然语言回答：P2P 命中率/省了多少流量、某设备生效的 P2P 策略、
// 有哪些策略、某设备的分组标签。全部 apiGet 既有只读端点，报表由后端强制应用人工账号权限。
// 数据正源是 HTTP API（不接 TS 内存 DeviceStore,受 RV-24 守卫保护）。
// ============================================================

import { Type } from "@sinclair/typebox";
import type { AgentTool } from "@mariozechner/pi-agent-core";
import { apiErrorDetails, apiGet, apiPost, DeviceOpsAPIError } from "./api-client.js";

function ok(data: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }], details: { ok: true } };
}
function fail(e: any) {
  return { content: [{ type: "text" as const, text: `查询失败：${e?.message || e}` }], details: { ok: false } };
}

// 写工具确认护栏(TS 侧):confirm!==true 时只回预览、不发请求,
// 把"将要做什么"原样交给 chat,要求其向用户确认后再以 confirm=true 重调。
function preview(action: string, payload: unknown) {
  return {
    content: [
      {
        type: "text" as const,
        text:
          `⚠️ 待确认(未执行)：${action}\n` +
          `将提交的内容:\n${JSON.stringify(payload, null, 2)}\n\n` +
          `请向用户复述以上内容并征得明确同意,然后以 confirm=true 重新调用本工具执行。`
      }
    ],
    details: { ok: true, preview: true }
  };
}

// ─── p2p_report：命中率 / 省流量 / 蜂窝守门 ─────────────────
export function createApiP2PReportTool(): AgentTool {
  return {
    name: "p2p_report",
    label: "P2P 监控报表",
    description:
      "查询时间窗内的 P2P KPI：命中率、各完成路径(p2p_primary/web_seed_primary/http_fallback/老端)、" +
      "省流量(精确 saved_bytes_exact + 估算 saved_bytes_estimate)、蜂窝上传守门(应≈0,非零=违例)。服务端按当前人工账号授权统计；省略标签会查询该账号的授权范围，标签筛选仅支持已授权的值。",
    parameters: Type.Object({
      from: Type.Optional(Type.String({ description: "起点 RFC3339(如 2026-06-01T00:00:00Z),缺省过去 24 小时" })),
      to: Type.Optional(Type.String({ description: "终点 RFC3339,缺省当前" })),
      label_key: Type.Optional(Type.String({ description: "按标签过滤的 key,如 客户/lan(需配合 label_value)" })),
      label_value: Type.Optional(Type.String({ description: "标签 value,如 医院A" }))
    }),
    async execute(_id: string, input: any) {
      try {
        const query: Record<string, string | undefined> = { from: input.from, to: input.to };
        const key = input.label_key?.trim();
        const value = input.label_value?.trim();
        if (!key || !value) {
          if (input.label_key !== undefined || input.label_value !== undefined) {
            return fail("label_key 和 label_value 必须成对填写且不能为空");
          }
        } else {
          query[`label.${key}`] = value;
        }
        return ok(await apiGet("/api/v1/reports/p2p", query));
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── p2p_policy_list：列出所有 P2P 策略 ────────────────────
export function createApiP2PPolicyListTool(): AgentTool {
  return {
    name: "p2p_policy_list",
    label: "P2P 策略列表",
    description: "列出所有 P2P 策略(标签选择器 + 网络 + 优先级 + 字段)。直连运维 API。",
    parameters: Type.Object({}),
    async execute() {
      try {
        return ok(await apiGet("/api/v1/ops/p2p/policies"));
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── p2p_policy_resolve：某设备最终生效的 P2P 策略 ─────────
export function createApiP2PResolveTool(): AgentTool {
  return {
    name: "p2p_policy_resolve",
    label: "设备 P2P 有效策略",
    description:
      "查询某设备经标签选择器+网络+优先级合并后**最终生效**的 P2P 策略(p2p_enabled/做种/上传/蜂窝等)。直连运维 API。",
    parameters: Type.Object({
      device_id: Type.String({ description: "设备ID" })
    }),
    async execute(_id: string, input: any) {
      try {
        return ok(await apiGet(`/api/v1/ops/p2p/resolve/${encodeURIComponent(input.device_id)}`));
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── device_grouping：某设备的分组标签 ─────────────────────
export function createApiDeviceGroupingTool(): AgentTool {
  return {
    name: "device_grouping",
    label: "设备分组标签",
    description: "查询某设备的分组信息:标签(客户/城市/站点/region/lan/role 等)、自由 tags、所属项目。直连运维 API。",
    parameters: Type.Object({
      device_id: Type.String({ description: "设备ID" })
    }),
    async execute(_id: string, input: any) {
      try {
        return ok(await apiGet(`/api/v1/ops/grouping/devices/${encodeURIComponent(input.device_id)}`));
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ════════════════════════════════════════════════════════════
// 写工具(ADR-20260613-02 S2)— 全部带 confirm 护栏,默认只预览
// ════════════════════════════════════════════════════════════

// ─── grouping_batch_label：批量给设备打标签(危险·需 confirm)──
export function createApiBatchLabelTool(): AgentTool {
  return {
    name: "grouping_batch_label",
    label: "批量打标签",
    description:
      "给一批设备批量打/改一个分组标签(如 客户=医院A、lan=hosp-a-lan)。可按设备ID列表或筛选条件选目标。" +
      "高危:会改变设备分组,进而影响 P2P 策略命中。必须先以 confirm 不填查看将提交内容,向用户确认后再 confirm=true 执行。直连运维 API。",
    parameters: Type.Object({
      key: Type.String({ description: "标签 key,如 客户/lan/region/role" }),
      value: Type.String({ description: "标签 value,如 医院A" }),
      device_ids: Type.Optional(Type.Array(Type.String(), { description: "目标设备ID列表(与 filters 二选一)" })),
      filter_region: Type.Optional(Type.String({ description: "按区域筛选目标(filters 方式)" })),
      filter_status: Type.Optional(Type.String({ description: "按状态筛选目标:online/offline" })),
      locked: Type.Optional(Type.Boolean({ description: "锁定该标签(禁止设备自报覆盖)" })),
      confirm: Type.Optional(Type.Boolean({ description: "确认执行;false/不填则只返回预览" }))
    }),
    async execute(_id: string, input: any) {
      try {
        const body: any = { key: input.key, value: input.value, source: "chat", locked: !!input.locked };
        if (Array.isArray(input.device_ids) && input.device_ids.length > 0) {
          body.device_ids = input.device_ids;
        } else {
          const filters: any = {};
          if (input.filter_region) filters.region = input.filter_region;
          if (input.filter_status) filters.status = input.filter_status;
          body.filters = filters;
        }
        if (input.confirm !== true) return preview(`批量打标签 ${input.key}=${input.value}`, body);
        return ok(await apiPost("/api/v1/ops/grouping/batch-label", body));
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── p2p_policy_create：新建 P2P 策略(危险·需 confirm)────────
export function createApiP2PPolicyCreateTool(): AgentTool {
  return {
    name: "p2p_policy_create",
    label: "新建 P2P 策略",
    description:
      "新建一条 P2P 策略:按标签选择器(如 客户=医院A)+网络命中设备,设置 P2P/做种/上传开关与限速。" +
      "典型用法:给某客户配「禁蜂窝上传」=cellular_seeding_enabled:false。高危:影响真实设备 P2P 行为。" +
      "必须先以 confirm 不填查看将提交内容,向用户确认后再 confirm=true 执行。直连运维 API。",
    parameters: Type.Object({
      name: Type.String({ description: "策略名" }),
      priority: Type.Optional(Type.Integer({ description: "优先级(大者优先合并),缺省 0" })),
      network: Type.Optional(Type.String({ description: "命中网络:any/wifi/cellular/lan,缺省 any" })),
      selector_key: Type.Optional(Type.String({ description: "标签选择器 key(配合 selector_value);不填=全体" })),
      selector_value: Type.Optional(Type.String({ description: "标签选择器 value,如 医院A" })),
      p2p_enabled: Type.Optional(Type.Boolean({ description: "是否启用 P2P" })),
      seeding_enabled: Type.Optional(Type.Boolean({ description: "是否做种(上传)" })),
      cellular_seeding_enabled: Type.Optional(Type.Boolean({ description: "蜂窝下是否允许上传(禁蜂窝上传=false)" })),
      lan_upload_enabled: Type.Optional(Type.Boolean({ description: "局域网内是否上传" })),
      wan_upload_enabled: Type.Optional(Type.Boolean({ description: "公网是否上传" })),
      max_upload_kbps: Type.Optional(Type.Integer({ description: "上传限速 KB/s(0=不限)" })),
      seeding_ttl_seconds: Type.Optional(Type.Integer({ description: "做种存活秒数" })),
      confirm: Type.Optional(Type.Boolean({ description: "确认执行;false/不填则只返回预览" }))
    }),
    async execute(_id: string, input: any) {
      try {
        const config: any = {};
        for (const k of [
          "p2p_enabled",
          "seeding_enabled",
          "cellular_seeding_enabled",
          "lan_upload_enabled",
          "wan_upload_enabled",
          "max_upload_kbps",
          "seeding_ttl_seconds"
        ]) {
          if (input[k] !== undefined) config[k] = input[k];
        }
        const body: any = {
          name: input.name,
          priority: input.priority ?? 0,
          network: input.network || "any",
          enabled: true,
          config
        };
        if (input.selector_key && input.selector_value) {
          body.selectors = [{ key: input.selector_key, value: input.selector_value }];
        }
        if (input.confirm !== true) return preview(`新建 P2P 策略「${input.name}」`, body);
        return ok(await apiPost("/api/v1/ops/p2p/policies", body));
      } catch (e) {
        return fail(e);
      }
    }
  };
}

// ─── release_create：创建发布任务(最高危·需 confirm)─────────
export function createApiReleaseCreateTool(): AgentTool {
  return {
    name: "release_create",
    label: "创建发布任务",
    description:
      "创建分批发布草稿并可能触发种子预取。文件须可见且可关联，调用者权限须覆盖全部目标（含候选种子），分区文件须匹配设备标签。" +
      "最高危:会向真实设备下发软件/固件。需 operator+ 权限。必须先以 confirm 不填查看将提交内容,向用户确认后再 confirm=true 执行。直连运维 API。",
    parameters: Type.Object({
      name: Type.String({ description: "发布任务名" }),
      file_id: Type.String({ description: "list_files 或 get_file 返回且当前账号可关联的 file_id" }),
      file_type: Type.String({ description: "必须与文件登记类型一致，如 apk / system / windows_app" }),
      target_type: Type.String({ description: "目标选择维度:all/region/ids/label/tags" }),
      target_value: Type.Optional(Type.String({ description: "目标值;target_type=all 时留空,label 形如 客户=医院A,ids 为逗号分隔" })),
      description: Type.Optional(Type.String({ description: "发布说明" })),
      batch_size: Type.Optional(Type.Integer({ description: "每批设备数,缺省 100" })),
      batch_interval_minutes: Type.Optional(Type.Integer({ description: "批次间隔分钟" })),
      confirm: Type.Optional(Type.Boolean({ description: "确认执行;false/不填则只返回预览" }))
    }),
    async execute(_id: string, input: any) {
      try {
        const body: any = {
          name: input.name,
          description: input.description || "",
          file_id: input.file_id,
          file_type: input.file_type,
          target: { type: input.target_type, value: input.target_value || "" },
          strategy: "manual",
          batch_size: input.batch_size ?? 100,
          batch_interval_minutes: input.batch_interval_minutes ?? 0
        };
        if (input.confirm !== true) {
          return preview(`创建发布任务「${input.name}」→ ${input.target_type}:${input.target_value || "全部"}`, body);
        }
        return ok(await apiPost("/api/v1/releases", body));
      } catch (e) {
        const hints: Record<number, string> = {
          400: "请核对登记的 file_type 和目标参数。",
          403: "请核对全部目标、候选种子及文件分区的授权。",
          404: "请从当前账号可见的文件目录重新选择 file_id。"
        };
        const hint = e instanceof DeviceOpsAPIError ? hints[e.status] : undefined;
        return {
          content: [{ type: "text" as const, text: `创建发布失败：${e instanceof Error ? e.message : String(e)}${hint ? `\n${hint}` : ""}` }],
          details: { ok: false, ...apiErrorDetails(e) }
        };
      }
    }
  };
}

// 8 read + 4 action + 3 auth 之外,新增 4 个 P2P 只读工具(ADR-20260613-02 S1)。
export function createApiP2PTools(): AgentTool[] {
  return [
    createApiP2PReportTool(),
    createApiP2PPolicyListTool(),
    createApiP2PResolveTool(),
    createApiDeviceGroupingTool()
  ];
}

// P2P/分组写工具(ADR-20260613-02 S2),全部带 confirm 护栏。
export function createApiP2PWriteTools(): AgentTool[] {
  return [createApiBatchLabelTool(), createApiP2PPolicyCreateTool(), createApiReleaseCreateTool()];
}
