// ============================================================
// enrollment.ts - chat 设备注册审批入口
// ============================================================
// 薄封装既有 ops enrollment API:
//   - GET /api/v1/ops/enrollments
//   - POST /api/v1/ops/enrollments/approve|reject
//   - POST /api/v1/ops/enrollments/{device_id}/revoke
//   - GET /api/v1/ops/enrollment-keys
// 不创建/轮换 installer key,也不回显 installer key 明文。
// 写操作均带 confirm 护栏;服务端继续负责 operator/admin RBAC。
// ============================================================

import { Type } from "@sinclair/typebox";
import type { AgentTool } from "@mariozechner/pi-agent-core";
import { apiGet, apiPost } from "./api-client.js";

function result(text: string, details: Record<string, unknown>) {
  return { content: [{ type: "text" as const, text }], details };
}

function fail(action: string, e: any, extra: Record<string, unknown> = {}) {
  return result(`${action}失败：${e?.message || e}`, { ok: false, ...extra });
}

function preview(action: string, payload: unknown) {
  return result(
    `待确认(未执行)：${action}\n` +
      `将提交的内容:\n${JSON.stringify(payload, null, 2)}\n\n` +
      `请向用户复述以上内容并征得明确同意,然后以 confirm=true 重新调用本工具执行。`,
    { ok: true, preview: true, payload }
  );
}

function str(v: unknown): string {
  return v === undefined || v === null ? "" : String(v);
}

function pick(obj: any, ...keys: string[]): string {
  for (const k of keys) {
    const v = obj?.[k];
    if (v !== undefined && v !== null && String(v) !== "") return String(v);
  }
  return "";
}

function firstArray(data: any, key: string): any[] {
  const arr = data?.[key];
  return Array.isArray(arr) ? arr : [];
}

function queryFromInput(input: any, defaults: Record<string, string | number | undefined> = {}) {
  const query: Record<string, string | number | undefined> = { ...defaults };
  for (const [k, v] of Object.entries({
    status: input?.status,
    device_id: input?.device_id,
    installer_key_id: input?.installer_key_id,
    batch_label: input?.batch_label,
    label_key: input?.label_key,
    label_value: input?.label_value,
    limit: input?.limit
  })) {
    if (v !== undefined && v !== null && String(v) !== "") query[k] = v as string | number;
  }
  return query;
}

function selectorFromInput(input: any) {
  const ids: string[] = [];
  if (input?.device_id) ids.push(String(input.device_id));
  if (Array.isArray(input?.device_ids)) {
    for (const id of input.device_ids) {
      const s = String(id || "").trim();
      if (s) ids.push(s);
    }
  }
  return {
    device_ids: [...new Set(ids)],
    installer_key_id: str(input?.installer_key_id).trim(),
    batch_label: str(input?.batch_label).trim(),
    label_key: str(input?.label_key).trim(),
    label_value: str(input?.label_value).trim()
  };
}

function compactSelector(sel: ReturnType<typeof selectorFromInput>) {
  const body: Record<string, unknown> = {};
  if (sel.device_ids.length > 0) body.device_ids = sel.device_ids;
  if (sel.installer_key_id) body.installer_key_id = sel.installer_key_id;
  if (sel.batch_label) body.batch_label = sel.batch_label;
  if (sel.label_key) body.label_key = sel.label_key;
  if (sel.label_value) body.label_value = sel.label_value;
  return body;
}

function hasSelector(sel: ReturnType<typeof selectorFromInput>): boolean {
  return Object.keys(compactSelector(sel)).length > 0;
}

function enrollmentSummary(rec: any): Record<string, string> {
  const platform = pick(rec, "platform", "Platform");
  const osArch = pick(rec, "os_arch", "OSArch");
  const agent = pick(rec, "agent_version", "AgentVersion");
  const fp = pick(rec, "hardware_fingerprint_hash", "HardwareFingerprintHash");
  const hardware = [platform, osArch, agent, fp ? `hash=${fp.slice(0, 12)}` : ""].filter(Boolean).join(" / ");
  return {
    device_id: pick(rec, "device_id", "DeviceID"),
    short_code: pick(rec, "short_code", "ShortCode"),
    batch_label: pick(rec, "batch_label", "BatchLabel"),
    label: [pick(rec, "label_key", "LabelKey"), pick(rec, "label_value", "LabelValue")].filter(Boolean).join("="),
    hardware,
    client_ip: pick(rec, "client_ip", "ClientIP"),
    hostname: pick(rec, "hostname", "Hostname"),
    first_seen_at: pick(rec, "first_seen_at", "FirstSeenAt")
  };
}

function formatEnrollments(data: any): string {
  const rows = firstArray(data, "enrollments").map(enrollmentSummary);
  if (rows.length === 0) return "没有匹配的设备注册记录。";
  return rows.map((r, i) => {
    return [
      `${i + 1}. ${r.device_id || "(无 device_id)"}  短码:${r.short_code || "-"}`,
      `   批次/label:${r.batch_label || "-"} / ${r.label || "-"}`,
      `   硬件:${r.hardware || "-"}  IP:${r.client_ip || "-"}  主机名:${r.hostname || "-"}`,
      `   首次时间:${r.first_seen_at || "-"}`
    ].join("\n");
  }).join("\n");
}

function sanitizeInstallerKeyData(data: any): any {
  if (Array.isArray(data)) return data.map(sanitizeInstallerKeyData);
  if (!data || typeof data !== "object") return data;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(data)) {
    const lower = k.toLowerCase();
    if (
      lower === "installer_key" ||
      lower === "secret" ||
      lower === "secret_plaintext" ||
      lower === "secretcipher" ||
      lower === "secret_cipher" ||
      lower === "secrethash" ||
      lower === "secret_hash" ||
      lower === "raw"
    ) {
      continue;
    }
    out[k] = sanitizeInstallerKeyData(v);
  }
  return out;
}

function formatInstallerKeys(data: any): string {
  const keys = firstArray(data, "installer_keys");
  if (keys.length === 0) return "没有匹配的装机密钥记录。";
  return keys.map((k: any, i: number) => {
    const id = pick(k, "id", "ID");
    const status = pick(k, "status", "Status");
    const expires = pick(k, "expires_at", "ExpiresAt") || "无固定过期时间";
    const remaining = pick(k, "remaining_enrollments", "RemainingEnrollments") || "不限";
    const enrolled = pick(k, "enroll_count", "EnrollCount") || "0";
    const batch = pick(k, "batch_label", "BatchLabel") || "-";
    const label = [pick(k, "label_key", "LabelKey"), pick(k, "label_value", "LabelValue")].filter(Boolean).join("=") || "-";
    return `${i + 1}. ${id}  状态:${status || "-"}  TTL/过期:${expires}  余量:${remaining}  已注册:${enrolled}  批次/label:${batch} / ${label}`;
  }).join("\n");
}

export function createListPendingEnrollmentsTool(): AgentTool {
  return {
    name: "list_pending_enrollments",
    label: "待审批注册",
    description:
      "列出待审批设备注册记录。默认 status=pending,返回 device_id、短码、批次/label、硬件摘要、IP、主机名、首次时间。" +
      "可按 batch_label 或 label_key+label_value 过滤。只读,viewer 可用。",
    parameters: Type.Object({
      batch_label: Type.Optional(Type.String({ description: "按批次过滤" })),
      label_key: Type.Optional(Type.String({ description: "按标签 key 过滤,需配合 label_value" })),
      label_value: Type.Optional(Type.String({ description: "按标签 value 过滤,需配合 label_key" })),
      limit: Type.Optional(Type.Integer({ description: "最多返回条数" }))
    }),
    async execute(_id: string, input: any) {
      try {
        const data = await apiGet("/api/v1/ops/enrollments", queryFromInput(input, { status: "pending", limit: input?.limit ?? 20 }));
        return result(formatEnrollments(data), { ok: true, data });
      } catch (e) {
        return fail("查询待审批注册", e);
      }
    }
  };
}

export function createApproveEnrollmentTool(): AgentTool {
  return {
    name: "approve_enrollment",
    label: "通过注册",
    description:
      "审批通过待注册设备。高影响写操作:必须先不带 confirm 查看预览,向用户确认后再 confirm=true 执行。" +
      "可按 device_id/device_ids 精确审批,也可按 installer_key_id、batch_label 或 label_key+label_value 批量审批。需 operator+ 权限。",
    parameters: Type.Object({
      device_id: Type.Optional(Type.String({ description: "单台设备 id" })),
      device_ids: Type.Optional(Type.Array(Type.String({ description: "设备 id" }))),
      installer_key_id: Type.Optional(Type.String({ description: "按 installer key id 批量选择" })),
      batch_label: Type.Optional(Type.String({ description: "按批次批量选择" })),
      label_key: Type.Optional(Type.String({ description: "按标签 key 批量选择,需配合 label_value" })),
      label_value: Type.Optional(Type.String({ description: "按标签 value 批量选择,需配合 label_key" })),
      confirm: Type.Optional(Type.Boolean({ description: "确认执行;false/不填则只返回预览" }))
    }),
    async execute(_id: string, input: any) {
      const sel = selectorFromInput(input);
      if (!hasSelector(sel)) return result("审批失败：必须指定 device_id/device_ids、installer_key_id、batch_label 或 label 选择器。", { ok: false });
      const body = compactSelector(sel);
      if (input?.confirm !== true) return preview("审批通过设备注册", body);
      try {
        const data = await apiPost("/api/v1/ops/enrollments/approve", body);
        return result(`已提交审批通过请求: ${JSON.stringify(data, null, 2)}`, { ok: true, data });
      } catch (e) {
        return fail("审批通过注册", e, { selector: body });
      }
    }
  };
}

export function createRejectEnrollmentTool(): AgentTool {
  return {
    name: "reject_enrollment",
    label: "拒绝注册",
    description:
      "拒绝待注册设备。高影响写操作:必须先不带 confirm 查看预览,向用户确认后再 confirm=true 执行。" +
      "可按 device_id/device_ids 精确拒绝,也可按 installer_key_id、batch_label 或 label_key+label_value 批量拒绝。需 operator+ 权限。",
    parameters: Type.Object({
      device_id: Type.Optional(Type.String({ description: "单台设备 id" })),
      device_ids: Type.Optional(Type.Array(Type.String({ description: "设备 id" }))),
      installer_key_id: Type.Optional(Type.String({ description: "按 installer key id 批量选择" })),
      batch_label: Type.Optional(Type.String({ description: "按批次批量选择" })),
      label_key: Type.Optional(Type.String({ description: "按标签 key 批量选择,需配合 label_value" })),
      label_value: Type.Optional(Type.String({ description: "按标签 value 批量选择,需配合 label_key" })),
      reason: Type.Optional(Type.String({ description: "拒绝原因" })),
      confirm: Type.Optional(Type.Boolean({ description: "确认执行;false/不填则只返回预览" }))
    }),
    async execute(_id: string, input: any) {
      const sel = selectorFromInput(input);
      if (!hasSelector(sel)) return result("拒绝失败：必须指定 device_id/device_ids、installer_key_id、batch_label 或 label 选择器。", { ok: false });
      const body = { ...compactSelector(sel), reason: input?.reason || "" };
      if (input?.confirm !== true) return preview("拒绝设备注册", body);
      try {
        const data = await apiPost("/api/v1/ops/enrollments/reject", body);
        return result(`已提交拒绝注册请求: ${JSON.stringify(data, null, 2)}`, { ok: true, data });
      } catch (e) {
        return fail("拒绝注册", e, { selector: body });
      }
    }
  };
}

export function createRevokeEnrollmentTool(): AgentTool {
  return {
    name: "revoke_enrollment",
    label: "吊销注册",
    description:
      "吊销 active 设备注册,会使该设备 token 失效。高影响写操作:必须先不带 confirm 查看预览,向用户确认后再 confirm=true 执行。需 operator+ 权限。",
    parameters: Type.Object({
      device_id: Type.String({ description: "要吊销的 active 设备 id" }),
      reason: Type.Optional(Type.String({ description: "吊销原因" })),
      confirm: Type.Optional(Type.Boolean({ description: "确认执行;false/不填则只返回预览" }))
    }),
    async execute(_id: string, input: any) {
      const deviceID = str(input?.device_id).trim();
      if (!deviceID) return result("吊销失败：必须指定 device_id。", { ok: false });
      const body = { reason: input?.reason || "" };
      if (input?.confirm !== true) return preview(`吊销 active 设备注册 ${deviceID}`, { device_id: deviceID, ...body });
      try {
        const data = await apiPost(`/api/v1/ops/enrollments/${encodeURIComponent(deviceID)}/revoke`, body);
        return result(`已提交吊销请求: ${JSON.stringify(data, null, 2)}`, { ok: true, data });
      } catch (e) {
        return fail("吊销注册", e, { device_id: deviceID });
      }
    }
  };
}

export function createListEnrollmentKeysTool(): AgentTool {
  return {
    name: "list_enrollment_keys",
    label: "装机密钥列表",
    description:
      "只读列出装机密钥的 TTL/配额余量/状态/已注册数,可按 batch_label 或 label_key+label_value 过滤。" +
      "安全边界:chat 不创建、不轮换 installer key,也绝不返回 installer key 明文。",
    parameters: Type.Object({
      id: Type.Optional(Type.String({ description: "按 key id 过滤" })),
      batch_label: Type.Optional(Type.String({ description: "按批次过滤" })),
      label_key: Type.Optional(Type.String({ description: "按标签 key 过滤,需配合 label_value" })),
      label_value: Type.Optional(Type.String({ description: "按标签 value 过滤,需配合 label_key" })),
      revoked: Type.Optional(Type.Boolean({ description: "是否包含/筛选 revoked;不填由后端默认" })),
      limit: Type.Optional(Type.Integer({ description: "最多返回条数" }))
    }),
    async execute(_id: string, input: any) {
      try {
        const data = await apiGet("/api/v1/ops/enrollment-keys", {
          id: input?.id,
          batch_label: input?.batch_label,
          label_key: input?.label_key,
          label_value: input?.label_value,
          revoked: input?.revoked === undefined ? undefined : String(!!input.revoked),
          limit: input?.limit ?? 20
        });
        const sanitized = sanitizeInstallerKeyData(data);
        return result(formatInstallerKeys(sanitized), { ok: true, data: sanitized });
      } catch (e) {
        return fail("查询装机密钥", e);
      }
    }
  };
}

export function createCreateInstallerKeyTool(): AgentTool {
  return {
    name: "create_installer_key",
    label: "创建装机密钥",
    description:
      "创建装机密钥(installer key),供签发引导链接 / 设备自助注册用。高影响写操作(铸出密钥):" +
      "必须先不带 confirm 查看预览,向用户确认后再 confirm=true 执行。需 operator+ 权限。" +
      "安全边界:chat **绝不回显 installer key 明文**,只返回 key_id 与元数据 —— 用 key_id 直接签引导链接即可;" +
      "若需明文做手工/静态装机,走 dashboard 或 CLI。轮换 key 仍走 dashboard/CLI。",
    parameters: Type.Object({
      batch_label: Type.Optional(Type.String({ description: "批次标签,如 win11-test" })),
      label_key: Type.Optional(Type.String({ description: "注册成功后写入设备的标签 key" })),
      label_value: Type.Optional(Type.String({ description: "标签 value,需配合 label_key" })),
      ttl_hours: Type.Optional(Type.Integer({ description: "有效期(小时),默认 720(30 天)" })),
      max_enrollments: Type.Optional(Type.Integer({ description: "最大注册次数,0=不限;现场建议按设备数给" })),
      require_approval: Type.Optional(Type.Boolean({ description: "注册后进入 pending 需人工审批(默认 false 自动 active)" })),
      confirm: Type.Optional(Type.Boolean({ description: "确认执行;false/不填则只返回预览" }))
    }),
    async execute(_id: string, input: any) {
      const body: Record<string, unknown> = {};
      if (str(input?.batch_label).trim()) body.batch_label = str(input.batch_label).trim();
      if (str(input?.label_key).trim()) body.label_key = str(input.label_key).trim();
      if (str(input?.label_value).trim()) body.label_value = str(input.label_value).trim();
      const ttlHours = input?.ttl_hours;
      if (ttlHours !== undefined && ttlHours !== null && `${ttlHours}` !== "") body.ttl_seconds = Number(ttlHours) * 3600;
      const maxEnroll = input?.max_enrollments;
      if (maxEnroll !== undefined && maxEnroll !== null && `${maxEnroll}` !== "") body.max_enrollments = Number(maxEnroll);
      if (input?.require_approval !== undefined) body.require_approval = !!input.require_approval;
      if (input?.confirm !== true) return preview("创建装机密钥", body);
      try {
        const data = await apiPost("/api/v1/ops/enrollment-keys", body);
        // 只取 DTO + 脱敏,绝不把顶层 installer_key 明文带进结果。
        const key = sanitizeInstallerKeyData(data?.key ?? data);
        const id = pick(key, "id", "ID");
        const expires = pick(key, "expires_at", "ExpiresAt") || "(默认 TTL)";
        const remaining = pick(key, "remaining_enrollments", "RemainingEnrollments") || "不限";
        const batch = pick(key, "batch_label", "BatchLabel") || "-";
        const approval = pick(key, "require_approval", "RequireApproval") === "true" ? "manual(需审批)" : "auto";
        return result(
          `已创建装机密钥:\n  key_id : ${id}\n  批次:${batch}  审批:${approval}  配额余量:${remaining}  过期:${expires}\n\n` +
            `installer_key 明文未在 chat 回显(安全边界)。可直接用此 key_id 调 create_bootstrap_link 签发引导链接;` +
            `若需明文做手工/静态装机,走 dashboard 或 CLI。`,
          { ok: true, data: { key } }
        );
      } catch (e) {
        return fail("创建装机密钥", e, { payload: body });
      }
    }
  };
}

export function createEnrollmentTools(): AgentTool[] {
  return [
    createListPendingEnrollmentsTool(),
    createApproveEnrollmentTool(),
    createRejectEnrollmentTool(),
    createRevokeEnrollmentTool(),
    createListEnrollmentKeysTool(),
    createCreateInstallerKeyTool()
  ];
}
