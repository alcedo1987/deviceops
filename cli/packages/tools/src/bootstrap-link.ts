// ============================================================
// bootstrap-link.ts - chat 签发/管理 D2 装机引导链接
// ============================================================
// 薄封装既有 ops 引导链接 API:
//   - POST /api/v1/ops/bootstrap-links            （签发,operator+）
//   - GET  /api/v1/ops/bootstrap-links            （列出,只读）
//   - POST /api/v1/ops/bootstrap-links/{id}/revoke（吊销,operator+）
// 安全边界:
//   - 签发返回的一次性 URL 是凭据,只应交给现场装机人员;短 TTL + 限量 + 可吊销 + 审计。
//   - list 只回元数据,绝不含 token / installer_key 明文。
//   - 写操作(签发/吊销)带 preview/confirm 护栏;服务端继续负责 operator/admin RBAC。
// ============================================================

import { Type } from "@sinclair/typebox";
import type { AgentTool } from "@mariozechner/pi-agent-core";
import { apiErrorDetails, apiGet, apiPost, apiUpload, DeviceOpsAPIError } from "./api-client.js";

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

function formatBootstrapLinks(data: any): string {
  const rows = firstArray(data, "bootstrap_links");
  if (rows.length === 0) return "没有匹配的引导链接。";
  return rows
    .map((l: any, i: number) => {
      const id = pick(l, "id", "ID");
      const status = pick(l, "status", "Status");
      const ik = pick(l, "installer_key_id", "InstallerKeyID");
      const host = pick(l, "server_host", "ServerHost") || "-";
      const fid = pick(l, "file_id", "FileID") || "(无,预填 answer 模式)";
      const max = pick(l, "max_uses", "MaxUses") || "0";
      const used = pick(l, "use_count", "UseCount") || "0";
      const remain = pick(l, "remaining_uses", "RemainingUses");
      const expires = pick(l, "expires_at", "ExpiresAt") || "无固定过期";
      return [
        `${i + 1}. ${id}  状态:${status || "-"}  installer_key:${ik}`,
        `   server_host:${host}  套件 file_id:${fid}`,
        `   用量:${used}/${max === "0" ? "不限" : max}${remain ? ` 余${remain}` : ""}  过期:${expires}`
      ].join("\n");
    })
    .join("\n");
}

// 签发后渲染:把一次性 URL 显著呈现,并强调它是凭据。
function formatCreated(data: any): string {
  const url = pick(data, "bootstrap_url");
  const link = (data && (data.link || data.Link)) || {};
  const id = pick(link, "id", "ID");
  const expires = pick(link, "expires_at", "ExpiresAt") || "(按默认 TTL)";
  const max = pick(link, "max_uses", "MaxUses") || "0";
  return [
    `已签发引导链接(一次性,仅此一次显示):`,
    ``,
    `  ${url}`,
    ``,
    `link_id:${id}  过期:${expires}  最大使用:${max === "0" ? "不限" : max}`,
    ``,
    `⚠ 安全:该 URL 即凭据 —— 只发给现场装机人员,勿群发/勿留痕;` +
      `泄露请用 revoke_bootstrap_link 立刻吊销。生产环境此链接须经 HTTPS 下发。`
  ].join("\n");
}

export function createCreateBootstrapLinkTool(): AgentTool {
  return {
    name: "create_bootstrap_link",
    label: "签发引导链接",
    description:
      "签发 D2 装机引导链接:现场拉一个 URL 即得装机配置(自助注册免填 installer_key)。" +
      "高影响写操作(会铸出一次性凭据):必须先不带 confirm 查看预览,向用户确认后再 confirm=true 执行。" +
      "需显式全范围 operator 或 admin。绑定 legacy_global 或 global_shared 套件 file_id 则现场拉到自包含 install-device-agent.cmd(双击即装);" +
      "不绑则拉到预填 device-agent.answer。server_host 必填(设备侧要连的网关/服务地址,如 gateway.example.com)。",
    parameters: Type.Object({
      installer_key_id: Type.String({ description: "绑定的 installer key id(必填)" }),
      server_host: Type.String({ description: "设备连接的 server host(写进装机配置,如 gateway.example.com;必填)" }),
      server_port: Type.Optional(Type.Integer({ description: "设备连接端口,默认设备端 9090" })),
      use_tls: Type.Optional(Type.Boolean({ description: "设备连接是否启用 TLS" })),
      file_id: Type.Optional(Type.String({ description: "可用于装机的全局私有或共享套件 file_id，留空使用预填 answer 模式" })),
      ttl_seconds: Type.Optional(Type.Integer({ description: "链接有效期秒数,默认 7200(2h)" })),
      max_uses: Type.Optional(Type.Integer({ description: "最大使用次数,0=不限;现场建议给小额度" })),
      confirm: Type.Optional(Type.Boolean({ description: "确认执行;false/不填则只返回预览" }))
    }),
    async execute(_id: string, input: any) {
      const ik = str(input?.installer_key_id).trim();
      const host = str(input?.server_host).trim();
      if (!ik) return result("签发失败：必须指定 installer_key_id。", { ok: false });
      if (!host) {
        return result(
          "签发失败：必须指定 server_host(设备侧要连的服务地址,如 gateway.example.com)。" +
            "chat 经 localhost 调用,留空会默认成 127.0.0.1,装到设备上连不通。",
          { ok: false }
        );
      }
      const body: Record<string, unknown> = { installer_key_id: ik, server_host: host };
      if (input?.server_port !== undefined && input?.server_port !== null && `${input.server_port}` !== "")
        body.server_port = Number(input.server_port);
      if (input?.use_tls !== undefined) body.use_tls = !!input.use_tls;
      if (str(input?.file_id).trim()) body.file_id = str(input.file_id).trim();
      if (input?.ttl_seconds !== undefined && input?.ttl_seconds !== null && `${input.ttl_seconds}` !== "")
        body.ttl_seconds = Number(input.ttl_seconds);
      if (input?.max_uses !== undefined && input?.max_uses !== null && `${input.max_uses}` !== "")
        body.max_uses = Number(input.max_uses);

      if (input?.confirm !== true) return preview("签发装机引导链接", body);
      try {
        const data = await apiPost("/api/v1/ops/bootstrap-links", body);
        // details 里带 url 供程序化使用,但提示文案已强调它是凭据。
        return result(formatCreated(data), { ok: true, data });
      } catch (e) {
        return fail("签发引导链接", e, { payload: body });
      }
    }
  };
}

export function createListBootstrapLinksTool(): AgentTool {
  return {
    name: "list_bootstrap_links",
    label: "引导链接列表",
    description:
      "只读列出 D2 装机引导链接的状态/绑定 installer_key/server_host/套件/用量/过期。" +
      "安全边界:绝不返回链接 token 明文或 installer_key 明文,只回元数据。",
    parameters: Type.Object({
      installer_key_id: Type.Optional(Type.String({ description: "按 installer key id 过滤" })),
      revoked: Type.Optional(Type.Boolean({ description: "是否筛选 revoked;不填由后端默认(不含已吊销)" })),
      limit: Type.Optional(Type.Integer({ description: "最多返回条数" }))
    }),
    async execute(_id: string, input: any) {
      try {
        const data = await apiGet("/api/v1/ops/bootstrap-links", {
          installer_key_id: input?.installer_key_id,
          revoked: input?.revoked === undefined ? undefined : String(!!input.revoked),
          limit: input?.limit ?? 20
        });
        return result(formatBootstrapLinks(data), { ok: true, data });
      } catch (e) {
        return fail("查询引导链接", e);
      }
    }
  };
}

export function createRevokeBootstrapLinkTool(): AgentTool {
  return {
    name: "revoke_bootstrap_link",
    label: "吊销引导链接",
    description:
      "立刻吊销一条装机引导链接(吊销后该 URL 拉取一律拒绝)。" +
      "高影响写操作:必须先不带 confirm 查看预览,向用户确认后再 confirm=true 执行。需显式全范围 operator 或 admin。",
    parameters: Type.Object({
      link_id: Type.String({ description: "要吊销的引导链接 id(形如 bl_xxx)" }),
      reason: Type.Optional(Type.String({ description: "吊销原因" })),
      confirm: Type.Optional(Type.Boolean({ description: "确认执行;false/不填则只返回预览" }))
    }),
    async execute(_id: string, input: any) {
      const linkID = str(input?.link_id).trim();
      if (!linkID) return result("吊销失败：必须指定 link_id。", { ok: false });
      const body = { reason: input?.reason || "" };
      if (input?.confirm !== true) return preview(`吊销引导链接 ${linkID}`, { link_id: linkID, ...body });
      try {
        const data = await apiPost(`/api/v1/ops/bootstrap-links/${encodeURIComponent(linkID)}/revoke`, body);
        return result(`已提交吊销请求: ${JSON.stringify(data, null, 2)}`, { ok: true, data });
      } catch (e) {
        return fail("吊销引导链接", e, { link_id: linkID });
      }
    }
  };
}

export function createUploadPackageTool(): AgentTool {
  return {
    name: "upload_package",
    label: "上传文件或装机套件",
    description:
      "使用人类运维会话上传已有本地文件并返回 file_id。先预览，用户明确同意后再 confirm=true。 " +
      "受限写账号须显式选择 restricted 并填已授权分区键值。显式全范围写账号可选择 global_shared，省略范围由服务端按 legacy_global 处理。 " +
      "装机链接只能绑定 legacy_global 或 global_shared 的套件 ZIP。",
    parameters: Type.Object({
      file_path: Type.String({ description: "本机待上传文件的路径" }),
      file_type: Type.Optional(Type.String({ description: "文件类型 apk / system / windows_app，默认 system" })),
      scope_mode: Type.Optional(Type.Union([
        Type.Literal("restricted"), Type.Literal("global_shared"), Type.Literal("legacy_global")
      ], { description: "分区、受控共享或全局私有。省略只兼容全范围人工写账号" })),
      scope_key: Type.Optional(Type.String({ description: "restricted 所需的已授权维度键" })),
      scope_value: Type.Optional(Type.String({ description: "restricted 所需的已授权维度值" })),
      confirm: Type.Optional(Type.Boolean({ description: "明确确认后才读取本地文件并上传" }))
    }),
    async execute(_id: string, input: any) {
      const filePath = str(input?.file_path).trim();
      if (!filePath) return result("上传失败：必须指定 file_path。", { ok: false });
      const mode = input?.scope_mode;
      const key = input?.scope_key;
      const value = input?.scope_value;
      const fields: Record<string, string> = { file_type: str(input?.file_type).trim() || "system" };
      if (mode === "restricted") {
        if (typeof key !== "string" || !key.trim() || key !== key.trim() ||
            typeof value !== "string" || !value.trim() || value !== value.trim()) {
          return result("上传失败：restricted 需要显式 scope_key 和 scope_value，且两者不能有首尾空白。", { ok: false });
        }
        fields.scope_key = key;
        fields.scope_value = value;
      } else if ((mode !== undefined && mode !== "global_shared" && mode !== "legacy_global") ||
          key !== undefined || value !== undefined) {
        return result("上传失败：分区键值须与 scope_mode=restricted 一起提交。全局文件只需选择 global_shared 或 legacy_global。", { ok: false });
      }
      if (mode !== undefined) fields.scope_mode = mode;

      if (input?.confirm !== true) {
        const action = mode === undefined ? "上传文件（省略范围时由服务端按 legacy_global 裁决）" : "上传文件";
        return preview(action, { file_path: filePath, ...fields });
      }
      try {
        const data = await apiUpload("/api/v1/files/upload", filePath, fields);
        const mode = pick(data, "scope_mode");
        const partition = mode === "restricted"
          ? ` (${pick(data, "scope_key")}=${pick(data, "scope_value")})`
          : "";
        const lines = [
          `已上传文件。file_id=${pick(data, "file_id", "FileID")}`,
          `文件 ${pick(data, "file_name", "FileName")}，大小 ${pick(data, "file_size", "FileSize")}，SHA-256 ${pick(data, "sha256", "SHA256")}`
        ];
        if (mode) lines.push(`文件范围 ${mode}${partition}`);
        if (mode === "restricted") {
          lines.push("发布目标需匹配此分区。装机链接仅可绑定 legacy_global 或 global_shared。");
        } else if (mode === "legacy_global" || mode === "global_shared") {
          lines.push("如文件为装机套件 ZIP，可在 create_bootstrap_link 中填写该 file_id。");
        }
        return result(lines.join("\n"), { ok: true, data });
      } catch (e) {
        const hint = e instanceof DeviceOpsAPIError && (e.status === 400 || e.status === 403)
          ? "受限写账号请提供 scope_mode=restricted、获授权的 scope_key 与 scope_value。全局文件仅显式全范围写账号可上传。"
          : "";
        return result(`上传失败：${e instanceof Error ? e.message : String(e)}${hint ? `\n${hint}` : ""}`,
          { ok: false, ...apiErrorDetails(e) });
      }
    }
  };
}

export function createBootstrapLinkTools(): AgentTool[] {
  return [
    createUploadPackageTool(),
    createCreateBootstrapLinkTool(),
    createListBootstrapLinksTool(),
    createRevokeBootstrapLinkTool()
  ];
}
