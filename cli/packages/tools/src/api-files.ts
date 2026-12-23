import { Type } from "@sinclair/typebox";
import type { AgentTool } from "@mariozechner/pi-agent-core";
import { apiErrorDetails, apiGet } from "./api-client.js";

async function readFileCatalog(path: string, query?: Record<string, string | number | undefined>) {
  try {
    const data = await apiGet(path, query);
    return { content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }], details: { ok: true, data } };
  } catch (e) {
    return {
      content: [{ type: "text" as const, text: `文件查询失败：${e instanceof Error ? e.message : String(e)}` }],
      details: { ok: false, ...apiErrorDetails(e) }
    };
  }
}

export function createApiFileReadTools(): AgentTool[] {
  return [{
    name: "list_files",
    label: "查询文件目录",
    description: "读取当前人类会话可见的文件、分区、页码和总数。权限和范围以服务端返回为准。",
    parameters: Type.Object({
      file_type: Type.Optional(Type.String({ description: "按文件类型过滤" })),
      page: Type.Optional(Type.Integer({ minimum: 1, description: "页码，从 1 开始" })),
      page_size: Type.Optional(Type.Integer({ minimum: 1, maximum: 100, description: "每页数量" }))
    }, { additionalProperties: false }),
    async execute(_id, input) {
      const params = (input ?? {}) as { file_type?: string; page?: number; page_size?: number };
      return readFileCatalog("/api/v1/files", {
        file_type: params.file_type, page: params.page, page_size: params.page_size
      });
    }
  }, {
    name: "get_file",
    label: "查询文件详情",
    description: "按当前目录中的 file_id 查询文件元数据和分区。服务端对不可见或不存在的文件统一返回 404。",
    parameters: Type.Object({ file_id: Type.String({ description: "文件 ID" }) }, { additionalProperties: false }),
    async execute(_id, input) {
      const id = (input as { file_id?: unknown } | null)?.file_id;
      if (typeof id !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(id)) {
        return { content: [{ type: "text", text: "文件查询失败：请提供单个有效 file_id。" }], details: { ok: false } };
      }
      return readFileCatalog("/api/v1/files/" + encodeURIComponent(id));
    }
  }];
}
