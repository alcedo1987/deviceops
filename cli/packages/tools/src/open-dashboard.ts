import { Type } from "@sinclair/typebox";
import type { AgentTool } from "@mariozechner/pi-agent-core";
import { apiBaseUrl } from "./api-client.js";
import { openInBrowser } from "./render-report.js";

export const DASHBOARD_PAGES = ["tasks", "p2p", "enrollments", "enrollment-keys"] as const;

export function normalizePage(p: unknown): string | undefined {
  if (typeof p !== "string") return undefined;
  const name = p.toLowerCase().trim();
  return (DASHBOARD_PAGES as readonly string[]).includes(name) ? name : undefined;
}

// No API token, password, nonce or user-controlled redirect goes into the link.
export function dashboardRequestURL(base: string, page: unknown) {
  const url = new URL(base);
  if (!["https:", "http:"].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
    throw new Error("请检查 DeviceOps API 地址");
  }
  url.pathname = url.pathname.replace(/\/+$/, "") + "/dashboard/share-request";
  url.searchParams.set("page", normalizePage(page) ?? "tasks");
  return url.href;
}

function result(text: string, details: Record<string, unknown>) {
  return { content: [{ type: "text" as const, text }], details };
}

export function createOpenDashboardTool(): AgentTool {
  return {
    name: "open_dashboard",
    label: "实时大屏",
    description: "打开浏览器确认页，人工登录并确认后由服务端按范围签发短时 viewer 只读大屏，每 10 秒刷新。" +
      "支持 tasks、p2p、enrollments 和 enrollment-keys。审批等写操作请单独登录控制台，受 RBAC 约束。" +
      "仅持续监看使用本工具，静态快照使用 render_report。",
    parameters: Type.Object({ page: Type.Optional(Type.String({ description: "tasks / p2p / enrollments / enrollment-keys" })) }),
    async execute(_id: string, input: any) {
      if (String(input?.page ?? "").trim().toLowerCase() === "bandwidth") {
        return result("全局汇总需要显式全范围人工账号登录 Dashboard 查看。", { ok: false });
      }
      try {
        const url = dashboardRequestURL(apiBaseUrl, input?.page);
        const opened = openInBrowser(url);
        return result((opened ? "已打开大屏确认页。" : "请手动打开大屏确认页。") +
          "在浏览器登录并确认后即可查看 15 分钟的只读大屏。\n" + url, { ok: true, url, opened });
      } catch {
        return result("打开大屏确认页失败，请检查 API 地址和浏览器设置。", { ok: false });
      }
    },
  };
}

export function createDashboardTools(): AgentTool[] {
  return [createOpenDashboardTool()];
}
