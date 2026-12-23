// ============================================================
// remote-desktop.ts - chat 远程桌面入口（S2b · ADR-20260614-04 D5 / ADR-20260614-03 D2）
// ============================================================
// 工具 start_remote_desktop:operator+ 自然语言"远程上 device-xxx 桌面/远控"时,走 S1 服务端
// 强制两步闸 —— 发起(POST /sessions)拿 challenge → confirm(带 challenge)签发会话 → 唤起浏览器
// 打开 connect_url 进 Guacamole。confirm 即工具的二次确认护栏(高危),前端弹窗仅 UX。
//
// 安全:operator+ + 标签 scope 由服务端 RBAC 强制(viewer/越权 → 403,工具如实转告);
//      会话短 token 不入响应体(经 nonce→HttpOnly cookie);本工具只转开 backend 返回的 connect_url。
// 与 open_dashboard 区别:open_dashboard 是只读看大屏;start_remote_desktop 是【真桌面控制】(键鼠生效),高危。
// ============================================================

import { Type } from "@sinclair/typebox";
import type { AgentTool } from "@mariozechner/pi-agent-core";
import { apiPost, apiBaseUrl } from "./api-client.js";
import { openInBrowser } from "./render-report.js";

function result(text: string, details: Record<string, unknown>) {
  return { content: [{ type: "text" as const, text }], details };
}

// expires_in_seconds → "约 N 分钟"文案(缺省按 15min)。
function expiresMinutesText(sec: unknown): string {
  const n = Number(sec);
  if (Number.isFinite(n) && n > 0) return `约 ${Math.round(n / 60)} 分钟`;
  return "约 15 分钟";
}

export function createStartRemoteDesktopTool(): AgentTool {
  return {
    name: "start_remote_desktop",
    label: "远程桌面",
    description:
      "对一台 Windows 终端发起【远程桌面 / 远控】,在浏览器内真实控制其桌面(键鼠生效)。" +
      "高危操作:你将能实际操作该终端,终端会显示\"正在被远程控制\"提示,全过程被审计。" +
      "调用前必须先与用户明确确认要远控哪台设备(device_id)且已获授权;不要在用户只是查询状态时调用。" +
      "需 operator+ 权限与对该设备的标签授权(由服务端强制,越权会被拒)。" +
      "工具内部走服务端强制两步确认(发起→confirm),confirm 即二次确认护栏;成功后唤起浏览器进入 Guacamole 会话页," +
      "并返回会话链接与有效期(默认约 15 分钟)。无浏览器(headless/SSH)时回退打印链接,你照实转告。" +
      "与 open_dashboard 区别:open_dashboard 只是只读看监控大屏;start_remote_desktop 是真桌面控制,仅在用户明确要\"远程/远控/上桌面操作\"时用。",
    parameters: Type.Object({
      device_id: Type.String({ description: "目标终端设备 id,如 DEV-001(必填)" }),
    }),
    async execute(_id: string, input: any) {
      const deviceID = String(input?.device_id || "").trim();
      if (!deviceID) {
        return result("发起远程桌面失败:必须指定 device_id(目标终端)。", { ok: false });
      }
      try {
        // 第一步:发起(服务端校验 operator+ + 标签 scope;越权 → 抛错带可读 message)。
        const init = await apiPost("/api/v1/remote-desktop/sessions", { device_id: deviceID, entry: "chat" });
        const sessionID = String(init?.session_id || "");
        const challengeID = String(init?.challenge_id || "");
        if (!sessionID || !challengeID) {
          return result("发起远程桌面失败:发起端点未返回 session_id/challenge_id。", { ok: false });
        }
        // 第二步:confirm(二次确认护栏,带 challenge_id)→ 签发会话 + connect_url。
        const conf = await apiPost(
          `/api/v1/remote-desktop/sessions/${encodeURIComponent(sessionID)}/confirm`,
          { challenge_id: challengeID }
        );
        const rel = String(conf?.connect_url || "");
        if (!rel) {
          return result("发起远程桌面失败:confirm 未返回 connect_url。", { ok: false });
        }
        const absUrl = /^https?:\/\//i.test(rel) ? rel : apiBaseUrl + rel;
        const validFor = expiresMinutesText(conf?.expires_in_seconds);
        const opened = openInBrowser(absUrl); // 复用跨平台唤起 + headless 兜底

        if (opened) {
          return result(
            `已对 ${deviceID} 发起远程桌面并在浏览器打开会话(真实控制其桌面,键鼠生效):${absUrl}\n` +
              `会话有效期${validFor};终端会显示"正在被远程控制",全过程被审计。结束请关闭会话页或让我帮你结束。`,
            { ok: true, device_id: deviceID, session_id: sessionID, url: absUrl, opened: true, expires_in_seconds: conf?.expires_in_seconds }
          );
        }
        // headless(DEVICEOPS_NO_BROWSER / 无 DISPLAY)兜底:打印 URL 文字。
        return result(
          `已对 ${deviceID} 发起远程桌面会话(当前环境无法自动开浏览器,可能是 headless/SSH)。请手动打开:\n` +
            `${absUrl}\n会话有效期${validFor};终端会显示"正在被远程控制",全过程被审计。`,
          { ok: true, device_id: deviceID, session_id: sessionID, url: absUrl, opened: false, expires_in_seconds: conf?.expires_in_seconds }
        );
      } catch (e: any) {
        return result(`发起远程桌面失败:${e?.message || e}`, { ok: false, device_id: deviceID });
      }
    },
  };
}

// 远程桌面工具集(S2b),目前仅 start_remote_desktop 一个。
export function createRemoteDesktopTools(): AgentTool[] {
  return [createStartRemoteDesktopTool()];
}
