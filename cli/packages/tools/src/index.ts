// ============================================================
// index.ts - 工具包入口
// ============================================================
// 全部 chat 工具已直连 Go server HTTP API（ADR-20260603-01 三切片完成）。
// 原 execSync bin/device-ctl 的 go-cli.ts 已退役删除。
// ============================================================
import type { AgentTool } from "@mariozechner/pi-agent-core";

// 直连 HTTP API 工具：只读（Slice 1）+ 操作（Slice 2）+ 授权（Slice 3）
export * from "./api-devices.js";
export * from "./api-actions.js";
export * from "./api-files.js";
export * from "./api-auth.js";
export * from "./api-p2p.js";
export * from "./render-report.js";
export * from "./open-dashboard.js";
export * from "./remote-desktop.js";
export * from "./enrollment.js";
export * from "./bootstrap-link.js";
export {
  apiGet,
  apiPost,
  apiBaseUrl,
  tokenFile,
  loadPersistedToken,
  savePersistedToken,
  deletePersistedToken,
} from "./api-client.js";

import { createApiFileReadTools } from "./api-files.js";
import { createApiReadTools } from "./api-devices.js";
import { createApiActionTools } from "./api-actions.js";
import { createApiAuthTools } from "./api-auth.js";
import { createApiP2PTools, createApiP2PWriteTools } from "./api-p2p.js";
import { createReportTools } from "./render-report.js";
import { createDashboardTools } from "./open-dashboard.js";
import { createRemoteDesktopTools } from "./remote-desktop.js";
import { createEnrollmentTools } from "./enrollment.js";
import { createBootstrapLinkTools } from "./bootstrap-link.js";

// 全部设备管理工具（只读 + 操作 + 授权 + P2P 只读 + P2P/分组写 + 统计网页渲染 + 实时大屏），
// 设备工具均直连 HTTP API;render_report 为纯本地渲染工具(ADR-20260613-03 S2);
// 浏览器确认并签发短时只读大屏。
export function createDeviceManagementTools(): AgentTool[] {
  return [
    ...createApiReadTools(),
    ...createApiFileReadTools(),
    ...createApiActionTools(),
    ...createApiAuthTools(),
    ...createApiP2PTools(),
    ...createApiP2PWriteTools(),
    ...createReportTools(),
    ...createDashboardTools(),
    ...createRemoteDesktopTools(),
    ...createEnrollmentTools(),
    ...createBootstrapLinkTools()
  ];
}

export { createIntelligenceTools, intelligenceURL } from "./intelligence.js";
