// ============================================================
// chat_source_guard.test.ts — RV-24 焊死守卫
// ============================================================
// 风险(RV-24,休眠):TS 内存 DeviceStore(@terminal-agent/core 的 store.ts/mock.ts)
// 没有 now-lastHeartbeat 判活;若哪天把 chat 工具链改回"接 DeviceStore 的 TS-store 工具",
// chat 会重现 stale-online,与 device-ctl/HTTP API 的派生状态再次漂移。
//
// 本守卫静态扫描 chat 实际装配的工具链(编译产物),断言:
//   - 不引用任何需要 DeviceStore 入参的 TS-store 工具工厂;
//   - 不在 chat 链里运行时实例化内存库(new DeviceStore / generateMockData);
//   - 仍走 api-* 直连 HTTP 工具(正源)。
// 允许:从 core 引入纯格式化 helper(如 statusToChinese)——它不带来数据来源漂移。
//
// 反转证明:把 agent.ts 改成 import + 装配任一 createXxxTool(store) 工厂,本测试应 FAIL。
// ============================================================

import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// 本测试运行于 packages/cli/dist/;扫描编译后的 chat 装配链。
const distDir = dirname(fileURLToPath(import.meta.url));
const toolsDist = join(distDir, "..", "..", "tools", "dist");

// chat 实际加载的文件:agent 装配 + 它装配的 api-* 工具(数据正源)。
const chatChainFiles = [
  join(distDir, "agent.js"),
  join(toolsDist, "index.js"),
  join(toolsDist, "api-files.js"),
  join(toolsDist, "bootstrap-link.js"),
  join(toolsDist, "api-devices.js"),
  join(toolsDist, "api-actions.js"),
  join(toolsDist, "api-auth.js"),
  join(toolsDist, "api-p2p.js"),
  join(toolsDist, "enrollment.js"),
  join(toolsDist, "remote-desktop.js"),
  join(toolsDist, "api-client.js"),
];

// 禁止符号:TS-store 工具工厂(均需 DeviceStore 入参)+ 内存库运行时实例化。
const FORBIDDEN: { pattern: RegExp; why: string }[] = [
  { pattern: /createListDevicesTool/, why: "TS-store 工具(需 DeviceStore,无判活)" },
  { pattern: /createDeviceStatusTool/, why: "TS-store 工具(需 DeviceStore,无判活)" },
  { pattern: /createRebootDeviceTool/, why: "TS-store 工具(需 DeviceStore,无判活)" },
  { pattern: /createDeviceStatsTool/, why: "TS-store 工具(需 DeviceStore,无判活)" },
  { pattern: /createDeviceLogsTool/, why: "TS-store 工具(需 DeviceStore,无判活)" },
  { pattern: /createUpdateConfigTool/, why: "TS-store 工具(需 DeviceStore,无判活)" },
  { pattern: /new\s+DeviceStore\b/, why: "运行时实例化 TS 内存库" },
  { pattern: /\bgenerateMockData\b/, why: "运行时种子 TS 内存库" },
];

test("chat 装配链不接 TS 内存 DeviceStore(RV-24 守卫)", () => {
  for (const file of chatChainFiles) {
    const src = readFileSync(file, "utf-8");
    for (const { pattern, why } of FORBIDDEN) {
      assert.ok(
        !pattern.test(src),
        `${file} 命中禁止符号 ${pattern}(${why})。chat 数据正源必须是 HTTP API,不得改回 TS-store 工具。`
      );
    }
  }
});

test("chat 通过统一注册入口装配直连 HTTP 工具(RV-24 正源)", () => {
  const agent = readFileSync(join(distDir, "agent.js"), "utf-8");
  const registry = readFileSync(join(toolsDist, "index.js"), "utf-8");
  assert.match(agent, /createDeviceManagementTools\(\)/);
  for (const factory of [
    "createApiReadTools",
    "createApiFileReadTools",
    "createApiActionTools",
    "createApiAuthTools",
    "createApiP2PWriteTools",
    "createEnrollmentTools",
    "createRemoteDesktopTools",
    "createBootstrapLinkTools"
  ]) {
    assert.ok(registry.includes(`...${factory}()`), `统一注册入口应装配 ${factory}(HTTP 直连正源)`);
  }
});
