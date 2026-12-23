import type { AgentTool } from "@mariozechner/pi-agent-core";
import { Type } from "@sinclair/typebox";

import { createSummaryReader } from "./intelligence-client.js";
export { intelligenceURL } from "./intelligence-client.js";

export function createIntelligenceTools(base: string, credential: string, request = fetch): AgentTool[] {
  const readSummary = createSummaryReader(base, credential, request);
  return [{
    name: "read_device_summary",
    label: "读取设备摘要",
    description: "读取服务端当前获准的单设备脱敏状态。",
    parameters: Type.Object({}, { additionalProperties: false }),
    async execute(_id, args, signal) {
      if (args === null || typeof args !== "object" || Object.keys(args).length !== 0) {
        throw new Error("摘要工具不接受目标或字段参数");
      }
      const summary = await readSummary(signal);
      return { content: [{ type: "text", text: JSON.stringify(summary) }], details: summary };
    },
  }];
}
