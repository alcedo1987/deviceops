// ============================================================
// agent.ts - Agent 组装层（Go CLI 版本）
// ============================================================
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Agent } from "@mariozechner/pi-agent-core";
import { getModel, getEnvApiKey, type KnownProvider } from "@mariozechner/pi-ai";
import { createDeviceManagementTools } from "@terminal-agent/tools";
import { SYSTEM_PROMPT } from "./prompts.js";
import { buildSkillSnapshot, createReadTool, type SkillsConfig } from "./skills.js";
import { redactDebugValue } from "./debug-redaction.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

import type { AgentTool } from "@mariozechner/pi-agent-core";

export function resolveLLMCredentials(provider = process.env.LLM_PROVIDER?.trim() || "openrouter") {
  const apiKey = process.env.LLM_API_KEY?.trim() || getEnvApiKey(provider as KnownProvider)?.trim() || undefined;
  return { provider, apiKey };
}

// Keep these display names aligned with pi-ai's getEnvApiKey. Resolution stays in pi-ai.
const providerKeyNames = new Map<string, string>([
  ["amazon-bedrock", "AWS_BEARER_TOKEN_BEDROCK（或配置 AWS 凭据）"],
  ["anthropic", "ANTHROPIC_API_KEY / ANTHROPIC_OAUTH_TOKEN"],
  ["azure-openai-responses", "AZURE_OPENAI_API_KEY"],
  ["cerebras", "CEREBRAS_API_KEY"],
  ["github-copilot", "COPILOT_GITHUB_TOKEN / GH_TOKEN / GITHUB_TOKEN"],
  ["google", "GEMINI_API_KEY"],
  ["google-vertex", "GOOGLE_CLOUD_API_KEY（或配置 Google ADC）"],
  ["groq", "GROQ_API_KEY"],
  ["huggingface", "HF_TOKEN"],
  ["kimi-coding", "KIMI_API_KEY"],
  ["minimax", "MINIMAX_API_KEY"],
  ["minimax-cn", "MINIMAX_CN_API_KEY"],
  ["mistral", "MISTRAL_API_KEY"],
  ["openai", "OPENAI_API_KEY"],
  ["opencode", "OPENCODE_API_KEY"],
  ["opencode-go", "OPENCODE_API_KEY"],
  ["openrouter", "OPENROUTER_API_KEY"],
  ["vercel-ai-gateway", "AI_GATEWAY_API_KEY"],
  ["xai", "XAI_API_KEY"],
  ["zai", "ZAI_API_KEY"],
]);

export function llmKeySetupHint(provider: string): string {
  const providerKey = providerKeyNames.get(provider);
  const keyNames = providerKey ? `LLM_API_KEY 或 ${providerKey}` : "LLM_API_KEY";
  return `请设置 ${keyNames}。自建或 OpenAI 兼容端点还需设置 LLM_BASE_URL。`;
}

export async function createTerminalAgent(skillsConfig?: SkillsConfig, intelligenceTools?: AgentTool[]) {
  const workspaceDir = path.resolve(__dirname, "..", "..", "..");

  if (intelligenceTools) {
    return assembleAgent("你是只读运维助手。根据授权摘要解释状态，后续操作由运维人员在 Dashboard 处理。", intelligenceTools);
  }

  console.log("🔍 扫描技能目录...");
  const snapshot = await buildSkillSnapshot(workspaceDir, skillsConfig);

  const fullPrompt = SYSTEM_PROMPT + (snapshot.prompt ? "\n\n" + snapshot.prompt : "");

  const apiTools = createDeviceManagementTools();
  const readTool = createReadTool(path.join(workspaceDir, "skills"));
  const skillTools = snapshot.skills.flatMap(s => s.tools);
  const allTools = [...apiTools, readTool, ...skillTools];

  const totalSkills = snapshot.skills.length;
  console.log(`✅ ${totalSkills} 个技能, ${allTools.length} 个工具 (snapshot: ${snapshot.version})\n`);

  return assembleAgent(fullPrompt, allTools);
}

function assembleAgent(fullPrompt: string, allTools: AgentTool[]) {
  const { provider } = resolveLLMCredentials();
  const modelId = process.env.LLM_MODEL || "xiaomi/mimo-v2-pro";
  const baseUrlOverride = process.env.LLM_BASE_URL?.trim();

  // 先取 pi-ai 内置注册表 model;不在表里则需 LLM_BASE_URL,手搓一个 OpenAI 兼容 model 兜底
  let model: any;
  try {
    model = getModel(provider as any, modelId);
  } catch {
    model = undefined;
  }
  if (!model) {
    if (!baseUrlOverride) {
      throw new Error(`模型 ${provider}/${modelId} 不在 pi-ai 注册表;自定义端点请设置 LLM_BASE_URL(OpenAI 兼容)`);
    }
    model = {
      id: modelId, name: modelId, api: "openai-completions", provider,
      baseUrl: baseUrlOverride, reasoning: false, input: ["text"],
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
      contextWindow: parseInt(process.env.LLM_CONTEXT_WINDOW || "128000", 10),
      maxTokens: parseInt(process.env.LLM_MAX_TOKENS || "4096", 10),
    };
  }

  // LLM_BASE_URL 覆盖已知 provider 的 baseUrl(网关 / 自托管 / 代理)
  if (baseUrlOverride) model.baseUrl = baseUrlOverride;

  // 小米模型标记了 reasoning=true 但实际不支持 developer 角色，强制关闭
  if (model.provider === "openrouter" && model.id.startsWith("xiaomi/")) {
    (model as any).reasoning = false;
  }

  if (process.env.LLM_MAX_TOKENS) {
    model.maxTokens = parseInt(process.env.LLM_MAX_TOKENS, 10);
  }

  const agent = new Agent({
    initialState: { systemPrompt: fullPrompt, model, tools: allTools, thinkingLevel: "off" },
    getApiKey: (p: string) => resolveLLMCredentials(p).apiKey,
    onPayload: (payload: any) => {
      if (process.env.DEBUG_AGENT) {
        // 完整输出 payload（截断 messages 内容）
        const p = { ...payload };
        if (p.messages) {
          p.messages = p.messages.map((m: any) => ({
            role: m.role,
            content: typeof m.content === 'string' ? m.content.slice(0, 50) : m.content
          }));
        }
        if (p.tools) {
          p.tools_sample = p.tools.slice(0, 3).map((t: any) => ({ name: t.function?.name || t.name, type: t.type }));
          p.tools_count = p.tools.length;
          p.tools_first = p.tools[0]; // 完整看第一个tool的格式
        }
        console.log('[DEBUG] payload:', JSON.stringify(redactDebugValue(p)));
      }
    }
  });

  return agent;
}
