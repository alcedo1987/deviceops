import { request as httpRequest, type IncomingMessage } from "node:http";
import { Agent, request as httpsRequest } from "node:https";
import type { MoleSummary } from "./jarvis-agent-mole.js";

export const recommendations = [
  "NO_RECOMMENDATION", "REVIEW_ALERTS", "REVIEW_LOG_SUMMARY", "REVIEW_GOVERNANCE",
] as const;
export type Recommendation = typeof recommendations[number];
export type ProviderFacts = {
  mode: "read_only" | "draft_recovery";
  stage: "investigation" | "review";
  devices: number;
  alerts: number;
  logEntries: number;
  governanceLinks: number;
  mole_summaries?: readonly MoleSummary[];
};
export type JarvisAgentProvider = (facts: ProviderFacts, signal?: AbortSignal) => Promise<Recommendation>;

type ProviderFailure = "PROVIDER_AUTH" | "PROVIDER_LIMIT" | "PROVIDER_TIMEOUT" | "PROVIDER_STREAM" |
  "PROVIDER_HTTP" | "PROVIDER_JSON" | "PROVIDER_CONFIG";
export class JarvisProviderError extends Error {
  constructor(readonly code: ProviderFailure) {
    super(code);
  }
}

const maxResponseBytes = 32 * 1024;
const externalProviderTimeoutMs = 60_000;
const completionInstruction = "Analyze the authorized aggregate counts and optional read-only health summaries. Do not request tools or actions. Return a single JSON object "+
  'with exactly one key "recommendation" and one value from NO_RECOMMENDATION, REVIEW_ALERTS, REVIEW_LOG_SUMMARY, REVIEW_GOVERNANCE.';
const endpoints = {
  deepseek: { base: "https://api.deepseek.com", path: "/chat/completions", model: "deepseek-chat", keyEnv: "DEEPSEEK_API_KEY" },
  "openai-compatible": { base: "https://api.openai.com/v1", path: "/chat/completions", model: "gpt-4o-mini", keyEnv: "OPENAI_API_KEY" },
} as const;

export const stubJarvisProvider: JarvisAgentProvider = async (facts, signal) => {
  if (signal?.aborted) throw new JarvisProviderError("PROVIDER_STREAM");
  if (facts.alerts > 0) return "REVIEW_ALERTS";
  if (facts.logEntries > 0) return "REVIEW_LOG_SUMMARY";
  if (facts.governanceLinks > 0) return "REVIEW_GOVERNANCE";
  return "NO_RECOMMENDATION";
};

function parseRecommendation(raw: string): Recommendation {
  let response: unknown;
  try {
    response = JSON.parse(raw);
  } catch {
    throw new JarvisProviderError("PROVIDER_JSON");
  }
  const choices = (response as { choices?: unknown } | null)?.choices;
  if (!Array.isArray(choices) || choices.length !== 1) throw new JarvisProviderError("PROVIDER_JSON");
  const choice = choices[0] as { finish_reason?: unknown; message?: { role?: unknown; content?: unknown } } | null;
  const message = choice?.message;
  if (choice?.finish_reason !== "stop" || message?.role !== "assistant" || typeof message.content !== "string") {
    throw new JarvisProviderError("PROVIDER_JSON");
  }
  // The single-field format also rejects duplicate names and trailing fields.
  const recommendation = /^\s*\{\s*"recommendation"\s*:\s*"([A-Z_]+)"\s*\}\s*$/.exec(message.content)?.[1];
  if (!recommendations.some(allowed => allowed === recommendation)) throw new JarvisProviderError("PROVIDER_JSON");
  return recommendation as Recommendation;
}

function compatibleProvider(endpoint: URL, key: string, model: string, timeoutMs: number): JarvisAgentProvider {
  const tls = endpoint.protocol === "https:";
  const dispatcher = tls ? httpsRequest : httpRequest;
  const agent = tls ? new Agent({minVersion: "TLSv1.3", rejectUnauthorized: true, keepAlive: false, maxSockets: 4}) : false;
  return async (facts, signal) => {
    const timeout = AbortSignal.timeout(timeoutMs);
    const payload = JSON.stringify({ model, stream: false, max_tokens: 96, temperature: 0, response_format: { type: "json_object" },
      messages: [{ role: "system", content: completionInstruction }, { role: "user", content: JSON.stringify(facts) }] });
    let response: IncomingMessage;
    try {
      response = await new Promise<IncomingMessage>((resolve, reject) => {
        const req = dispatcher(endpoint, {
          method: "POST", agent, signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
          ...(tls ? {rejectUnauthorized: true} : {}),
          headers: {Authorization: "Bearer " + key, "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload)},
        }, resolve);
        req.on("error", reject);
        req.end(payload);
      });
    } catch {
      throw new JarvisProviderError(timeout.aborted ? "PROVIDER_TIMEOUT" : "PROVIDER_STREAM");
    }
    const status = response.statusCode ?? 503;
    if (status !== 200) {
      response.destroy();
      if (status === 401 || status === 403) throw new JarvisProviderError("PROVIDER_AUTH");
      if (status === 429) throw new JarvisProviderError("PROVIDER_LIMIT");
      throw new JarvisProviderError("PROVIDER_HTTP");
    }
    if (!/^application\/json(?:$|;)/i.test(response.headers["content-type"] ?? "")) {
      response.destroy();
      throw new JarvisProviderError("PROVIDER_JSON");
    }
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let raw = "";
    let bytes = 0;
    try {
      for await (const value of response) {
        bytes += value.byteLength;
        if (bytes > maxResponseBytes) throw new JarvisProviderError("PROVIDER_JSON");
        raw += decoder.decode(value, { stream: true });
      }
      if (!response.complete) throw new JarvisProviderError("PROVIDER_STREAM");
      raw += decoder.decode();
      return parseRecommendation(raw);
    } catch (error) {
      if (error instanceof JarvisProviderError) throw error;
      throw new JarvisProviderError(timeout.aborted ? "PROVIDER_TIMEOUT" : "PROVIDER_STREAM");
    } finally {
      if (!response.complete) response.destroy();
    }
  };
}

function providerKey(key: string | undefined): string {
  if (!key || !/^[\x21-\x7e]{1,512}$/.test(key)) throw new JarvisProviderError("PROVIDER_CONFIG");
  return key;
}

export function configureJarvisProvider(env: NodeJS.ProcessEnv = process.env): JarvisAgentProvider {
  const mode = env.JARVIS_AGENT_PROVIDER || "stub";
  if (mode !== "stub" && mode !== "deepseek" && mode !== "openai-compatible") throw new JarvisProviderError("PROVIDER_CONFIG");
  if (mode === "stub" || env.CI || env.DEVLAB_PROFILE || env.DEVICEOPS_DEVLAB || env.JARVIS_AGENT_OFFLINE === "1" ||
      env.JARVIS_AGENT_ENABLE_EXTERNAL !== "1") return stubJarvisProvider;
  const approved = endpoints[mode];
  const base = (env.LLM_BASE_URL || approved.base).replace(/\/$/, "");
  if (base !== approved.base && !(mode === "deepseek" && base === approved.base + "/v1")) {
    throw new JarvisProviderError("PROVIDER_CONFIG");
  }
  const model = env.LLM_MODEL || approved.model;
  if (!/^[A-Za-z0-9_.:/-]{1,100}$/.test(model)) throw new JarvisProviderError("PROVIDER_CONFIG");
  return compatibleProvider(new URL(base + approved.path), providerKey(env.LLM_API_KEY || env[approved.keyEnv]), model, externalProviderTimeoutMs);
}

/** Offline HTTP fixture entry point. Runtime provider configuration never allows a loopback override. */
export function loopbackMockProvider(endpoint: string, key: string, timeoutMs: number): JarvisAgentProvider {
  if (!/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}\/[a-z_]+$/.test(endpoint) ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 1000) {
    throw new JarvisProviderError("PROVIDER_CONFIG");
  }
  try {
    return compatibleProvider(new URL(endpoint), providerKey(key), "offline-mock", timeoutMs);
  } catch {
    throw new JarvisProviderError("PROVIDER_CONFIG");
  }
}
