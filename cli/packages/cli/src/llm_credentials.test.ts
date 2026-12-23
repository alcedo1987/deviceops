import assert from "node:assert/strict";
import { test } from "node:test";
import { createTerminalAgent, llmKeySetupHint, resolveLLMCredentials } from "./agent.js";

test("LLM_API_KEY 优先且裁剪空白，未指定 provider 时使用 openrouter", (t) => {
  const oldEnv = process.env;
  t.after(() => { process.env = oldEnv; });
  process.env = { LLM_API_KEY: "  synthetic-override  " };

  assert.deepEqual(resolveLLMCredentials(), { provider: "openrouter", apiKey: "synthetic-override" });

  process.env.OPENROUTER_API_KEY = "synthetic-provider";
  assert.equal(resolveLLMCredentials().apiKey, "synthetic-override");

  process.env.LLM_API_KEY = "   ";
  assert.equal(resolveLLMCredentials().apiKey, "synthetic-provider");

  process.env.OPENROUTER_API_KEY = " \t ";
  assert.equal(resolveLLMCredentials().apiKey, undefined);
});

test("按当前 provider 回落到 pi-ai 的环境密钥，提示对应变量", (t) => {
  const oldEnv = process.env;
  t.after(() => { process.env = oldEnv; });
  process.env = {
    LLM_PROVIDER: "openrouter",
    OPENROUTER_API_KEY: " synthetic-router ",
    OPENAI_API_KEY: " synthetic-openai ",
    ANTHROPIC_API_KEY: " synthetic-anthropic ",
  };

  assert.equal(resolveLLMCredentials().apiKey, "synthetic-router");
  process.env.LLM_PROVIDER = "openai";
  assert.equal(resolveLLMCredentials().apiKey, "synthetic-openai");
  process.env.LLM_PROVIDER = "anthropic";
  assert.equal(resolveLLMCredentials().apiKey, "synthetic-anthropic");
  assert.match(llmKeySetupHint("anthropic"), /LLM_API_KEY.*ANTHROPIC_API_KEY/);

  delete process.env.ANTHROPIC_API_KEY;
  assert.deepEqual(resolveLLMCredentials(), { provider: "anthropic", apiKey: undefined });
});

test("未知模型需要 LLM_BASE_URL，保留自建 OpenAI 兼容模型", async (t) => {
  const oldEnv = process.env;
  t.after(() => { process.env = oldEnv; });
  process.env = { LLM_PROVIDER: "local-provider", LLM_MODEL: "local-model", LLM_API_KEY: "synthetic-key" };

  await assert.rejects(createTerminalAgent(undefined, []), /local-provider\/local-model.*LLM_BASE_URL/);
  process.env.LLM_BASE_URL = " http://127.0.0.1:1/v1 ";
  const agent = await createTerminalAgent(undefined, []);
  assert.equal(agent.state.model.provider, "local-provider");
  assert.equal(agent.state.model.baseUrl, "http://127.0.0.1:1/v1");
  assert.equal(agent.state.model.api, "openai-completions");
  assert.equal(await agent.getApiKey("local-provider"), "synthetic-key");
  delete process.env.LLM_API_KEY;
  assert.equal(await agent.getApiKey("local-provider"), undefined);
});
