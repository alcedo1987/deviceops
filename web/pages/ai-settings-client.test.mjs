import assert from "node:assert/strict";
import test from "node:test";
import { applyProviderPreset } from "./ai-settings-client.mjs";

test("applyProviderPreset fills managed base_url/model and preserves custom values", () => {
  const deepseek = applyProviderPreset(
    { enabled: false, provider: "", base_url: "", model: "", api_key: "" },
    { id: "deepseek", base_url: "https://api.deepseek.com/v1", model: "deepseek-chat" },
  );
  assert.equal(deepseek.provider, "deepseek");
  assert.equal(deepseek.base_url, "https://api.deepseek.com/v1");
  assert.equal(deepseek.model, "deepseek-chat");

  const custom = applyProviderPreset(
    { enabled: true, provider: "deepseek", base_url: "https://my.gateway/v1", model: "my-model", api_key: "" },
    { id: "custom", base_url: "", model: "" },
  );
  assert.equal(custom.provider, "custom");
  assert.equal(custom.base_url, "https://my.gateway/v1");
  assert.equal(custom.model, "my-model");
});
