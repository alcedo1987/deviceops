import assert from "node:assert/strict";
import { test } from "node:test";
import { redactDebugValue } from "./debug-redaction.js";

test("DEBUG 深层数据不泄露 bootstrap token 或 installer_key", () => {
  const token = "plain-bootstrap-token-123";
  const key = "plain-installer-key-456";
  const input = {
    type: "tool_result",
    details: {
      data: {
        bootstrap_url: `https://deviceops.local/bootstrap/${token}`,
        installer_key: key,
        installer_key_id: "safe-id",
      },
    },
    messages: [
      { content: `curl https://deviceops.local/bootstrap/${token}` },
      { content: `installer_key=${key}` },
    ],
  };

  const serialized = JSON.stringify(redactDebugValue(input));
  assert.ok(!serialized.includes(token), "DEBUG 输出不应含 bootstrap token");
  assert.ok(!serialized.includes(key), "DEBUG 输出不应含 installer_key");
  assert.ok(serialized.includes("[REDACTED]"), "应保留明确的脱敏标记");
  assert.ok(serialized.includes("safe-id"), "非敏感 installer_key_id 应保留");

  // 脱敏仅用于 DEBUG 副本，不应改写用户可见的原始工具结果。
  assert.equal(input.details.data.bootstrap_url, `https://deviceops.local/bootstrap/${token}`);
  assert.equal(input.details.data.installer_key, key);
});

test("DEBUG 脱敏可处理循环引用", () => {
  const input: Record<string, unknown> = { type: "event" };
  input.self = input;
  assert.doesNotThrow(() => JSON.stringify(redactDebugValue(input)));
});
