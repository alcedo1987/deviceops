import assert from "node:assert/strict";
import { test } from "node:test";
import { createApiFirmwareUpgradeTool } from "@terminal-agent/tools";

test("firmware_upgrade 目标版本只由 server catalog 决定", async () => {
  const tool = createApiFirmwareUpgradeTool();
  const schema = tool.parameters as any;

  assert.match(tool.description, /firmware catalog/);
  assert.doesNotMatch(tool.description, /默认最新|升级到最新/);
  assert.equal(schema.properties.version, undefined, "chat 工具不应允许 operator/model 选择 firmware target");

  const realFetch = globalThis.fetch;
  let requestBody: any;
  globalThis.fetch = (async (_input: any, init?: RequestInit) => {
    requestBody = JSON.parse(String(init?.body));
    return { ok: true, status: 200, text: async () => JSON.stringify({ status: "pending" }) } as Response;
  }) as typeof fetch;
  try {
    const result: any = await tool.execute("call", {
      device_id: "dev/windows 1",
      version: "999.0-forged",
      schedule: "02:00"
    });
    assert.equal(result.details.ok, true);
    assert.deepEqual(requestBody, { schedule: "02:00" });
  } finally {
    globalThis.fetch = realFetch;
  }
});
