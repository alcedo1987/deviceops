import assert from "node:assert/strict";
import { test } from "node:test";
import { createApiReadTools } from "@terminal-agent/tools";

test("observability read tools preserve unavailable and never inject simulated values", async () => {
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: any) => {
    const url = String(input);
    const body = url.includes("/terminal/network")
      ? { device_id: "d1", network: { availability: "unavailable", source: null, connection: null, vpn: null } }
      : { device_id: "d1", availability: "unavailable", source: null, hardware: { inventory: null, telemetry: null } };
    return { ok: true, status: 200, text: async () => JSON.stringify(body) } as Response;
  }) as typeof fetch;
  try {
    for (const name of ["terminal_info", "terminal_network"]) {
      const tool = createApiReadTools().find((candidate) => candidate.name === name)!;
      const result: any = await tool.execute("call", { device_id: "d1" });
      assert.equal(result.details.ok, true);
      const text = result.content[0].text;
      assert.match(text, /unavailable/);
      assert.doesNotMatch(text, /ARM Cortex-A53|Linux 5\.4\.0|4G LTE|VPN.*已连接/);
    }
  } finally {
    globalThis.fetch = realFetch;
  }
});
