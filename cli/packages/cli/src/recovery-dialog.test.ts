import assert from "node:assert/strict";
import { test } from "node:test";
import { createRecoveryReader } from "./intelligence.js";

const origin = "http://127.0.0.1:9143";
const key = "intelligence1_" + "d".repeat(64);
const event = {
  event_id: "review-1", state: "PROPOSED", version: "a".repeat(64), message: "待核对",
  phases: ["故障立案", "提案", "人工批准", "领取", "执行回执", "独立健康"].map(label => ({ label, status: "待核对" })),
};

test("recovery handoff pins each version without granting approval or exposing CLI credentials", async () => {
  for (const version of [event.version, "e".repeat(64)]) {
    const read = createRecoveryReader(origin, key, async (input, init) => {
      assert.equal(String(input), origin + "/api/v1/ops/intelligence/recovery?event_id=review-1");
      assert.equal(init?.method, "GET");
      assert.equal(init?.redirect, "error");
      return Response.json({ ...event, version, dashboardURL: "https://untrusted.invalid" });
    });
    const result = await read(event.event_id);
    assert.equal(result.dashboardURL, origin + "/dashboard/recovery?event_id=review-1&version=" + version);
    assert.equal(JSON.stringify(result).includes(key), false);
  }
});

test("recovery handoff stops on scope loss, event mismatch or an invalid version", async () => {
  for (const reply of [new Response(null, {status:403}), Response.json({...event, event_id:"another"}),
    Response.json({...event, version: event.version + "&approve=1"})]) {
    const read = createRecoveryReader(origin, key, async () => reply);
    await assert.rejects(read(event.event_id));
  }
});
