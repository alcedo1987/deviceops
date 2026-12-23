import assert from "node:assert/strict";
import test from "node:test";
import { jarvisQuery, jarvisSelection, readProposal } from "./jarvis-business-client.mjs";

test("Jarvis deep links use the module-correct endpoint and reject unsafe references", () => {
  const id = "11111111-1111-4111-8111-111111111111";
  assert.equal(jarvisSelection("shadow", "?view=shadow&id=" + id), "/shadow/events/" + id);
  assert.equal(jarvisSelection("incidents", "?id=" + id), "/incidents/" + id);
  assert.equal(jarvisSelection("catalog", "?track=stable&sequence=8"), "/catalog/stable/8");
  assert.equal(jarvisSelection("catalog", "?track=..&sequence=8"), "");
  assert.equal(jarvisSelection("catalog", "?track=stable&sequence=9007199254740992"), "");
  assert.equal(jarvisSelection("recovery", "?id=../incidents"), "");
  assert.equal(jarvisQuery("/incidents", { q: "foo & bar", device_id: "", offset: 100 }), "/incidents?q=foo+%26+bar&offset=100");
});

test("proposal approval hashes the delivered bytes and rejects digest mismatches", async context => {
  const sha = "e5ea96c51d59791dbe65f8e4d31c9535f5e125d160cbac2fda943cb7931b0447";
  const raw = '{"action":"reboot"}\n';
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw));
  const expected = Buffer.from(digest).toString("hex");
  const fetch = context.mock.method(globalThis, "fetch", async (_, options) => {
    assert.equal(options.mode, "same-origin");
    assert.equal(options.cache, "no-store");
    return new Response(raw, { headers: { "Cache-Control": "no-store", "Content-Type": "application/json" } });
  });
  assert.deepEqual(await readProposal("/recovery/fake", expected), { sha: expected, text: raw });
  await assert.rejects(readProposal("/recovery/fake", sha), /不一致/);
  assert.equal(fetch.mock.callCount(), 2);
});
