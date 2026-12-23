import assert from "node:assert/strict";
import test from "node:test";
import { fixedDiagnosticResponse, planDiagnostics, readDiagnosticDecision } from "./diagnostic-planning.js";

const summary = { schema: "diagnostic-summary.v1", intent: "inspect_device_status", platform: "unknown", arch: "unknown",
  profile: "macos_demo", revision: 1, action: "inspect", reason: "no_evidence", truncated: 0, evidence: [] };
const worker = "f".repeat(64);
const scope = "intelligence1_" + "f".repeat(64);
const id = "p101-" + "f".repeat(59);

test("P101 only the DTO reaches the no-tool substitute", () => {
  const result = '{"action":"inspect","reason":"no_evidence","refs":[]}';
  assert.equal(fixedDiagnosticResponse(summary), result);
  assert.throws(() => fixedDiagnosticResponse({ ...summary, device: "synthetic-private-device" }));
  assert.throws(() => fixedDiagnosticResponse({ ...summary, reason: "raw diagnostic text" }));
  assert.throws(() => fixedDiagnosticResponse({ ...summary, evidence: [{ ref: "E01", kind: "peripheral",
    freshness: "0-15s", class: "software_pnp", state: "ready", instance: "synthetic-secret" }] }));
  assert.throws(() => readDiagnosticDecision(result.replace("[]", '["E99"]'), summary));
  assert.throws(() => readDiagnosticDecision(result.replace("[]", "null"), summary));
  assert.throws(() => readDiagnosticDecision(result.replace('"inspect"', '"restart_demo_after_approval"'), summary));
  assert.throws(() => readDiagnosticDecision(result + " ".repeat(321), summary));
});

test("P101 does not retry revoked or changed plans or load ambient credentials", async () => {
  const paths: string[] = [];
  const request: typeof fetch = async (input, options) => {
    paths.push(String(input));
    assert.equal(options?.redirect, "error");
    if (paths.length === 1) return Response.json({ id, summary, version: worker });
    return Response.json({}, { status: 409 });
  };
  assert.deepEqual(await planDiagnostics("event", "", scope, request), { action: "inspect", reason: "permission_denied" });
  assert.equal(paths.length, 0);
  assert.deepEqual(await planDiagnostics("event", worker, scope, request), { action: "inspect", reason: "authority_changed" });
  assert.deepEqual(paths, ["http://127.0.0.1:18282/diagnostic-plan", "http://127.0.0.1:18282/diagnostic-plan/proposal"]);
});

test("P101 rejects oversized responses before building or publishing a decision", async () => {
  let hits = 0;
  const request: typeof fetch = async () => {
    hits++;
    return new Response(" ".repeat(4609));
  };
  assert.deepEqual(await planDiagnostics("event", worker, scope, request), { action: "inspect", reason: "planning_unavailable" });
  assert.equal(hits, 1);
});
