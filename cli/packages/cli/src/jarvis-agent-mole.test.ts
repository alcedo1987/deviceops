import {strict as assert} from "node:assert";
import test from "node:test";
import {runJarvisAgentGraph, type JarvisToolRead} from "./jarvis-agent-graph.js";
import {parseMoleSummary} from "./jarvis-agent-mole.js";

const device = "fixture-mole-device";
const run = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const safe = {health_grade: "watch", freshness: "partial", reason_codes: ["cpu_pressure", "coverage_partial"]};
const refs = {device_status: "device:", device_alerts: "alerts:", log_summary: "logs:"};

function source(summary: unknown, tool = "device_status"): JarvisToolRead {
  return async (name, id) => {
    assert.equal(id, device);
    return {tool: name, device_id: id, summary: "FIXTURE", facts: [],
      evidence_refs: name === "governance_refs" ? [] : [refs[name] + id],
      ...(name === tool && summary !== undefined ? {mole_summary: summary} : {})};
  };
}

test("closed Mole summary rejects raw fields, wrong pairs and noncanonical reasons", () => {
  assert.deepEqual(parseMoleSummary(safe), safe);
  for (const invalid of [
    null, [], {...safe, score: 95}, {...safe, processes: []}, {...safe, health_grade: "healthy"},
    {...safe, freshness: "stale"}, {...safe, reason_codes: ["coverage_partial", "cpu_pressure"]},
    {...safe, reason_codes: ["cpu_pressure", "cpu_pressure"]}, {...safe, reason_codes: ["raw"]},
  ]) assert.equal(parseMoleSummary(invalid), undefined);
});

test("Mole is ephemeral, device-status only, and does not enter draft inputs", async () => {
  for (const mode of ["read_only", "draft_recovery"] as const) {
    const result = await runJarvisAgentGraph({runID: run, mode, deviceIds: [device], read: source(safe),
      provider: async facts => {
        if (mode === "read_only") assert.deepEqual(facts.mole_summaries, [safe]);
        else assert.ok(!Object.hasOwn(facts, "mole_summaries"));
        return "NO_RECOMMENDATION";
      }});
    assert.doesNotMatch(JSON.stringify(result), /mole_summaries|coverage_partial|cpu_pressure|health_grade/);
  }
  for (const read of [source({...safe, score: 95}), source(safe, "device_alerts")]) {
    await assert.rejects(runJarvisAgentGraph({runID: run, mode: "read_only", deviceIds: [device], read,
      provider: async () => { throw Error("PROVIDER_NOT_EXPECTED"); }}), /INVALID_TOOL_RESULT/);
  }
});
