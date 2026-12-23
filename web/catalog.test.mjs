import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { catalog, phaseNames, recoveryView, surfaceFor } from "./catalog.mjs";
import { eventLink, readLink, readList, readOriginal } from "./client.mjs";

const row = {
  id: "fixture", device_id: "synthetic", state: "HEALTHY", proposal_sha: "a".repeat(64),
  diagnosis: "演示进程", rationale: "合成证据\n第二行", evidenceRefs: ["fixture-health"],
  timeline: {
    event_id: "fixture", version: "a".repeat(64), state: "HOLD", message: "效果未知",
    phases: phaseNames.map(label => ({ label, status:"待完成" })),
  },
};

test("Go timeline state, order and text survive projection; catalog has no action or functions", () => {
  const view = recoveryView(row);
  const surface = surfaceFor(view).createSurface;
  assert.equal(view.state,"HOLD");
  assert.deepEqual(surface.dataModel.phases, row.timeline.phases.map(phase => ({...phase, at:undefined})));
  assert.equal(surface.dataModel.summary.rationale, row.rationale);
  assert.equal(surface.catalogId, catalog.catalogId);
  assert.equal(surface.sendDataModel, false);
  assert.deepEqual(catalog.functions, {});
  assert(!JSON.stringify(surfaceFor({...view, original_bytes: "do not emit", action:"approve"})).includes("do not emit"));
});

test("unexpected IDs, digests and phases fail closed", () => {
  for (const invalid of [
    () => recoveryView(row, "other"),
    () => recoveryView({...row, proposal_sha:"not-a-sha"}),
    () => recoveryView({...row, timeline:{...row.timeline, phases: row.timeline.phases.toReversed()}}),
  ]) assert.throws(invalid);
});

test("recovery catalog and six-stage envelope match local official A2UI 1.0", { skip: !process.env.A2UI_SCHEMA_DIR }, () => {
  const require = createRequire(import.meta.url);
  const { default: Ajv2020 } = require(process.env.A2UI_AJV || "ajv/dist/2020.js");
  const official = name => JSON.parse(readFileSync(join(process.env.A2UI_SCHEMA_DIR, name + ".json"), "utf8"));
  const ajv = new Ajv2020({ strict: false });
  ajv.addSchema(official("common_types"));
  assert.ok(ajv.validate(official("catalog_definition"), catalog), JSON.stringify(ajv.errors));
  ajv.addSchema({ ...catalog, $id: "https://a2ui.org/specification/v1_0/catalog.json" });
  const envelope = ajv.compile(official("agent_to_renderer"));
  assert.ok(envelope(surfaceFor(recoveryView(row))), JSON.stringify(envelope.errors));
});

test("event links keep only an allowed event/version", () => {
  assert.equal(eventLink("/dashboard/recovery-preview", "a/..", row.proposal_sha), "/dashboard/recovery-preview");
  assert.deepEqual(readLink("?event_id=fixture&version=" + row.proposal_sha + "&grant=discarded"),
    { id:"fixture", version:row.proposal_sha, valid:true });
});

test("fetch policy stays on the scoped origin without following redirects or accepting altered original", async t => {
  const seen = [];
  t.mock.method(globalThis, "fetch", async (path, opts) => {
    seen.push([path, opts]);
    if (path.endsWith("/recovery")) return Response.json({ jobs:[row] });
    return new Response("changed", {headers:{"Content-Type":"text/plain; charset=utf-8"}});
  });
  assert.equal((await readList())[0].id, row.id);
  await assert.rejects(readOriginal(row.id, row.proposal_sha), /SHA-256/);
  assert.deepEqual(seen.map(([path]) => path), [
    "/api/v1/ops/recovery", "/api/v1/ops/recovery/fixture/proposal?version=" + row.proposal_sha,
  ]);
  for (const [, options] of seen) {
    assert.equal(options.method,"GET"); assert.equal(options.mode,"same-origin");
    assert.equal(options.credentials,"same-origin"); assert.equal(options.redirect,"error");
    assert.equal(options.cache,"no-store");
  }
});

test("case surface only renders isolated case bindings and rejects stale card payloads", async () => {
  const { makeCaseSurface, validateCaseSurface, caseSpecification } = await import("./case-catalog.mjs");
  const row = {
    rank:1, title:"合成演示", status:"inspect", evidence:"fixture", basis:"合成演练",
    limitation:"核对版本", counterexample:"现场信号不同",
    conditions:[{name:"版本", current:"27.2.1",expected:"26.6.9",matches:false}],
  };
  const compose = () => makeCaseSurface("event-1", { notice:"none", cards:[structuredClone(row)] });
  assert.equal(validateCaseSurface(compose()).catalogId, "deviceops:jarvis.cases.readonly.v1");
  assert.deepEqual(caseSpecification.functions, {});
  for (const breakIt of [
    s => { s.catalogId = "deviceops:jarvis.readonly.v1"; },
    s => { s.components[1].cards = { "@call": "approve" }; },
    s => { s.dataModel.cards[0].url = "/devices"; },
    s => { s.dataModel.cards[0].status = "applicable"; },
    s => { s.dataModel.notice = "access-lost"; },
  ]) {
    const msg = compose();
    breakIt(msg.createSurface);
    assert.throws(() => validateCaseSurface(msg));
  }
});
