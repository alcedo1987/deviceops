import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { bindReleaseSurface, releaseSurface, validateReviewIndex } from "./release-catalog.mjs";
import { reviewDetail, reviewLink, reviewOriginal, reviewURL } from "./release-client.mjs";

const raw = '{"synthetic":true}\n';
const digest = createHash("sha256").update(raw).digest("hex");
const scope = { environment: "lab", tenant: "fixture-team", track: "local-test", profile: "on" };
const entry = {
  id: "m3-forward", revision: 1, sha256: digest, sequence: 1, role: "forward", scope, signer: "fixture-signer",
  schema: "deviceops.p5.m3.release.v1", notBefore: "2026-11-12T00:00:00Z", expiresAt: "2026-11-13T00:00:00Z",
  pairSha256: digest, floor: 1, state: "AT_FLOOR", objects: [{ kind: "gateway", sha256: digest, byteCount: 0 }],
  canReadOriginal: false,
};
const plan = {
  id: "test-plan", revision: 1, sha256: digest, scope, catalog: entry,
  rollback: { ...entry, id: "m3-rollback", sha256: "b".repeat(64), role: "rollback", revision: 2, sequence: 2, state: "VERIFIED_CANDIDATE" },
  batches: [{ id: "batch-1", frozen: 3, claimed: 2, effect: 2, receipts: 2, observed: 1, healthy: 1,
    unknown: 0, missing: 2, maxConcurrent: 1, budget: 3, minimumCoveragePercent: 100,
    minimumHealthyPercent: 100, observationWindowSeconds: 30, state: "HOLD" }], state: "HOLD", canReadOriginal: false,
};

test("accepts two read-only A2UI surfaces and rejects foreign actions, mutable scopes and invalid counts", () => {
  assert.deepEqual(bindReleaseSurface("canary",releaseSurface("canary",plan)),plan);
  assert.deepEqual(bindReleaseSurface("catalog",releaseSurface("catalog",entry)),entry);
  const altered = releaseSurface("canary", structuredClone(plan));
  altered.createSurface.components[0].data = { "@call": "approve" };
  assert.throws(() => bindReleaseSurface("canary", altered));
  assert.throws(() => bindReleaseSurface("catalog", releaseSurface("canary",plan)));
  for (const modify of [
    p => { p.batches[0].frozen = 1; },
    p => { p.batches[0].healthy = 2; },
    p => { p.batches[0].state = "VERIFIED"; },
    p => { p.rollback.scope = {...scope, tenant:"outside"}; },
    p => { p.actionURL = "https://example.invalid"; },
    p => { p.catalog.canReadOriginal = true; },
  ]) {
    const data = structuredClone(plan);
    modify(data);
    assert.throws(() => bindReleaseSurface("canary",releaseSurface("canary",data)));
  }
  assert.throws(() => validateReviewIndex({catalog:[{...entry,raw}],plans:[]}));
});

test("links and requests bind the exact revision and SHA, reject stale bytes and never write", async t => {
  const ref = { id: entry.id, revision:entry.revision, sha256: entry.sha256 };
  const link = reviewURL("catalog", ref);
  assert.deepEqual(reviewLink(link.slice(link.indexOf("?"))),ref);
  assert.deepEqual(reviewLink("?id=m3-forward&revision=1&revision=2&sha256=" + digest),{});
  const oldFetch = globalThis.fetch;
  t.after(() => {globalThis.fetch = oldFetch;});
  let changed = false;
  globalThis.fetch = async (url, opts) => {
    assert.match(url, /^\/api\/v1\/ops\/release-review\/catalog\/m3-forward(?:\/original)?\?revision=1&sha256=[a-f0-9]{64}$/);
    assert.deepEqual([opts.method,opts.mode,opts.credentials,opts.redirect,opts.cache],["GET","same-origin","same-origin","error","no-store"]);
    const original = url.includes("/original");
    return new Response(original ? raw + (changed ? " " : "") : JSON.stringify(entry),
      {headers: {"Cache-Control":"no-store","Content-Type":original ? "text/plain; charset=utf-8" : "application/json"}});
  };
  assert.deepEqual(await reviewDetail("catalog",ref),entry);
  assert.equal(await reviewOriginal("catalog",ref),raw);
  changed = true;
  await assert.rejects(() => reviewOriginal("catalog",ref),/SHA-256/);
});
