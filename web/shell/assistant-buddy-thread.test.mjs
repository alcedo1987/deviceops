import assert from "node:assert/strict";
import test from "node:test";
import { resolveBuddyThread } from "./assistant-buddy-thread.mjs";

const stale = "1e0a1000-5000-4100-8300-000000000001";
const replacement = { id: "1e0a1000-5000-4100-8300-000000000002", revision: 1 };
const makeScope = () => ({ controller: new AbortController(), sessionVersion: 1, enabled: true, canWrite: true });
const missing = Object.assign(new Error("thread missing"), { status: 404 });
const unavailable = Object.assign(new Error("temporary"), { status: 500 });

test("a missing buddy thread is cleared once and replaced for the current generation", async () => {
  const scope = makeScope();
  const binding = [], contexts = [];
  const client = {
    getThread: async id => { assert.equal(id, stale); throw missing; },
    createThread: async input => { assert.deepEqual(input, { title: "智能伙伴调查" }); return replacement; },
    setContext: value => contexts.push(value),
  };
  assert.equal(await resolveBuddyThread(client, stale, scope, id => binding.push(id)), replacement);
  assert.deepEqual(binding, [null, replacement.id]);
  assert.deepEqual(contexts, [{ ...scope, threadId: replacement.id, runId: null }]);
});

test("buddy thread resolution retains active threads and preserves every non-404 lookup error", async () => {
  const scope = makeScope();
  const current = { id: stale, revision: 4, archived: false };
  const noReplacement = () => assert.fail("unexpected replacement or binding update");
  const client = { getThread: async () => current, createThread: noReplacement, setContext: noReplacement };
  assert.equal(await resolveBuddyThread(client, stale, scope, noReplacement), current);
  const abort = new DOMException("old generation", "AbortError");
  for (const error of [abort, ...[401, 403, 409, 500, 503].map(status => Object.assign(new Error("lookup failed"), { status }))]) {
    await assert.rejects(resolveBuddyThread({ ...client, getThread: async () => { throw error; } }, stale, scope, noReplacement),
      caught => caught === error);
  }
});

test("an obsolete buddy response cannot clear the new account binding or create a thread", async () => {
  const noReplacement = () => assert.fail("obsolete response changed a binding or started a replacement");
  let scope = makeScope();
  const client = {
    getThread: async () => { scope.controller.abort(); throw missing; },
    createThread: noReplacement,
    setContext: noReplacement,
  };
  await assert.rejects(resolveBuddyThread(client, stale, scope, noReplacement), { name: "AbortError" });

  scope = makeScope();
  for (const response of [async () => replacement, async () => { throw unavailable; }]) {
    await assert.rejects(resolveBuddyThread({ ...client, getThread: async () => { throw missing; },
      createThread: async () => { scope.controller.abort(); return response(); } }, stale, scope, noReplacement), { name: "AbortError" });
    scope = makeScope();
  }
  await assert.rejects(resolveBuddyThread({ ...client, getThread: async () => { throw missing; },
    createThread: async () => replacement }, stale, scope, id => {
    assert.equal(id, null);
    scope.controller.abort();
  }), { name: "AbortError" });
});

test("a failed replacement clears the proven stale binding and returns the original error", async () => {
  const scope = makeScope();
  const binding = [];
  const client = {
    getThread: async () => { throw missing; },
    createThread: async () => { throw unavailable; },
    setContext: () => assert.fail("failed replacement changed the request context"),
  };
  await assert.rejects(resolveBuddyThread(client, stale, scope, id => binding.push(id)), caught => caught === unavailable);
  assert.deepEqual(binding, [null]);
});
