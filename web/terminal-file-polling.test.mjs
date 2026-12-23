import assert from "node:assert/strict";
import test from "node:test";
import {
  createTerminalFilePolling, createTerminalFileRecordCache, nextTerminalFileExpiry, terminalFileRemaining, terminalFileScopeKey,
} from "./terminal-file-polling.mjs";

const status = (code, reason) => Object.assign(new Error(reason), { status: code });
const settle = async () => { await Promise.resolve(); await Promise.resolve(); };

function fixture() {
  let time = 0;
  const timers = new Map();
  const results = [];
  const reads = [];
  const poll = createTerminalFilePolling({
    now: () => time,
    schedule(callback, delay) {
      const key = Symbol();
      timers.set(key, { callback, time: time + delay });
      return key;
    },
    cancel: key => timers.delete(key),
    read: signal => new Promise((resolve, reject) => reads.push({ signal, resolve, reject })),
    receive: data => results.push(data),
    fail: (error, retained) => results.push({ error, retained }),
    clear: () => results.push(null),
    active: data => data.hasActive,
    expiry: nextTerminalFileExpiry,
  });

  function advance(delta) {
    const target = time + delta;
    const due = [...timers].filter(([, timer]) => timer.time <= target).sort(([, a], [, b]) => a.time - b.time);
    for (const [key, timer] of due) {
      if (!timers.delete(key)) continue;
      time = timer.time;
      timer.callback();
    }
    time = target;
  }
  return { poll, timers, results, reads, advance };
}

test("4-second silent polling is serialized, stops when inactive, and visibility forces one refresh", async () => {
  const { poll, reads, results, advance, timers } = fixture();
  poll.setActivity(true, false);
  assert.equal(reads.length, 1);
  reads[0].resolve({ hasActive: true, items: [{ id: "a" }], page: 2 });
  await settle();
  advance(3999);
  assert.equal(reads.length, 1);
  advance(1);
  assert.equal(reads.length, 2);
  assert.equal(timers.size, 0);
  advance(8000);
  assert.equal(reads.length, 2);
  assert.equal(results.at(-1).page, 2);
  reads[1].resolve({ hasActive: false, items: [{ id: "a" }] });
  await settle();
  advance(10000);
  assert.equal(reads.length, 2);
  poll.setActivity(false, false);
  assert.equal(results.at(-1), null);
  poll.setActivity(true, false);
  poll.setActivity(true, false);
  assert.equal(reads.length, 3);
  poll.stop();
  assert.equal(reads[2].signal.aborted, true);
});

test("overlay pauses and aborts a poll without erasing the current record snapshot", async () => {
  const { poll, reads, results, advance } = fixture();
  poll.setActivity(true, false);
  reads[0].resolve({ hasActive: true, items: [{ id: "current" }] });
  await settle();
  advance(4000);
  poll.setActivity(true, true);
  assert.equal(reads[1].signal.aborted, true);
  reads[1].resolve({ hasActive: true, items: [{ id: "old-result" }] });
  advance(15000);
  await settle();
  assert.equal(results.at(-1).items[0].id, "current");
  assert.equal(reads.length, 2);
  void poll.refresh();
  assert.equal(reads.length, 2);
  poll.setActivity(true, false);
  assert.equal(reads.length, 3);
  poll.stop();
});

test("hidden and torn-down epochs reject late data even without abort-aware transport", async () => {
  const old = fixture();
  old.poll.setActivity(true, false);
  old.poll.setActivity(false, false);
  assert.equal(old.reads[0].signal.aborted, true);
  old.reads[0].resolve({ hasActive: true, items: [{ id: "hidden" }] });
  await settle();
  assert.deepEqual(old.results, [null]);
  old.advance(10000);
  assert.equal(old.reads.length, 1);
  old.poll.setActivity(true, false);
  old.poll.stop();
  old.reads[1].resolve({ hasActive: false, items: [{ id: "previous-page" }] });
  await settle();
  assert.deepEqual(old.results, [null]);
});

test("503 retains last page and 403 discards it, clears timers and forces fresh request", async () => {
  const { poll, reads, results, advance, timers } = fixture();
  poll.setActivity(true, false);
  reads[0].resolve({ hasActive: true, items: [{ id: "a" }] });
  await settle();
  advance(4000);
  reads[1].reject(status(503, "temporarily unavailable"));
  await settle();
  assert.equal(results.at(-1).retained, true);
  advance(4000);
  reads[2].reject(status(403, "no Scope"));
  await settle();
  assert.equal(results.at(-1).retained, false);
  assert.equal(timers.size, 0);
  advance(10000);
  assert.equal(reads.length, 3);
  void poll.refresh();
  assert.equal(reads.length, 4);
  poll.stop();
});

test("TTL uses server time, expires immediately, and refreshes only each elapsed target", async () => {
  const { poll, reads, results, advance } = fixture();
  const items = [{ id: "earlier", stage: "ready", expiresAt: 51_000 }, { id: "later", stage: "ready", expiresAt: 52_000 }];
  poll.setActivity(true, false);
  const state = { hasActive: false, serverNow: 50_000, items };
  reads[0].resolve(state);
  await settle();
  assert.equal(terminalFileRemaining(items[0].expiresAt, results[0], 999), 1);
  assert.equal(terminalFileRemaining(items[0].expiresAt, results[0], 1000), 0);
  advance(1000);
  assert.equal(reads.length, 2);
  reads[1].resolve({ ...state, serverNow: 51_000 });
  await settle();
  advance(0);
  assert.equal(reads.length, 2);
  advance(1000);
  assert.equal(reads.length, 3);
  reads[2].resolve({ ...state, serverNow: 52_000 });
  await settle();
  advance(1000);
  assert.equal(reads.length, 3);
  poll.stop();
});

test("contact between entries uses fresh ACL results, mutation invalidation, and isolated Scope generations", () => {
  const privileged = terminalFileScopeKey({ identity: { user_id: "fixture" }, version: 1 });
  const revoked = terminalFileScopeKey({ identity: { user_id: "fixture" }, version: 2 });
  const cache = createTerminalFileRecordCache(2);
  const changes = [];
  const unsubscribe = cache.listen(scope => changes.push(scope));
  const row = { id: "a", downloadAllowed: true, revision: "1" };
  const [device] = cache.reconcile(privileged, [row]);
  assert.equal(cache.reconcile(privileged, [{ ...row }])[0], device);
  assert.deepEqual(cache.reconcile(privileged, []), []);
  const restricted = { ...row, downloadAllowed: false };
  assert.deepEqual(cache.reconcile(revoked, [restricted]), [restricted]);
  assert.notEqual(cache.reconcile(revoked, [restricted])[0], device);
  cache.invalidate(revoked, "a");
  assert.deepEqual(changes, [revoked]);
  assert.notEqual(cache.reconcile(revoked, [{ ...restricted }])[0], restricted);
  unsubscribe();
  cache.invalidate(revoked, "a");
  assert.deepEqual(changes, [revoked]);
});
