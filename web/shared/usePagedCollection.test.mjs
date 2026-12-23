import assert from "node:assert/strict";
import test from "node:test";
import { collectionIdentity, createOffsetPageSource, normalizePage, pageNumbers, pageWindow, startCollectionRequest } from "./pagination.mjs";

const nextTick = () => new Promise(resolve => setImmediate(resolve));

test("pagination clamps page size and can navigate without a known total", () => {
  assert.deepEqual(normalizePage({ page: 0, pageSize: 100 }), { page: 1, pageSize: 10 });
  assert.deepEqual(normalizePage({ page: 4, pageSize: 20 }), { page: 4, pageSize: 20 });
  assert.deepEqual(pageWindow({ page: 2, pageSize: 20, total: 40 }), { previous: true, next: false, pages: 2 });
  assert.deepEqual(pageWindow({ page: 1, pageSize: 50, hasNext: true }), { previous: false, next: true, pages: undefined });
  assert.deepEqual(pageWindow({ page: 2, pageSize: 50, total: 0 }), { previous: true, next: false, pages: 1 });
});

test("numbered pagination shows the current window and both ends", () => {
  assert.deepEqual(pageNumbers(1, 1), [1]);
  assert.deepEqual(pageNumbers(1, 3), [1, 2, 3]);
  assert.deepEqual(pageNumbers(1, 20), [1, 2, 3, 4, 5, null, 20]);
  assert.deepEqual(pageNumbers(9, 20), [1, null, 8, 9, 10, 11, null, 20]);
  assert.deepEqual(pageNumbers(20, 20), [1, null, 16, 17, 18, 19, 20]);
});

test("query identity changes with scope, tab, target, and filter, independent of key order", () => {
  const original = { listKey: "devices", scopeGeneration: 1, filters: { status: "online", options: { name: "1", class: "a" } }, tab: "all" };
  const reordered = { ...original, filters: { options: { class: "a", name: "1" }, status: "online" } };
  const identity = collectionIdentity(original);
  assert.equal(collectionIdentity(reordered), identity);
  for (const patch of [{ scopeGeneration: 2 }, { tab: "other" }, { targetId: "d1" }, { filters: { status: "offline" } }]) {
    assert.notEqual(collectionIdentity({ ...original, ...patch }), identity);
  }
});

test("a cancelled old request cannot overwrite a newer scope even if source ignores abort", async () => {
  const results = [];
  let resolveOlder;
  let signal;
  const cancel = startCollectionRequest((_, activeSignal) => {
    signal = activeSignal;
    return new Promise(resolve => { resolveOlder = resolve; });
  }, {}, result => results.push(result));
  await nextTick();
  cancel();
  assert.equal(signal.aborted, true);
  startCollectionRequest(async () => ({ items: ["new"] }), {}, result => results.push(result));
  resolveOlder({ items: ["old"] });
  await nextTick();
  assert.deepEqual(results, [{ data: { items: ["new"] } }]);
});

test("cancellation suppresses startup and stale error states", async () => {
  const results = [];
  const cancel = startCollectionRequest(() => assert.fail("aborted before source started"), {}, result => results.push(result));
  cancel();
  const failure = new Error("会话已过期");
  startCollectionRequest(() => { throw failure; }, {}, result => results.push(result));
  let reject;
  const cancelRejection = startCollectionRequest(() => new Promise((_, fail) => { reject = fail; }), {}, result => results.push(result));
  await nextTick();
  cancelRejection();
  reject(new Error("old failure"));
  await nextTick();
  assert.deepEqual(results, [{ error: failure }]);
});

test("fixed offset windows obey the query cap and preserve honest partial ranges", async () => {
  const offsets = [];
  const signal = new AbortController().signal;
  const source = createOffsetPageSource(async ({ offset, filters }, actualSignal) => {
    offsets.push(offset);
    assert.equal(actualSignal, signal);
    assert.deepEqual(filters, { scope: "scoped" });
    return { items: Array.from({ length: 100 }, (_, index) => offset + index), total: 10002 };
  });
  assert.deepEqual(await source({ page: 1000, pageSize: 10, filters: { scope: "scoped" } }, signal),
    { items: [9990, 9991, 9992, 9993, 9994, 9995, 9996, 9997, 9998, 9999], total: 10000, hasNext: false, capped: true });
  assert.deepEqual(await source({ page: 1001, pageSize: 10 }, signal), { items: [], hasNext: false, capped: true });
  assert.deepEqual(offsets, [9900]);

  const untotalled = createOffsetPageSource(async () => ({ items: Array.from({ length: 13 }, (_, index) => index) }));
  assert.equal((await untotalled({ page: 1, pageSize: 10 }, signal)).hasNext, true);
  assert.deepEqual(await untotalled({ page: 2, pageSize: 10 }, signal),
    { items: [10, 11, 12], total: undefined, hasNext: false, capped: false });
});
