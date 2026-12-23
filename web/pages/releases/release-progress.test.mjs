import assert from "node:assert/strict";
import test from "node:test";
import { canPushReleaseBatch, needsFirstBatchPush, pollVisibleReleaseProgress, shouldPollReleaseProgress } from "./release-progress.mjs";

test("release polling requires an active task or batch and stops at terminal states and confirmation", () => {
  const running = { status: "running" };
  const pushing = { status: "pushing" };
  assert.equal(shouldPollReleaseProgress(running, null, null, false), true);
  assert.equal(shouldPollReleaseProgress({ status: "pending" }, pushing, null, false), true);
  assert.equal(shouldPollReleaseProgress({ status: "pending" }, null, { attending: 1 }, false), true);
  assert.equal(shouldPollReleaseProgress({ status: "pending" }, null, { attending: 0 }, false), false);
  assert.equal(shouldPollReleaseProgress(running, pushing, { attending: 1 }, true), false);
  assert.equal(shouldPollReleaseProgress(null, pushing, { attending: 1 }, false), false);
  for (const status of ["draft", "paused", "completed", "cancelled"]) {
    assert.equal(shouldPollReleaseProgress({ status }, pushing, { attending: 1 }, false), false, status);
  }
});

test("the visibility timer polls every four seconds and aborts on hide and cleanup", () => {
  const visibility = new EventTarget();
  function show(state) {
    visibility.visibilityState = state;
    visibility.dispatchEvent(new Event("visibilitychange"));
  }
  visibility.visibilityState = "hidden";
  const timers = new Set();
  const clock = {
    setInterval(callback, delay) { assert.equal(delay, 4000); timers.add(callback); return callback; },
    clearInterval(callback) { assert.ok(timers.delete(callback)); },
  };
  const calls = [];
  const cleanup = pollVisibleReleaseProgress(signal => calls.push(signal), visibility, clock);
  assert.equal(timers.size, 0);
  show("visible");
  show("visible");
  assert.equal(timers.size, 1);
  assert.equal(calls.length, 0);
  function tick() {
    for (const timer of timers) timer();
  }
  tick();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].aborted, false);
  show("hidden");
  assert.equal(timers.size, 0);
  assert.equal(calls[0].aborted, true);
  tick();
  assert.equal(calls.length, 1);
  show("visible");
  tick();
  assert.equal(calls.length, 2);
  assert.equal(calls[1].aborted, false);
  cleanup();
  assert.equal(calls[1].aborted, true);
  show("hidden");
  show("visible");
  assert.equal(timers.size, 0);
});

test("direct batch push and first-push guidance follow task and pending device states", () => {
  const running = { status: "running" };
  const pendingBatch = { status: "pending", pending_devices: 2 };
  const completeBatch = { status: "completed", pending_devices: 1 };
  assert.equal(canPushReleaseBatch(running, pendingBatch), true);
  assert.equal(canPushReleaseBatch(running, completeBatch), false);
  assert.equal(canPushReleaseBatch(running, pendingBatch, 0), false);
  assert.equal(canPushReleaseBatch(running, pendingBatch, "2"), false);
  assert.equal(canPushReleaseBatch({ status: "draft" }, pendingBatch), false);
  assert.equal(needsFirstBatchPush(running, [pendingBatch, pendingBatch]), true);
  assert.equal(needsFirstBatchPush(running, [pendingBatch, completeBatch]), false);
  assert.equal(needsFirstBatchPush(running, []), false);
  assert.equal(needsFirstBatchPush({ status: "draft" }, [pendingBatch]), false);
});
