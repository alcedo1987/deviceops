import assert from "node:assert/strict";
import test from "node:test";
import {agentToolName, updateConversationScroll} from "./agent-conversation-layout.mjs";

const item = (ordinal, body = "消息 " + ordinal) => ({run_id: "synthetic-run", ordinal, body, sender: "assistant"});

test("formal governance tool uses the same localized label as other Agent steps", () => {
  assert.equal(agentToolName("governance_refs"), "治理记录");
  assert.equal(agentToolName("device_status"), "设备状态");
  assert.equal(agentToolName("governance_read"), "governance_read");
});

test("prepending older messages offsets the current read position by the measured height increase", () => {
  const region = {scrollTop: 0, scrollHeight: 500};
  const current = [item(3), item(4)];
  let prior = updateConversationScroll(region, null, "thread-a", 0, current);
  assert.equal(region.scrollTop, 500);

  // A checkpoint or tool render can change the measured layout while the
  // conversation messages remain unchanged.
  region.scrollTop = 110;
  region.scrollHeight = 530;
  prior = updateConversationScroll(region, prior, "thread-a", 0, current);
  assert.equal(region.scrollTop, 110);

  region.scrollTop = 135;
  region.scrollHeight = 740;
  prior = updateConversationScroll(region, prior, "thread-a", 0, [item(1), item(2), ...current]);
  assert.equal(region.scrollTop, 345);

  updateConversationScroll(region, prior, "thread-a", 0, [item(1), item(2), ...current]);
  assert.equal(region.scrollTop, 345, "rerender does not compensate twice");
});

test("initial loads, thread switches, preview turns and changed latest messages continue to follow the tail", () => {
  const region = {scrollTop: 0, scrollHeight: 500};
  let prior = updateConversationScroll(region, null, "thread-a", 0, [item(2)]);
  assert.equal(region.scrollTop, 500);
  region.scrollTop = 70;
  region.scrollHeight = 690;
  prior = updateConversationScroll(region, prior, "thread-a", 0, [item(1), item(2), item(3)]);
  assert.equal(region.scrollTop, 690, "a concurrent newest message follows the tail");
  region.scrollTop = 80;
  region.scrollHeight = 730;
  prior = updateConversationScroll(region, prior, "thread-a", 0, [item(1), item(2), item(3, "最新内容续写")]);
  assert.equal(region.scrollTop, 730, "same-message deltas follow the tail");
  region.scrollTop = 90;
  prior = updateConversationScroll(region, prior, "thread-b", 0, []);
  assert.equal(region.scrollTop, 730);
  region.scrollTop = 100;
  region.scrollHeight = 780;
  updateConversationScroll(region, prior, "thread-b", 1, []);
  assert.equal(region.scrollTop, 780);
});
