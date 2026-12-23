import assert from "node:assert/strict";
import test from "node:test";
import { consoleNavigation } from "./navigation.mjs";
import { canAccessConsoleRoute, consoleHref, consolePath, parseConsoleRoute } from "./route.mjs";

const stats = "agent.stats.read";
const chat = "agent.thread.read";
const account = "account.session.read";
const route = parseConsoleRoute(consoleHref("agent-stats"));
const views = access => consoleNavigation(access).flatMap(group => group.items.map(item => item.view));

function access(actions, scopes, modules = {}) {
  return {
    identity: { user_id: "fixture", role: "admin", actions: [account, ...actions], scopes },
    capabilities: { agent_chat: true },
    modules: { unified: true, agentChat: true, ...modules },
  };
}

test("stats route accepts only its view and normalizes fragments", () => {
  const path = consolePath + "?view=agent-stats";
  assert.equal(consoleHref("agent-stats"), path);
  assert.equal(parseConsoleRoute(path + "#irrelevant").canonicalHref, path);
  for (const tail of ["&window=day", "&offset=0", "&tab=day", "&id=one", "&view=agent-stats"]) {
    assert.equal(parseConsoleRoute(path + tail).kind, "not-found");
  }
});

test("stats-only grant opens the independent Jarvis link without chat authority", () => {
  const statsOnly = access([stats], { [stats]: { global: true } });
  statsOnly.capabilities = null;
  assert.equal(canAccessConsoleRoute(route, statsOnly), true);
  assert.equal(canAccessConsoleRoute(parseConsoleRoute(consoleHref("agent")), statsOnly), false);
  assert.deepEqual(views(statsOnly), ["agent-stats", "profile"]);
  assert.equal(consoleNavigation(statsOnly)[0].label, "Jarvis 智能运维");
});

test("missing explicit global stats grant or formal module hides the link and blocks entry", () => {
  for (const unauthorized of [
    access([], {}),
    access([chat], { [chat]: { global: true } }),
    access([stats], { [stats]: { global: false } }),
    access([], { [stats]: { global: true } }),
    access([stats], { [stats]: { global: true } }, { agentChat: false }),
    access([stats], { [stats]: { global: true } }, { unified: false }),
    access([stats], { [stats]: { global: true } }, { profileOnly: true }),
  ]) {
    assert.equal(canAccessConsoleRoute(route, unauthorized), false);
    assert.equal(views(unauthorized).includes("agent-stats"), false);
  }
});
