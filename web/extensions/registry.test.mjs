import test from "node:test";
import assert from "node:assert/strict";
import { registry, extensions } from "./registry.mjs";
import { consoleNavigation } from "../shell/navigation.mjs";
import { canAccessConsoleRoute, parseConsoleRoute, consoleHref } from "../shell/route.mjs";

test("only compiled and authorized modules can be entered", () => {
  const access = { identity: { user_id: "fixture", actions: ["governance.read"] },
    modules: { unified: true } };
  for (const { id } of extensions) {
    assert.equal(canAccessConsoleRoute(parseConsoleRoute(consoleHref(id)), access), false);
    assert.ok(!consoleNavigation(access).flatMap(g => g.items).some(item => item.view === id));
  }
  assert.equal(consoleHref("x-never-compiled"), null);
});
test("registry rejects duplicates and incomplete declarations", () => {
  const entry = { id: "x-test", label: "test", permission: "x-test.read", tabs: [],
    dependencies: ["unified"], experimental: true };
  assert.throws(() => registry([entry, entry]));
  assert.throws(() => registry([{ ...entry, permission: "" }]));
});
