import { consoleFixture } from "../e2e/authority-fixture.mjs";
import assert from "node:assert/strict";
import test from "node:test";
import { defaultConsolePreferences, readConsolePreferences, writeConsolePreferences } from "./preferences.mjs";

const account = (user_id, role = "admin", scope_mode = "global") => ({
  identity: { ...consoleFixture(role, scope_mode), user_id },
  modules: { unified: true, management: true, businessJarvis: true },
  capabilities: { catalog: true },
});

function storageFixture() {
  const values = new Map();
  return { values, getItem: key => values.get(key), setItem: (key, value) => values.set(key, value) };
}

test("preferences are stored only for the signed-in account and omit business data", () => {
  const storage = storageFixture();
  const admin = account("fixture-admin");
  const viewer = account("fixture-viewer", "viewer", "restricted");
  const input = {
    collapsed: true, homeView: "signing", systemExpanded: true, compactTables: true, replyBubbles: false,
    coreExpanded: false, jarvisExpanded: false,
    permissions: ["business-scope"], lastDevice: "private-device", token: "never-save",
  };
  const expected = { collapsed: true, homeView: "signing", systemExpanded: true, compactTables: true, replyBubbles: false,
    coreExpanded: false, jarvisExpanded: false };
  assert.deepEqual(writeConsolePreferences(storage, "fixture-admin", input, admin), expected);
  assert.deepEqual(readConsolePreferences(storage, "fixture-admin", admin), expected);
  assert.deepEqual(JSON.parse([...storage.values.values()][0]), expected);
  assert.deepEqual(readConsolePreferences(storage, "fixture-viewer", viewer), defaultConsolePreferences);
  assert.deepEqual(readConsolePreferences(storage, "fixture-admin", viewer), defaultConsolePreferences);
  writeConsolePreferences(storage, "fixture-admin", { collapsed: false }, viewer);
  assert.deepEqual(readConsolePreferences(storage, "fixture-admin", admin), expected);
});

test("current authorization invalidates a previously allowed home", () => {
  const storage = storageFixture();
  const admin = account("fixture-user");
  writeConsolePreferences(storage, "fixture-user", { collapsed: true, homeView: "signing" }, admin);
  const viewer = account("fixture-user", "viewer", "restricted");
  assert.deepEqual(readConsolePreferences(storage, "fixture-user", viewer),
    { ...defaultConsolePreferences, collapsed: true });
  assert.equal(writeConsolePreferences(storage, "fixture-user", { homeView: "tasks" }, admin).homeView, "overview");
  assert.equal(writeConsolePreferences(storage, "fixture-user", { homeView: "?view=devices" }, admin).homeView, "overview");
  assert.equal(writeConsolePreferences(storage, "fixture-user", { homeView: "devices" }, admin).homeView, "devices");
});

test("disabled or corrupted storage falls back safely", () => {
  const fixture = account("fixture-user");
  const disabled = { getItem() { throw new Error("disabled"); }, setItem() { throw new Error("disabled"); } };
  assert.deepEqual(readConsolePreferences(disabled, "fixture-user", fixture), defaultConsolePreferences);
  assert.deepEqual(writeConsolePreferences(disabled, "fixture-user", { collapsed: true }, fixture),
    { ...defaultConsolePreferences, collapsed: true });
  assert.deepEqual(readConsolePreferences({ getItem: () => "broken JSON" }, "fixture-user", fixture), defaultConsolePreferences);
});

test("profile-only defaults stay local and fall back to the profile after grants are revoked", () => {
  const storage = storageFixture();
  const admin = account("fixture-revoked");
  writeConsolePreferences(storage, "fixture-revoked", { homeView: "devices" }, admin);
  const revoked = { ...admin, identity: { ...admin.identity, scope_mode: "restricted", label_grants: [] },
    modules: { ...admin.modules, profileOnly: true } };
  assert.deepEqual(readConsolePreferences(storage, "fixture-revoked", revoked),
    { ...defaultConsolePreferences, homeView: "profile" });
  assert.deepEqual(writeConsolePreferences(storage, "fixture-revoked", { collapsed: true, homeView: "signing" }, revoked),
    { ...defaultConsolePreferences, collapsed: true, homeView: "profile" });
  assert.equal(readConsolePreferences(storage, "someone-else", revoked).collapsed, false);
});
