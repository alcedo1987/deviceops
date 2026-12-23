import assert from "node:assert/strict";
import test from "node:test";
import { authorityFixture } from "../e2e/authority-fixture.mjs";
import { consoleAgentAccess, readConsoleAuthority } from "./session-authority.mjs";

const unscoped = authorityFixture([]);
const scoped = authorityFixture(["agent.thread.read"], { global: false });
const writer = authorityFixture(["agent.thread.read", "agent.thread.write"], { global: false });
const signal = new AbortController().signal;
const identity = row => async (path, requestSignal) => {
  assert.equal(path, "/api/v1/ops/auth/whoami");
  assert.equal(requestSignal, signal);
  return { result: row };
};

test("Agent controls follow explicit read and write actions for the same compatibility role", () => {
  const session = { status: "ready", modules: { agentChat: true }, identity: scoped,
    capabilities: { agent_chat: true, agent_chat_write: true } };
  assert.deepEqual(consoleAgentAccess(session), { enabled: true, canWrite: false });
  assert.deepEqual(consoleAgentAccess({ ...session, identity: writer }), { enabled: true, canWrite: true });
  for (const patch of [{ status: "checking" }, { modules: {} }, { identity: unscoped },
    { modules: { agentChat: true, profileOnly: true } }, { capabilities: { agent_chat: "true" } }]) {
    assert.deepEqual(consoleAgentAccess({ ...session, ...patch }), { enabled: false, canWrite: false });
  }
});

test("an account-only or profile-only shell does not fetch Jarvis capabilities", async () => {
  const denyOtherRead = () => assert.fail("unexpected Jarvis capability request");
  for (const [modules, row] of [
    [{ businessJarvis: true }, unscoped],
    [{ businessJarvis: true, profileOnly: true }, unscoped],
  ]) {
    assert.deepEqual(await readConsoleAuthority(modules, signal, identity(row), denyOtherRead),
      { identity: row, capabilities: null, message: "" });
  }
});

test("Jarvis only accepts capability responses from the same authority epoch", async () => {
  const modules = { businessJarvis: true };
  const flags = { authz_version: scoped.authz_version, agent_chat: true };
  const read = async (path, current) => {
    assert.equal(path, "/capabilities");
    assert.equal(current, signal);
    return flags;
  };
  assert.deepEqual(await readConsoleAuthority({ ...modules, profileOnly: true }, signal, identity(scoped), read),
    { identity: scoped, capabilities: flags, message: "" });
  for (const invalid of [{ bad: true }, { ...scoped, actions: ["agent.thread.read"] }, { ...scoped, scopes: {} }]) {
    await assert.rejects(readConsoleAuthority(modules, signal, identity(invalid),
      () => assert.fail("Bad identity must finish first")), /身份与权限响应无法验证/);
  }
  const stale = await readConsoleAuthority(modules, signal, identity(scoped), async () => ({ ...flags, authz_version: "2" }));
  assert.equal(stale.capabilities, null);
  const forbidden = await readConsoleAuthority(modules, signal, identity(scoped), async () => {
    throw Object.assign(new Error("denied"), { status: 403 });
  });
  assert.equal(forbidden.identity, scoped);
  assert.equal(forbidden.capabilities, null);
  await assert.rejects(readConsoleAuthority(modules, signal, identity(scoped), async () => {
    throw Object.assign(new Error("expired"), { status: 401 });
  }), { status: 401 });
});

test("SSE and cross-tab version vectors advance independently and reject corrupted or older projections", async () => {
  const { mergeAuthorityVersions, coversAuthorityVersions } = await import("./session-authority.mjs");
  const first = mergeAuthorityVersions({}, {
    authz_version: "9007199254740992", operation_event_version: "9007199254740995",
  });
  const second = mergeAuthorityVersions(first, {
    authz_version: "9007199254740993", operation_event_version: "9007199254740994",
  });
  assert.deepEqual(second, { authz_version: "9007199254740993", operation_event_version: "9007199254740995" });
  const third = mergeAuthorityVersions(second, { operation_event_version: "9223372036854775807" });
  assert.equal(mergeAuthorityVersions(third, { authz_version: "01", operation_event_version: "9223372036854775808" }), third);
  assert.equal(coversAuthorityVersions(first, second), false);
  assert.equal(coversAuthorityVersions(second, third), false);
  assert.equal(coversAuthorityVersions(third, second), true);
  assert.equal(coversAuthorityVersions({ authz_version: third.authz_version }, third), false);
});
