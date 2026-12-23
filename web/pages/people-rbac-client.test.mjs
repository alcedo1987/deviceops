import test from "node:test";
import assert from "node:assert/strict";
import { authoritySignature, readConsoleAuthority } from "../shell/session-authority.mjs";
import { listRBAC, previewRBACAssignment, rbacEffectiveAccess, rbacMutation, rbacRole, rbacVersion, submitRBAC } from "./people-rbac-client.mjs";

const unit = "10000000-0000-4000-8000-000000000001";
const role = "10000000-0000-4000-8000-000000000002";
const requestId = "10000000-0000-4000-8000-000000000003";
const scope = { role_id: role, project_id: "fixture-project", node_id: "a".repeat(64), descendants: false };
const current = "9007199254740993";
const signal = new AbortController().signal;
const scopes = { "agent.thread.read": { global: true, nodes: [] }, "role.manage": { global: true, nodes: [] } };
const who = { user_id: "fixture-admin", username: "Fixture Admin", authz_version: current,
  actions: Object.keys(scopes), scopes, capabilities_sha256: "b".repeat(64), emergency_read_only: false };
const json = (body, status = 200, cache = "no-store") => new Response(JSON.stringify(body), {
  status, headers: { "Content-Type": "application/json", "Cache-Control": cache },
});

test("authority version strings stay exact and every relevant change invalidates the signature", () => {
  assert.equal(rbacVersion("9223372036854775807"), true);
  assert.equal(rbacVersion("9223372036854775808"), false);
  assert.equal(rbacVersion("0"), false);
  assert.equal(rbacVersion("01"), false);
  const baseline = authoritySignature(who, { device: true });
  for (const diff of [
    { authz_version: "9007199254740994" }, { capabilities_sha256: "c".repeat(64) }, { actions: ["org.read"] },
    { rbac_management_enabled: true }, { emergency_read_only: true },
  ]) assert.notEqual(authoritySignature({ ...who, ...diff }, { device: true }), baseline);
});

test("changed whoami is observable before the optional Jarvis result", async () => {
  const events = [];
  let release;
  const pending = readConsoleAuthority({ businessJarvis: true }, signal,
    async () => ({ result: who }),
    async () => { events.push("jarvis"); return new Promise(resolve => { release = resolve; }); },
    identity => events.push(identity.authz_version));
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(events, [current, "jarvis"]);
  release({ authz_version: current });
  assert.deepEqual((await pending).identity.actions, who.actions);
});

test("RBAC routes remain same-origin, page responses stay bound, and old errors are not projected", async () => {
  const item = { id: unit, parent_id: "", name: "Fixture", revision: "2", has_children: false, member_count: 0 };
  const result = await listRBAC("organizations", { page: 2, pageSize: 10, parentId: "", q: "fixture" }, signal,
    async (path, options) => {
      assert.equal(path, "/api/v1/ops/rbac/org-units?page=2&page_size=10&q=fixture&parent_id=");
      assert.equal(options.credentials, "same-origin");
      assert.equal(options.mode, "same-origin");
      assert.equal(options.redirect, "error");
      assert.equal(options.cache, "no-store");
      return json({ page: 2, page_size: 10, total: 11, items: [item] });
    });
  assert.deepEqual(result.items, [item]);
  await assert.rejects(listRBAC("organizations", {}, signal,
    async () => json({ page: 1, page_size: 20, total: 1, items: [item] }, 200, "public")), /无法核对/);
  await assert.rejects(rbacRole(role, signal, async () =>
    json({ id: unit, name: "Wrong", builtin_key: "", revision: "1", actions: [], binding_count: 0 })), /无法核对/);
  await assert.rejects(listRBAC("members", {}, signal, async () => json({ message: "private" }, 403)),
    error => error.status === 403 && !error.message.includes("private"));
  await assert.rejects(listRBAC("bindings", { id: "operator\u0000" }, signal, async () => assert.fail("invalid id")), /账号|引用/);
});

test("legacy member references use one canonical path segment and preserve raw list identities", async () => {
  const boundary = "😀".repeat(50);
  const identities = [
    ["fixture:account-0._", "fixture:account-0._"],
    [" user-中文 空格/% ", "~IHVzZXIt5Lit5paHIOepuuagvC8lIA"],
    ["a\\b?#", "~YVxiPyM"],
    ["user-~mark", "~dXNlci1-bWFyaw"],
    ["~dXNlcg", "~fmRYTmxjZw"],
    [".", "~Lg"],
    ["..", "~Li4"],
    ["   ", "~ICAg"],
    [boundary, "~" + Buffer.from(boundary).toString("base64url")],
  ];
  const page = items => json({ page: 1, page_size: 20, total: items.length, items });
  const people = identities.map(([id]) => ({
    user_id: id, username: id, org_unit_id: "", org_name: "", revision: "1", disabled: false, protected: false,
  }));
  assert.deepEqual((await listRBAC("members", {}, signal, async () => page(people))).items, people);
  for (const [id, segment] of identities) {
    const path = "/api/v1/ops/rbac/members/" + segment + "/bindings";
    const item = { ...scope, id: requestId, user_id: id, selector: "device_node" };
    const { items } = await listRBAC("bindings", { id }, signal, async requested => {
      assert.equal(requested, path + "?page=1&page_size=20");
      assert.equal(new URL(requested, "https://fixture.invalid").pathname, path);
      return page([item]);
    });
    assert.deepEqual(items, [item]);
    if (segment !== id) {
      await assert.rejects(listRBAC("bindings", { id }, signal,
        async () => page([{ ...item, user_id: segment }])), /无法核对/);
    }
  }
});

test("legacy member writes share the canonical reference and receipts must preserve the original member", async () => {
  const id = " user-中文 空格/% ";
  const segment = "~IHVzZXIt5Lit5paHIOepuuagvC8lIA";
  const member = "/members/" + segment;
  const scenarios = [
    ["memberAssign", { id, org_unit_id: unit }, "PUT", member, id],
    ["memberClear", { id, expected_org_unit_id: unit }, "DELETE", member, id],
    ["bindingCreate", { user_id: id, ...scope }, "POST", member + "/bindings", role],
    ["bindingDelete", { user_id: id, id: requestId }, "DELETE", member + "/bindings/" + requestId, requestId],
  ];
  for (const [kind, fields, method, path, subject] of scenarios) {
    const mutation = rbacMutation(kind, fields, current);
    const readReceipt = ref => async (actual, options) => {
      assert.equal(actual, "/api/v1/ops/rbac" + path);
      assert.equal(options.method, method);
      return json({ subject_ref: ref, authz_version: current, result: "ok" }, mutation.status);
    };
    assert.equal((await submitRBAC(mutation, requestId, signal, readReceipt(subject))).subject_ref, subject);
    if (path === member) {
      await assert.rejects(submitRBAC(mutation, requestId, signal, readReceipt(segment)), /无法核对/);
      await assert.rejects(submitRBAC(mutation, requestId, signal, readReceipt(id.trim())), /无法核对/);
    }
  }
  for (const invalid of ["", "a\u0000", "\u001f", "\u007f", "\u0085", "\uD800", "\uDC00", "😀".repeat(51)]) {
    assert.throws(() => rbacMutation("memberAssign", { id: invalid, org_unit_id: unit }, current), /账号|引用/);
  }
});

test("every RBAC write carries revision where needed and an identical retry can reuse its key", async () => {
  const scenarios = [
    ["orgCreate", { name: "Fixture", parent_id: "" }, "POST", "/org-units", { name: "Fixture", parent_id: "" }, 201],
    ["orgUpdate", { id: unit, revision: "3", name: "Fixture", parent_id: "" }, "PATCH", "/org-units/" + unit,
      { name: "Fixture", parent_id: "", expected_revision: "3" }, 200],
    ["orgDelete", { id: unit, revision: "3" }, "DELETE", "/org-units/" + unit, { expected_revision: "3" }, 200],
    ["memberAssign", { id: "fixture:account", org_unit_id: unit }, "PUT", "/members/fixture:account",
      { org_unit_id: unit, expected_org_unit_id: "" }, 200],
    ["memberClear", { id: "fixture-account", expected_org_unit_id: unit }, "DELETE", "/members/fixture-account",
      { expected_org_unit_id: unit }, 200],
    ["memberStatus", { id: "fixture-account", revision: "3", disabled: true }, "PATCH", "/members/fixture-account/status",
      { expected_revision: "3", disabled: true }, 200],
    ["roleCreate", { name: "Fixture", actions: ["release.read", "device.read"] }, "POST", "/roles",
      { name: "Fixture", actions: ["device.read", "release.read"] }, 201],
    ["roleUpdate", { id: role, revision: "3", name: "Fixture", actions: [] }, "PATCH", "/roles/" + role,
      { name: "Fixture", actions: [], expected_revision: "3" }, 200],
    ["roleDelete", { id: role, revision: "3" }, "DELETE", "/roles/" + role, { expected_revision: "3" }, 200],
    ["defaultsSave", { id: unit, revision: "3", defaults: [{ ...scope, name: "UI only" }] }, "PUT", "/org-units/" + unit + "/defaults",
      { defaults: [scope], expected_revision: "3" }, 200],
    ["bindingCreate", { user_id: "fixture-account", ...scope }, "POST", "/members/fixture-account/bindings",
      { ...scope, selector: "device_node" }, 201],
    ["bindingCreate", { user_id: "fixture-account", ...scope, selector: "global" }, "POST", "/members/fixture-account/bindings",
      { role_id: role, selector: "global", project_id: "", node_id: "", descendants: false }, 201],
    ["bindingDelete", { user_id: "fixture-account", id: requestId }, "DELETE", "/members/fixture-account/bindings/" + requestId, {}, 200],
    ["emergencyReadOnly", { enabled: true }, "PUT", "/emergency-read-only", { enabled: true }, 200],
  ];
  for (const [kind, fields, method, path, body, status] of scenarios) {
    const mutation = rbacMutation(kind, fields, current);
    assert.deepEqual(mutation, { method, path, body: { ...body, expected_authz_version: current }, status });
    const reader = async (url, options) => {
      assert.equal(url, "/api/v1/ops/rbac" + path);
      assert.equal(options.method, method);
      assert.equal(options.headers["Idempotency-Key"], requestId);
      assert.equal(options.headers["Content-Type"], "application/json");
      assert.deepEqual(JSON.parse(options.body), mutation.body);
      const subject = kind.startsWith("member") ? fields.id : unit;
      return json({ subject_ref: subject, authz_version: current, result: "ok" }, status);
    };
    assert.equal((await submitRBAC(mutation, requestId, signal, reader)).authz_version, current);
    assert.equal((await submitRBAC(mutation, requestId, signal, reader)).authz_version, current);
  }
  assert.throws(() => rbacMutation("roleDelete", { id: role, revision: 3 }, current), /内容无效/);
  assert.throws(() => rbacMutation("bindingCreate", { ...scope, user_id: "fixture-account" }, 3), /版本/);
});

test("assignment previews skip write keys and bind the exact candidate and revision", async () => {
  const id = "fixture-account";
  const fields = { id, revision: "3", bindings: [{ ...scope, selector: "device_node" }] };
  const preview = { authz_version: current, revision: "3", input_sha256: "a".repeat(64),
    candidate: fields.bindings, current: [], added: fields.bindings, removed: [], affected_member_count: 1 };
  const reader = async (url, options) => {
    assert.equal(url, "/api/v1/ops/rbac/members/fixture-account/assignment/preview");
    assert.equal(options.method, "POST");
    assert.equal(options.headers["Idempotency-Key"], undefined);
    assert.deepEqual(JSON.parse(options.body), { expected_authz_version: current, expected_revision: "3", bindings: fields.bindings });
    return json(preview);
  };
  assert.deepEqual(await previewRBACAssignment(fields, current, signal, reader), preview);
  await assert.rejects(previewRBACAssignment(fields, current, signal, async () => json({ ...preview, revision: "4" })), /无法核对/);
  assert.throws(() => rbacMutation("bindingReplace", fields, current), /内容无效/);
  const write = rbacMutation("bindingReplace", { ...fields, input_sha256: preview.input_sha256 }, current);
  assert.equal(write.body.input_sha256, preview.input_sha256);
  assert.deepEqual(write.body.bindings, fields.bindings);
  assert.equal(write.method, "PUT");
});

test("effective access and safe error codes are projected for the requested member only", async () => {
  const id = "fixture-account";
  const binding = { ...scope, selector: "device_node", id: unit, user_id: id };
  const effective = { user_id: id, authz_version: current, revision: "3", disabled: false, actions: [
    { action: "device.read", bindings: [binding] },
  ] };
  assert.deepEqual(await rbacEffectiveAccess(id, signal, async requested => {
    assert.equal(requested, "/api/v1/ops/rbac/members/fixture-account/effective-access");
    return json(effective);
  }), effective);
  await assert.rejects(rbacEffectiveAccess(id, signal, async () => json({ ...effective, user_id: "wrong-subject" })), /无法核对/);
  const mutation = rbacMutation("memberStatus", { id, revision: "3", disabled: true }, current);
  await assert.rejects(submitRBAC(mutation, requestId, signal, async () => json({ error: "RBAC_LAST_ADMIN", message: "private" }, 409)),
    error => error.code === "RBAC_LAST_ADMIN" && error.message.includes("受系统保护") && !error.message.includes("private"));
});
