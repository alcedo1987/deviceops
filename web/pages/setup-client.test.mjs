import test from "node:test";
import assert from "node:assert/strict";
import { approveSetupSessions, issueSetupCode, loadSetupCodePage, loadSetupKits,
  readSetupSession, revokeSetupCode, setupApprovalPayload, setupIssuePayload, setupQuery, uploadSetupKit } from "./setup-client.mjs";

const codeID = "b0219000-0000-4000-a000-000000000001";
const sessionID = "b0219000-0000-4000-a000-000000000002";
const otherSessionID = "b0219000-0000-4000-a000-000000000003";
const org = { kind: "organization", selectable: true, id: "a".repeat(64), project_id: "project-a", path: [{ key: "region", value: "A" }] };
const expires = "2026-12-01T00:00:00.000Z";
const kit = {
  file_id: "b0219000-0000-4000-a000-000000000004", file_name: "synthetic.apk", file_size: 1, platform: "android",
  artifact_version: "v1", purpose: "installer_bundle", purpose_source: "explicit", setup_only: true, sha256: "b".repeat(64),
};
const code = { code_id: codeID, org_node_id: org.id, organization: "A", kit_mode: "single", approval_mode: "manual",
  expires_at: expires, version: 1, max_uses: 3, used: 1 };
const pending = { install_session_id: sessionID, code_id: codeID, org_node_id: org.id, organization: "A",
  platform: "android", stage: "pending", version: 3, updated_at: expires, requires_short_code: true };
const admin = { role: "viewer", actions: ["setup.issue"], scopes: { "setup.issue": { global: true } } };

test("setup collection requests pin allowed filters and server paging", async () => {
  assert.equal(setupQuery("sessions", { page: 2, pageSize: 20, filters: { org_node_id: org.id, q: " new ", stage: "active",
    platform: "android", code_id: codeID, unsafe: true } }),
  "/api/v1/ops/setup/sessions?page=2&page_size=20&org_node_id=" + org.id + "&platform=android&code_id=" + codeID + "&stage=active&q=new");
  assert.throws(() => setupQuery("sessions", { filters: { stage: "unknown" } }));
  assert.throws(() => setupQuery("kits", { targetId: ".." }));
  const get = result => async () => ({ result, canWrite: true });
  assert.deepEqual((await loadSetupCodePage({}, undefined, get({ items: [code], total: 1 }))).items, [code]);
  await assert.rejects(loadSetupCodePage({}, undefined, get({ items: [{ ...code, code: "223456" }], total: 1 })));
  const allowed = await loadSetupKits({ targetId: org.id }, undefined, get({ items: [kit], total: 1 }));
  assert.deepEqual(allowed.items, [kit]);
  await assert.rejects(loadSetupKits({ targetId: org.id }, undefined, get({ items: [{ ...kit, purpose_source: "legacy_fallback" }], total: 1 })));
});

test("code issuance defaults are bounded and rechecks the global setup.issue scope", async () => {
  const details = { target: org, mode: "single", file: kit, approval: "auto", ttl: 15, quota: 8, identity: admin };
  assert.equal(setupIssuePayload({ ...details, ttl: 61 }), null);
  assert.equal(setupIssuePayload({ ...details, quota: 0 }), null);
  assert.equal(setupIssuePayload({ ...details, identity: { role: "operator", scope_mode: "global" } }), null);
  assert.equal(setupIssuePayload({ ...details, target: { ...org, kind: "project" } }), null);
  const expected = { org_node_id: org.id, kit_mode: "single", approval_mode: "auto", file_id: kit.file_id,
    ttl_minutes: 15, max_uses: 8 };
  assert.deepEqual(setupIssuePayload(details), expected);
  assert.deepEqual(await issueSetupCode(expected, undefined, async (path, _, body, method) => {
    assert.equal(path, "/api/v1/ops/setup/codes");
    assert.equal(method, "POST");
    assert.deepEqual(body, expected);
    return { result: { code_id: codeID, expires_at: expires, code: "223456" } };
  }), { code: "223-456", id: codeID, expiresAt: expires });
  await revokeSetupCode(code, undefined, async (path, _, body) => {
    assert.equal(path, "/api/v1/ops/setup/codes/" + codeID + "/revoke");
    assert.deepEqual(body, { expected_version: 1 });
    return { result: { revoked: true } };
  });
});

test("batch approval binds versions and each short code; one override belongs to one session", async () => {
  const second = { ...pending, install_session_id: otherSessionID, version: 4 };
  const short = { [sessionID]: "234567", [otherSessionID]: "345678" };
  assert.equal(setupApprovalPayload([pending, second], "synthetic", { [sessionID]: "234567" }, null), null);
  assert.equal(setupApprovalPayload([pending, second], "synthetic", short, org), null);
  assert.equal(setupApprovalPayload([{ ...pending, approved_at: expires }], "synthetic", short, org), null);
  assert.equal(setupApprovalPayload([pending, pending], "synthetic", short, null), null);
  const body = setupApprovalPayload([pending, second], "synthetic", short, null);
  assert.deepEqual(body.items, [{ install_session_id: sessionID, expected_version: 3, device_short_code: "234567" },
    { install_session_id: otherSessionID, expected_version: 4, device_short_code: "345678" }]);
  assert.deepEqual(setupApprovalPayload([pending], "synthetic", short, org).override_org_node_id, org.id);
  assert.equal(await approveSetupSessions(body, undefined, async () => ({ result: { approved: 2 } })), 2);
  await assert.rejects(approveSetupSessions(body, undefined, async () => ({ result: { approved: 1 } })));
});

test("session detail cannot project completion without approved and observed timestamps", async () => {
  const get = result => async () => ({ result });
  const events = [{ event_id: 1, event_type: "redeemed", occurred_at: expires, stage_after: "pull" }];
  await readSetupSession(sessionID, undefined, get({ session: pending, events }));
  await assert.rejects(readSetupSession(otherSessionID, undefined, get({ session: pending, events })));
  await assert.rejects(readSetupSession(sessionID, undefined, get({ session: { ...pending, stage: "complete" }, events })));
});

test("setup kit uses dedicated multipart scope and must be returned as setup-only", async () => {
  const file = new File([new Uint8Array([1])], kit.file_name);
  const details = { file, digest: kit.sha256, metadata: { purpose: "installer_bundle", platform: "android", artifact_version: "v1" },
    partition: { scope_mode: "restricted", scope_key: "region", scope_value: "A" }, artifactSignature: "A".repeat(86) };
  const reply = { ...kit, file_type: "apk", scope_mode: "restricted", scope_key: "region", scope_value: "A" };
  assert.equal((await uploadSetupKit(details, org, undefined, async (path, _, form, method) => {
    assert.equal(path, "/api/v1/ops/setup/kits");
    assert.equal(method, "POST");
    assert.equal(form.get("sha256"), kit.sha256);
    assert.equal(form.get("org_node_id"), org.id);
    assert.equal(form.get("project_id"), org.project_id);
    assert.deepEqual(JSON.parse(form.get("org_path")), org.path);
    assert.equal(form.get("artifact_signature"), details.artifactSignature);
    return { result: reply };
  })).file_id, kit.file_id);
  await assert.rejects(uploadSetupKit(details, org, undefined, async () => ({ result: { ...reply, setup_only: false } })));
  await assert.rejects(uploadSetupKit({ ...details, artifactSignature: "" }, org, undefined, () => assert.fail("unsigned upload sent")));
});
