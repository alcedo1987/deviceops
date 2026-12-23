import assert from "node:assert/strict";
import test from "node:test";
import { createReceiptVault } from "../administration-client.mjs";
import { enrollmentApprovalPayload, enrollmentOrganization, enrollmentPermissions, installerKeyReceipt,
  installerKeyReceiptSeconds, readCredentialCatalog, readCredentialEvents, readEnrollmentPage, renderInstallerKeyReceipt,
  validOrganizationOverride, writeCredential, writeEnrollment } from "./enrollment-client.mjs";

test("enrollment permission matrix requires the server write hint and preserves the global-only actions", () => {
  const view = { approve: false, decide: false, manageKeys: false };
  const approve = { ...view, approve: true };
  const write = { approve: true, decide: true, manageKeys: true };
  for (const [actions, hint, expected] of [
    [[], true, view],
    [["enrollment.approve"], true, approve],
    [["enrollment.approve", "enrollment.manage"], true, write],
    [["enrollment.approve", "enrollment.manage"], false, view],
    [["enrollment.manage"], undefined, view],
  ]) assert.deepEqual(enrollmentPermissions({ role: "viewer", actions }, hint), expected);
});

test("organization override is an ordered, complete path attached only to a single explicit device", () => {
  const root = { selectable: true, kind: "project", project_id: "lab", dimensions: ["site", "room"], path: [] };
  const prefix = { ...root, kind: "branch", path: [{ key: "site", value: "A" }] };
  const leaf = { ...prefix, path: [...prefix.path, { key: "room", value: "东区" }] };
  assert.equal(validOrganizationOverride(root), false);
  assert.equal(validOrganizationOverride(prefix), false);
  assert.equal(validOrganizationOverride({ ...leaf, selectable: false }), false);
  assert.equal(validOrganizationOverride({ ...leaf, path: [...leaf.path].reverse() }), false);
  assert.equal(validOrganizationOverride(leaf), true);
  assert.equal(enrollmentApprovalPayload([], {}), null);
  assert.equal(enrollmentApprovalPayload(["one", "one"], {}), null);
  assert.equal(enrollmentApprovalPayload(["one"], { organization: prefix }), null);
  assert.equal(enrollmentApprovalPayload(["one", "two"], { organization: leaf }), null);
  assert.equal(enrollmentApprovalPayload(["one", "two"], { requireShortCode: true, shortCode: "1234" }), null);
  assert.equal(enrollmentApprovalPayload(["one"], { requireShortCode: true }), null);
  assert.deepEqual(enrollmentApprovalPayload(["one"], { requireShortCode: true, shortCode: "1234", organization: leaf }), {
    device_ids: ["one"], short_code: "1234", override_project_id: "lab", override_labels: leaf.path,
  });
  assert.deepEqual(enrollmentApprovalPayload(["one", "two"], { shortCode: "1234" }), { device_ids: ["one", "two"] });
  assert.deepEqual(enrollmentOrganization({ target_org: leaf }), { label: "A / 东区", complete: true });
  assert.deepEqual(enrollmentOrganization({ LabelKey: "site", LabelValue: "A" }), { label: "site=A", complete: false });
  assert.deepEqual(enrollmentOrganization({ LabelKey: "site" }), { label: "未登记", complete: false });
});

test("enrollment codecs send exact same-origin filters and actions, preserving the scope write hint", async t => {
  const replies = [
    { enrollments: [], counts: { pending: 0, active: 2, rejected: 1, revoked: 4 }, require_short_code: true, page: 2, page_size: 20, total: 0 },
    { approved: 1 }, { revoked: true }, { installer_keys: [], total: 0 }, { events: null, total: 0 }, { revoked: true },
  ];
  const fetch = t.mock.method(globalThis, "fetch", async () => new Response(JSON.stringify(replies.shift()), {
    headers: { "Cache-Control": "no-store", "X-DeviceOps-Management-Write": "1" },
  }));
  const signal = new AbortController().signal;
  assert.deepEqual(await readEnrollmentPage({ page: 2, pageSize: 20, filters: {
    q: "东 区", org_node_id: "a".repeat(64), status: "pending", installer_key_id: "id-1", ignored: "x",
  } }, signal), { items: [], total: 0, counts: { pending: 0, active: 2, rejected: 1, revoked: 4 }, requireShortCode: true, canWrite: true });
  await writeEnrollment("approve", ["DEV:1"], { device_ids: ["DEV:1"], short_code: "1234" }, signal);
  await writeEnrollment("revoke", ["DEV:1"], { reason: "fixture" }, signal);
  await readCredentialCatalog({ filters: { include_revoked: "true" } }, signal);
  assert.deepEqual(await readCredentialEvents({ targetId: "id-1" }, signal), { items: [], total: 0 });
  await writeCredential("revoke", "id-1", { reason: "fixture" }, signal);
  const calls = fetch.mock.calls.map(call => call.arguments);
  const url = new URL(calls[0][0], "http://fixture.invalid");
  assert.equal(url.pathname, "/api/v1/ops/enrollments");
  assert.deepEqual(Object.fromEntries(url.searchParams), { q: "东 区", org_node_id: "a".repeat(64), status: "pending",
    installer_key_id: "id-1", page: "2", page_size: "20" });
  assert.deepEqual(calls.slice(1).map(call => call[0]), ["/api/v1/ops/enrollments/approve", "/api/v1/ops/enrollments/DEV:1/revoke",
    "/api/v1/ops/enrollment-keys?include_revoked=true&limit=500", "/api/v1/ops/enrollment-keys/id-1/events", "/api/v1/ops/enrollment-keys/id-1/revoke"]);
  assert.ok(calls.every(([, options]) => options.credentials === "same-origin" && options.cache === "no-store" && options.signal === signal));
});

test("one-time receipt supports three real representations and clears old responses from the vault", () => {
  const value = "a".repeat(64);
  const result = { one_time: true, installer_key: value, key: { id: "id-2" } };
  assert.equal(installerKeyReceipt({ ...result, one_time: false }), null);
  assert.equal(installerKeyReceipt({ ...result, key: { id: ".." } }), null);
  assert.equal(installerKeyReceipt({ ...result, installer_key: "not a key" }), null);
  assert.equal(installerKeyReceipt(result, { oldId: "id-1" }), null);
  const receipt = installerKeyReceipt({ ...result, rotated: true, old_id: "id-1" }, { oldId: "id-1", now: 1000 });
  assert.equal(renderInstallerKeyReceipt("raw", receipt), value);
  assert.deepEqual(JSON.parse(renderInstallerKeyReceipt("config", receipt)), {
    server_host: "enrollment.example.invalid", server_port: 9090, installer_key_id: "id-2", installer_key: value,
    enrollment_token_file: "./enrollment-token.json", enrollment_status_file: "./enrollment-status.json",
  });
  assert.equal(renderInstallerKeyReceipt("headless", receipt), "./device-agent -c './config.json'");
  assert.equal(renderInstallerKeyReceipt("headless", receipt, "windows"), "& '.\\device-agent.exe' -c '.\\config.json'");
  assert.equal(installerKeyReceiptSeconds(receipt, 1000), 120);
  assert.equal(installerKeyReceiptSeconds(receipt, 120_999), 1);
  assert.equal(installerKeyReceiptSeconds(receipt, 121_000), 0);
  for (const exit of ["close", "tab", "blur", "scope", "unmount"]) {
    const vault = createReceiptVault();
    const ticket = vault.ticket();
    assert.equal(vault.publish(ticket, receipt), true, exit);
    vault.clear();
    assert.equal(vault.read(), null, exit);
    assert.equal(vault.publish(ticket, receipt), false, exit);
  }
});
