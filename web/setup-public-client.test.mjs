import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { downloadSetupMaterial, normalizeSetupCode, pairingReceipt, readSetupStatus, redeemSetup, suggestedPlatform } from "./setup-public-client.mjs";

const id = "d4230000-0000-4000-8000-000000000001";
const requestID = "d4230000-0000-4000-a000-000000000002";
const expires = "2026-12-01T00:00:00.000Z";
const token = "x".repeat(43);
const bytes = Buffer.from("synthetic approved fixture bytes");
const kit = { name: "synthetic", version: "1", sha256: createHash("sha256").update(bytes).digest("hex"), size: bytes.length };
const response = (body, status = 200, headers = {}) => new Response(JSON.stringify(body), {
  status, headers: { "Cache-Control": "no-store", "Content-Type": "application/json", ...headers },
});
function assertBoundary(options) {
  assert.equal(options.mode, "same-origin");
  assert.equal(options.credentials, "omit");
  assert.equal(options.redirect, "error");
  assert.equal(options.cache, "no-store");
  assert.equal(options.referrerPolicy, "no-referrer");
}

test("setup accepts only bound ASCII alphabet and uses UA solely as a platform hint", () => {
  assert.equal(normalizeSetupCode("a23-456"), "A23456");
  for (const bad of ["１２３４５６", "ABC---234", "ABC2Ｏ4", "ABC201", " ABC234 ", "ABC234\n", "ABC2345"]) {
    assert.equal(normalizeSetupCode(bad), null);
  }
  assert.equal(suggestedPlatform("Android Linux"), "android");
  assert.equal(suggestedPlatform("Macintosh"), "macos");
  assert.equal(suggestedPlatform("custom"), "");
});

test("public redemption posts code in JSON and validates separate token purposes", async () => {
  const input = { requestID, code: "234-567", platform: "android" };
  const payload = { install_session_id: id, platform: "android", expires_at: expires, kit,
    read_token: token, artifact_token: token, pairing_ticket: token };
  const session = await redeemSetup(input, undefined, async (path, options) => {
    assert.equal(path, "/setup/api/redeem");
    assertBoundary(options);
    assert.equal(options.method, "POST");
    assert.deepEqual(JSON.parse(options.body), { request_id: requestID, platform: "android", code: "234567" });
    return response(payload);
  });
  assert.deepEqual(JSON.parse(pairingReceipt(session)), { install_session_id: id, pairing_ticket: token });
  await assert.rejects(redeemSetup(input, undefined, async () => response({ ...payload, handoff_token: token })));
  await assert.rejects(redeemSetup(input, undefined, async () => response({ processed: true })), { status: 409 });
  await assert.rejects(redeemSetup(input, undefined, async () => response({}, 429, { "Retry-After": "12" })), { status: 429, retryAfter: 12 });
  await assert.rejects(redeemSetup(input, undefined, async () => response(payload, 200, { "Cache-Control": "public" })));
});

test("status is scoped to a single session and completion requires an authenticated heartbeat projection", async () => {
  const session = { id, readToken: token };
  await assert.rejects(readSetupStatus(session, undefined, async () => response({ session: { install_session_id: id, stage: "complete" } })));
  const pending = await readSetupStatus(session, undefined, async (url, options) => {
    assertBoundary(options);
    assert.equal(url, "/setup/api/status/" + id);
    assert.equal(options.headers.Authorization, "Bearer " + token);
    return response({ session: { install_session_id: id, stage: "pending", approved_at: expires } });
  });
  assert.deepEqual(pending, { stage: "pending", approved: true, lastStage: undefined });
  const complete = await readSetupStatus(session, undefined, async () => response({ session: {
    install_session_id: id, stage: "complete", approved_at: expires, first_heartbeat_at: "2026-12-01T00:00:01.000Z",
  } }));
  assert.equal(complete.stage, "complete");
});

test("download uses exact POST form for APK and binds bytes to server-declared size and SHA-256", async () => {
  const session = { id, platform: "android", artifactToken: token, kit };
  const attachment = async () => new Response(bytes, { headers: { "Cache-Control": "no-store",
    "Content-Disposition": 'attachment; filename="synthetic.apk"' } });
  const result = await downloadSetupMaterial(session, undefined, async (url, options) => {
    assertBoundary(options);
    assert.equal(url, "/setup/api/artifact");
    assert.equal(options.method, "POST");
    assert.equal(options.headers["Content-Type"], "application/x-www-form-urlencoded");
    assert.deepEqual(Object.fromEntries(options.body), { install_session_id: id, token });
    return attachment();
  });
  assert.equal(result.filename, "synthetic.apk");
  assert.equal(result.bytes.size, bytes.length);
  await assert.rejects(downloadSetupMaterial({ ...session, kit: { ...kit, size: 1 } }, undefined, attachment));
  await assert.rejects(downloadSetupMaterial({ ...session, kit: { ...kit, sha256: "e".repeat(64) } }, undefined, attachment));
});

test("desktop download uses a one-use bearer ticket and attachment, never a redirect or URL token", async () => {
  const session = { id, platform: "linux", handoffToken: token, kit };
  const result = await downloadSetupMaterial(session, undefined, async (url, options) => {
    assertBoundary(options);
    assert.equal(url, "/setup/api/handoff");
    assert.equal(options.method, "POST");
    assert.equal(options.headers.Authorization, "Bearer " + token);
    assert.deepEqual(JSON.parse(options.body), { install_session_id: id });
    return new Response(bytes, { headers: { "Cache-Control": "no-store",
      "Content-Disposition": 'attachment; filename="deviceops-setup.json"' } });
  });
  assert.equal(result.filename, "deviceops-setup.json");
});
