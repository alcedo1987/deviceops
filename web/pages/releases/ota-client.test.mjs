import assert from "node:assert/strict";
import test from "node:test";
import { otaID, otaWindowTime, listOTAArtifacts, listOTAJobs, readOTAJob, readOTATarget, previewOTAJob,
  createOTAJob, uploadOTAArtifact, revokeOTAArtifact, stopOTAJob, requestOTAPhase, approveOTAPhase } from "./ota-client.mjs";
import { file, jobID, attemptID, phaseID, idem, firstDevice, artifact, legacyArtifact, manifestDigest, job, target,
  draft, preview, previewDigest, initialVersion, approval } from "../../e2e/ota-fixture.mjs";
import { consoleHref, parseConsoleRoute } from "../../shell/route.mjs";

const root = "/api/v1/ops/ota";
const jobs = root + "/jobs";
const artifacts = root + "/artifacts";
const json = (data, status = 200, cache = "no-store") =>
  new Response(JSON.stringify(data), { status, headers: { "Cache-Control": cache, "Content-Type": "application/json" } });

test("OTA task links use a closed route key without accepting external URLs or cross-tab bindings", () => {
  const link = consoleHref("release", "ota", { ota_task_id: jobID });
  assert.equal(parseConsoleRoute(link).params.ota_task_id, jobID);
  for (const [tab, params] of [
    ["ota", { ota_task_id: "https://fixture.invalid" }], ["ota", { task_id: jobID }],
    ["ota", { config_task_id: jobID }], ["software", { ota_task_id: jobID }],
    ["ota", { ota_task_id: "00000000-0000-0000-0000-000000000000" }], ["config", { ota_task_id: jobID }],
  ]) assert.equal(consoleHref("release", tab, params), null);
  assert.equal(parseConsoleRoute(link + "&ota_task_id=" + jobID).kind, "not-found");
  assert.equal(otaID("A0000000-0000-4000-8000-000000000001"), false);
});

test("scoped lists use exact cursor and same-origin policy with no total-count side channel", async () => {
  const rows = { items: [artifact, legacyArtifact], next_after: null, can_publish: true };
  assert.deepEqual(await listOTAArtifacts(file, undefined, async (url, options) => {
    assert.equal(url, artifacts + "?limit=20&after=" + file);
    assert.equal(options.method, "GET");
    assert.equal(options.mode, "same-origin");
    assert.equal(options.credentials, "same-origin");
    assert.equal(options.redirect, "error");
    assert.equal(options.cache, "no-store");
    return json(rows);
  }), rows);
  await assert.rejects(listOTAArtifacts(null, undefined, async () => json({ ...rows, total: 99 })), /无法核对/);
  await assert.rejects(listOTAArtifacts(null, undefined, async () => json({ ...rows, next_after: file })), /无法核对/);
  const more = { ...job, job_id: file };
  assert.equal((await listOTAJobs(null, undefined, async () =>
    json({ items: [job, more], next_after: file, can_create: true }))).items.length, 2);
});

test("detail binds request IDs and rejects unsafe command data and public caching", async () => {
  const valid = { ...job, targets: [target], phase_requests: [approval] };
  assert.deepEqual(await readOTAJob(jobID, undefined, async url => {
    assert.equal(url, jobs + "/" + jobID);
    return json(valid);
  }), valid);
  await assert.rejects(readOTAJob(jobID, undefined, async () => json({ ...valid, command_args: ["forbidden"] })), /无法核对/);
  await assert.rejects(readOTAJob(jobID, undefined, async () => json({ ...valid, job_id: file })), /无法核对/);
  await assert.rejects(readOTAJob(jobID, undefined, async () => json(valid, 200, "public")), /无法核对/);
  const audit = { occurred_at: "2027-11-07T05:16:00Z", reason_code: "PRECHECK_OK" };
  assert.deepEqual(await readOTATarget(jobID, firstDevice, undefined, async () => json({ ...target, audit })), { ...target, audit });
  await assert.rejects(readOTATarget(jobID, firstDevice, undefined, async () =>
    json({ ...target, audit: { ...audit, actor_id: "unprojected" } })), /无法核对/);
  await assert.rejects(readOTATarget(jobID, firstDevice, undefined, async url => {
    assert.equal(url, jobs + "/" + jobID + "/targets/" + firstDevice);
    return json({ message: "private-scope" }, 404);
  }), error => error.status === 404 && !error.message.includes("private-scope"));
});

test("preview and create preserve explicit different DST offsets and require a frozen digest", async () => {
  assert.equal(otaWindowTime("2027-11-07T01:15", "-04:00"), draft.window_start);
  assert.equal(otaWindowTime("2027-11-07T01:15", "-05:00"), draft.window_end);
  assert.equal(otaWindowTime("2027-11-07T01:15", ""), null);
  assert.equal(otaWindowTime("2027-11-07T01:15", "-17:00"), null);
  assert.deepEqual(await previewOTAJob(draft, undefined, async (url, options) => {
    assert.equal(url, jobs + "/preview");
    assert.deepEqual(JSON.parse(options.body), draft);
    assert.equal(options.headers["Idempotency-Key"], undefined);
    return json(preview);
  }), preview);
  await assert.rejects(previewOTAJob(draft, undefined, async () => json({ ...preview, file_id: jobID })), /无法核对/);
  assert.throws(() => previewOTAJob({ ...draft, device_ids: [firstDevice, firstDevice] }), /核对/);
  assert.throws(() => createOTAJob(draft, "", idem), /预检/);
  assert.deepEqual(await createOTAJob(draft, previewDigest, idem, undefined, async (url, options) => {
    assert.equal(url, jobs);
    assert.equal(options.headers["Idempotency-Key"], idem);
    assert.deepEqual(JSON.parse(options.body), { ...draft, preview_digest: previewDigest });
    return json(job, 201);
  }), job);
});

test("signed upload sends ordered isolated multipart and every mutation carries its exact version and key", async () => {
  const fileInput = { manifest: new Blob(["{}"]), blob: new Blob(["fixture"]), signature: new Blob([new Uint8Array(64)]) };
  const receipt = { file_id: file, manifest_sha256: manifestDigest, trust_state: "verified" };
  assert.deepEqual(await uploadOTAArtifact(fileInput, idem, undefined, async (url, options) => {
    assert.equal(url, artifacts);
    assert.equal(options.headers["Content-Type"], undefined);
    assert.equal(options.headers["Idempotency-Key"], idem);
    const parts = [...options.body.entries()];
    assert.deepEqual(parts.map(([name, content]) => [name, content.type]),
      [["manifest", "application/json"], ["signature", "application/octet-stream"], ["blob", "application/octet-stream"]]);
    return json(receipt, 201);
  }), receipt);
  assert.throws(() => uploadOTAArtifact({ ...fileInput, signature: new Blob(["wrong"]) }, idem), /签名/);
  const reader = (path, body, result, status = 200) => async (url, options) => {
    assert.equal(url, path);
    assert.equal(options.headers["Idempotency-Key"], idem);
    assert.deepEqual(JSON.parse(options.body), body);
    return json(result, status);
  };
  const end = jobs + "/" + jobID;
  const calls = [
    [() => stopOTAJob(jobID, initialVersion, "OPERATOR_STOP", idem, undefined, reader(end + "/stop",
      { expected_job_version: initialVersion, reason_code: "OPERATOR_STOP" }, job)), job],
    [() => revokeOTAArtifact(file, initialVersion, "TRUST_REVOKED", idem, undefined, reader(artifacts + "/" + file + "/revoke",
      { expected_row_version: initialVersion, reason_code: "TRUST_REVOKED" }, artifact)), artifact],
    [() => requestOTAPhase(jobID, initialVersion, "APPLY", attemptID, "MAINTENANCE_CHANGE", idem, undefined, reader(end + "/phase-requests",
      { expected_job_version: initialVersion, reason_code: "MAINTENANCE_CHANGE", phase: "APPLY", attempt_id: attemptID }, approval, 201)), approval],
    [() => approveOTAPhase(jobID, initialVersion, phaseID, attemptID, "MAINTENANCE_CHANGE", idem, undefined, reader(end + "/phase-requests/" + phaseID + "/approve",
      { expected_job_version: initialVersion, reason_code: "MAINTENANCE_CHANGE", attempt_id: attemptID }, approval)), approval],
  ];
  for (const [call, expected] of calls) assert.deepEqual(await call(), expected);
});
