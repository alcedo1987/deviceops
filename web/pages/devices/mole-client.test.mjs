import assert from "node:assert/strict";
import test from "node:test";
import { moleProcessFixture, moleTelemetryFixture, moleVectors, sampleGroup } from "../../e2e/mole-fixture.mjs";
import { moleExpiry, molePermissions, moleScopeSignal, putMoleProfile, readMoleProcesses, readMoleProfile, readMoleTelemetry } from "./mole-client.mjs";

const id = "FIXTURE:DEVICE-1";
const url = "/api/v1/ops/devices/" + id + "/mole";
const json = (data, status = 200, cache = "no-store") => new Response(JSON.stringify(data), {
  status, headers: { "Content-Type": "application/json", "Cache-Control": cache },
});

test("the server's 12 golden health vectors survive the closed browser read contract", async () => {
  for (const vector of moleVectors) {
    const result = moleTelemetryFixture(id, vector);
    const controller = new AbortController();
    const received = await readMoleTelemetry(id, controller.signal, async (path, options) => {
      assert.equal(path, url);
      assert.equal(options.method, "GET");
      assert.equal(options.mode, "same-origin");
      assert.equal(options.credentials, "same-origin");
      assert.equal(options.redirect, "error");
      assert.equal(options.cache, "no-store");
      assert.equal(options.signal, controller.signal);
      assert.equal(options.body, undefined);
      return json(result);
    });
    assert.deepEqual(received, result);
  }
});

test("availability keeps zero, independent power/peripherals, and censored or expired groups distinct", async () => {
  const value = moleTelemetryFixture(id);
  const read = body => readMoleTelemetry(id, undefined, async () => json(body));
  let actual = await read(value);
  assert.equal(actual.resources.values.cpu_bp, 0);
  assert.equal(actual.power_peripherals.power.availability, "unsupported");
  assert.equal(actual.power_peripherals.peripherals.values.checks[0].count, 0);
  assert.equal(actual.desktop.values.assist_state, "unknown");
  value.power_peripherals.power = sampleGroup("available", { battery_bucket: "not_applicable" });
  value.power_peripherals.peripherals = sampleGroup("available");
  actual = await read(value);
  assert.deepEqual(actual.power_peripherals.peripherals.values, {});
  value.power_peripherals.power.values.power_source = "battery";
  await assert.rejects(read(value), /无法核对/);
  value.power_peripherals.power = sampleGroup("stale", { battery_bucket: "not_applicable" });
  await assert.rejects(read(value), /无法核对/);
});

test("wrong device, missing Cache-Control, invalid health and undeclared sensitive fields all fail closed", async () => {
  const read = body => readMoleTelemetry(id, undefined, async () => json(body));
  const value = moleTelemetryFixture(id, moleVectors[1]);
  await assert.rejects(read({ ...value, device_id: "other" }), /无法核对/);
  await assert.rejects(read({ ...value, user: "private-fixture" }), /无法核对/);
  await assert.rejects(read({ ...value, health: { ...value.health, reason_codes: ["disk_pressure", "memory_pressure"] } }), /无法核对/);
  await assert.rejects(read({ ...value, health: { ...value.health, score: 99 } }), /无法核对/);
  await assert.rejects(read({ ...value, desktop: sampleGroup("available", { lock_state: "locked", user: "private-fixture" }) }), /无法核对/);
  await assert.rejects(readMoleTelemetry(id, undefined, async () => json(value, 200, "public")), /无法核对/);
  await assert.rejects(readMoleTelemetry(id, undefined, async () => json({ message: "private-fixture" }, 403)),
    error => error.status === 403 && !error.message.includes("private-fixture"));
  await assert.rejects(readMoleTelemetry("../fixture", undefined, async () => assert.fail("unsafe device")), /引用无效/);
});

test("process counts and aliases are closed and expire without returning rows or counts", async () => {
  const read = body => readMoleProcesses(id, undefined, async path => {
    assert.equal(path, url + "/processes");
    return json(body);
  });
  for (const availability of ["available", "unknown", "permission_denied", "stale"]) {
    const fixture = moleProcessFixture(id, availability);
    assert.deepEqual(await read(fixture), fixture);
  }
  const fixture = moleProcessFixture(id);
  await assert.rejects(read({ ...fixture, rows: [{ ...fixture.rows[0], pid: 32 }] }), /无法核对/);
  await assert.rejects(read({ ...fixture, rows: [{ ...fixture.rows[0], alias: "private-path" }] }), /无法核对/);
  await assert.rejects(read({ ...fixture, availability: "stale" }), /无法核对/);
  assert.equal((await read(moleProcessFixture(id, "available", false))).managed_count, 0);
});

test("visible process values have a bounded display lifetime that uses both server timestamps", async () => {
  const serverNow = Date.parse("2026-11-29T00:00:00Z");
  const fixture = {
    ...moleProcessFixture(id), sampled_at: new Date(serverNow - 178_000).toISOString(),
    received_at: new Date(serverNow - 177_000).toISOString(),
  };
  const snapshot = await readMoleProcesses(id, undefined, async () => new Response(JSON.stringify(fixture), {
    headers: { "Cache-Control": "no-store", Date: new Date(serverNow).toUTCString() },
  }));
  assert.ok(moleExpiry(snapshot) - performance.now() > 0 && moleExpiry(snapshot) - performance.now() < 1100);
  const stale = await readMoleProcesses(id, undefined, async () => json(moleProcessFixture(id, "stale")));
  assert.equal(moleExpiry(stale), undefined);
});

test("profile requests use only approved aliases and the expected revision", async () => {
  const inactive = { revision: 0, mode: "off", alias_ids: [] };
  assert.deepEqual(await readMoleProfile(id, undefined, async (path, options) => {
    assert.equal(path, url + "/process-profile");
    assert.equal(options.method, "GET");
    return json(inactive);
  }), inactive);
  const saved = await putMoleProfile(id, 0, "aliases", [1], undefined, async (path, options) => {
    assert.equal(path, url + "/process-profile");
    assert.equal(options.method, "PUT");
    assert.equal(options.headers["Content-Type"], "application/json");
    assert.deepEqual(JSON.parse(options.body), { expected_revision: 0, mode: "aliases", alias_ids: [1] });
    return json({ revision: 1, mode: "aliases", alias_ids: [1] });
  });
  assert.equal(saved.revision, 1);
  for (const [mode, ids] of [["aliases", []], ["aliases", [9]], ["aliases", [1, 1]], ["counts_only", [1]], ["off", [1]]]) {
    assert.throws(() => putMoleProfile(id, 0, mode, ids, undefined, () => assert.fail("invalid profile")), /请求无效/);
  }
  await assert.rejects(putMoleProfile(id, 1, "off", [], undefined,
    async () => json({ revision: 1, mode: "aliases", alias_ids: [1] })), /无法核对/);
  await assert.rejects(putMoleProfile(id, 1, "off", [], undefined,
    async () => json({}, 409)), error => error.status === 409);
});

test("the rollout defaults off, permissions are independent, and an old authority aborts late bytes", async () => {
  assert.deepEqual(molePermissions({ role: "admin" }), { read: false, readProcesses: false, manageProcesses: false });
  assert.deepEqual(molePermissions({ actions: ["mole.process.manage"] }), {
    read: false, readProcesses: false, manageProcesses: true,
  });
  const authority = new AbortController();
  const local = new AbortController();
  const signal = moleScopeSignal(local.signal, { scopeSignal: authority.signal });
  await assert.rejects(readMoleProcesses(id, signal, async () => {
    authority.abort();
    return json(moleProcessFixture(id));
  }), { name: "AbortError" });
});
