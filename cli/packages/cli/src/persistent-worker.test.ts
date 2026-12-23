import assert from "node:assert/strict";
import { test } from "node:test";
import { advance, checkLease, WorkerHTTPError, workerTransport } from "./persistent-worker.js";

const lease = {tenant:"a",parent:"plan",operation:"op",generation:1,epoch:"a".repeat(32),fence:2,eventSha:"b".repeat(64)};

test("the checkpoint must be durable before the wake can be acknowledged", async () => {
  const routes: string[] = [];
  const result = await advance(async (route, body) => {
    routes.push(route); assert.deepEqual(body, lease);
    if (route==="checkpoint") return {fence:2, revision:1};
    return {state:"PUBLISHED",attempt:1};
  }, lease, async () => {assert.deepEqual(routes,["checkpoint"]);});
  assert.deepEqual(routes,["checkpoint","ack"]);
  assert.deepEqual(result,{state:"PUBLISHED",attempt:1});
  await assert.rejects(() => advance(async route => {
    assert.equal(route,"checkpoint"); return {fence:1,revision:1};
  }, lease),/CHECKPOINT_UNCONFIRMED/);
});

test("ACK timeout reads back the same committed event and stale fences do not retry", async () => {
  const routes: string[] = [];
  const result = await advance(async (route,body) => {
    routes.push(route); assert.deepEqual(body,lease);
    if (route==="checkpoint") return {fence:2,revision:1};
    if (route==="ack") throw Error("timeout");
    return {state:"PUBLISHED",attempt:1};
  },lease);
  assert.equal(result.attempt,1);
  assert.deepEqual(routes,["checkpoint","ack","readback"]);
  await assert.rejects(() => advance(async route => {
    assert.notEqual(route,"readback");
    if (route==="checkpoint") return {fence:2,revision:1};
    throw new WorkerHTTPError(409);
  },lease),/HTTP_409/);
});

test("the worker accepts only reference fields and loopback private TLS", () => {
  assert.throws(() => checkLease({...lease, proposal:"synthetic confidential payload"}),/INVALID_LEASE/);
  assert.throws(() => checkLease({...lease, fence:0}),/INVALID_LEASE/);
  assert.throws(() => workerTransport("https://example.invalid:8080/","/private/tmp/deviceops-e2e.Fake","a"),/LOOPBACK/);
  assert.throws(() => workerTransport("http://127.0.0.1:8080/","/private/tmp/deviceops-e2e.Fake","a"),/LOOPBACK/);
});
