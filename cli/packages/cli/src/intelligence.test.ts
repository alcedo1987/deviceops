import assert from "node:assert/strict";
import { createServer } from "node:http";
import { test } from "node:test";
import { createIntelligenceTools } from "@terminal-agent/tools";
import { createRecoveryReader, intelligenceIntent, prepareIntelligence, trackRecovery } from "./intelligence.js";

const token = "intelligence1_" + "a".repeat(64);

test("intelligence exposes just the summary tool and ignores ambient authentication", async () => {
  let requests = 0;
  let redirect = false;
  const server = createServer((req, res) => {
    requests++;
    assert.equal(req.method, "GET");
    assert.equal(req.url, "/api/v1/ops/intelligence/summary");
    assert.equal(req.headers.authorization, "Bearer " + token);
    if (redirect) {
      res.writeHead(302, { Location: "/redirect-must-not-run" });
      res.end();
      return;
    }
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ state: "online", device_id: "private-fixture", logs: ["raw-fixture"] }));
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  try {
    const address = server.address();
    assert(address && typeof address !== "string");
    const base = "http://127.0.0.1:" + address.port;
    process.env.DEVICEOPS_API_TOKEN = "ordinary-fixture";
    process.env.DEVICEOPS_API_BASIC_AUTH = "ordinary:fixture";
    assert.throws(() => prepareIntelligence(base, ""), /专用服务凭据/);
    const { tools, dashboardURL } = prepareIntelligence(base, token);
    assert.deepEqual(tools.map(tool => tool.name), ["read_device_summary"]);
    assert.equal(new URL(dashboardURL).searchParams.get("state"), "PROPOSED");
    assert(!dashboardURL.includes(token));
    const output = await tools[0].execute("fixture", {});
    assert.deepEqual(output.details, { state: "online" });
    assert(!JSON.stringify(output).includes("private-fixture"));
    await assert.rejects(tools[0].execute("fixture", { target: "outside" }), /不接受目标/);
    assert.equal(requests, 1);
    redirect = true;
    await assert.rejects(tools[0].execute("fixture", {}), /摘要网关不可用/);
    assert.equal(requests, 2);
  } finally {
    delete process.env.DEVICEOPS_API_TOKEN;
    delete process.env.DEVICEOPS_API_BASIC_AUTH;
    await new Promise<void>((resolve, reject) => server.close(err => err ? reject(err) : resolve()));
  }
});

test("requires explicit localhost URL and replaces free text with a fixed intent", () => {
  for (const base of ["https://example.invalid", "http://localhost", "http://127.0.0.1/foo", "http://u@127.0.0.1", "http://127.0.0.1?target=x"]) {
    assert.throws(() => createIntelligenceTools(base, token));
  }
  assert.equal(intelligenceIntent("为什么掉线？内部设备号 private-fixture"), '{"intent":"inspect_device_status"}');
  assert.equal(intelligenceIntent("任意内容 private-fixture"), "");
});

const phaseNames = ["故障立案", "提案", "人工批准", "领取", "执行回执", "独立健康"];
const eventID = "fixture-01";
const version = "a".repeat(64);
function timeline(state: string) {
  return {
    event_id:eventID, version, state, message:"等待独立观察",
    phases:phaseNames.map(label => ({label, status:"待完成"})),
    dashboard_path:"https://outside.invalid/?secret=bad",
    device_id:"must-not-print", proposal_raw:"must-not-print",
  };
}

test("P002 timeline uses GET and a scoped credential and derives a clean named link", async () => {
  let calls = 0;
  const read = createRecoveryReader("http://127.0.0.1:18700",token,async (url, init) => {
    calls++;
    assert.equal(url, "http://127.0.0.1:18700/api/v1/ops/intelligence/recovery?event_id="+eventID);
    assert.equal(init.method,"GET");
    assert.equal(init.redirect,"error");
    assert.equal(new Headers(init.headers).get("Authorization"),"Bearer "+token);
    return Response.json(timeline("PROPOSED"));
  });
  const view = await read(eventID);
  const link = new URL(view.dashboardURL);
  assert.equal(link.origin,"http://127.0.0.1:18700");
  assert.equal(link.searchParams.get("event_id"),eventID);
  assert.equal(link.searchParams.get("version"),version);
  assert(!JSON.stringify(view).includes("must-not-print"));
  assert(!view.dashboardURL.includes(token));
  await assert.rejects(read("fixture&target=other"), /事件引用无效/);
  assert.equal(calls,1);
});

test("P002 tracking terminates only at a ledger stop or healthy, or by its bounded window", async () => {
  const seen: string[] = [];
  const statuses = ["DISPATCHED","DISPATCHED","HEALTHY"];
  const reader = createRecoveryReader("http://127.0.0.1:18700",token,async () =>
    Response.json(timeline(statuses.shift())));
  assert.equal(await trackRecovery(reader,eventID,s => seen.push(s.state),AbortSignal.timeout(1000),0),"HEALTHY");
  assert.deepEqual(seen,["DISPATCHED","DISPATCHED","HEALTHY"]);
  const held = createRecoveryReader("http://127.0.0.1:18700",token,async () => Response.json(timeline("HOLD")));
  assert.equal(await trackRecovery(held,eventID,()=>{}),"HOLD");
  const pending = createRecoveryReader("http://127.0.0.1:18700",token,async () => Response.json(timeline("DISPATCHED")));
  const abort = new AbortController();
  assert.equal(await trackRecovery(pending,eventID,()=>abort.abort(),abort.signal),"TIMEOUT");
});

test("P002 tracking does not retry expired authorization or accept another event", async () => {
  let calls = 0;
  const denied = createRecoveryReader("http://127.0.0.1:18700",token,async () => {
    calls++;
    return new Response(null,{status:403});
  });
  await assert.rejects(trackRecovery(denied,eventID,()=>{}),/授权已失效/);
  assert.equal(calls,1);
  const wrong = createRecoveryReader("http://127.0.0.1:18700",token,async () =>
    Response.json({...timeline("HEALTHY"),event_id:"other"}));
  await assert.rejects(wrong(eventID),/格式无效/);
});

test("P102 case reads are named, local, minimal and out of the model tool list", async () => {
  const { createCaseReader } = await import("./intelligence.js");
  const id = "p102-event";
  const version = "a".repeat(64);
  const credential = "intelligence1_" + "b".repeat(64);
  let answer: object = { eventId: id, version, cards: [{ rank: 1, status: "applicable", evidence: "fixture" }] };
  const request: typeof fetch = async (endpoint, options) => {
    assert.equal(endpoint, "http://127.0.0.1:18480/api/v1/ops/intelligence/recovery/p102-event/cases?version=" + version);
    assert.equal(options?.method, "GET");
    assert.equal(options?.redirect, "error");
    return Response.json(answer, { headers: { "Cache-Control": "no-store" } });
  };
  const read = createCaseReader("http://127.0.0.1:18480", credential, request);
  assert.deepEqual(await read(id, version), [{ rank: 1, status: "applicable", evidence: "fixture" }]);
  answer = { ...answer, prompt: "case text" };
  await assert.rejects(read(id, version), /案例格式无效/);
  await assert.rejects(read("outside/path", version), /案例事件版本无效/);
  assert.equal(prepareIntelligence("http://127.0.0.1:18480", credential).tools.length, 1);
});
