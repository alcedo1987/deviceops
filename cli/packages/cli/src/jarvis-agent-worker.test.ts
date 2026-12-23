import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, request as httpRequest, type IncomingMessage } from "node:http";
import https, { type RequestOptions } from "node:https";
import { once } from "node:events";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { configureJarvisProvider, JarvisProviderError, loopbackMockProvider, stubJarvisProvider, type ProviderFacts } from "./jarvis-agent-provider.js";
import { jarvisWorkerTransport, processJarvisWork, type JarvisWorkerCall } from "./jarvis-agent-worker.js";
import { WorkerHTTPError } from "./persistent-worker.js";

const syntheticKey = "DEVICEOPS_TEST_PROVIDER_SENTINEL_718";
const syntheticPrompt = "SYNTHETIC_QUESTION_SENTINEL";
const runID = "1b63a0ca-d6c2-4e41-a18a-18f2ee0cde31";
const threadID = "247271e7-0518-4dcc-987c-e7989cd812f8";
const proposalID = "fca02aa4-4f08-40a4-937e-7668d936ea33";
const deviceID = "synthetic-terminal";
const facts: ProviderFacts = {mode: "read_only", stage: "investigation", devices: 1, alerts: 1, logEntries: 0, governanceLinks: 0};

function assignment(mode = "read_only", kind = "investigate", checkpoint?: unknown, revision = 1, verifiedSHA?: string) {
  return {
    lease: {tenant: "jarvis-console-agent-v1", parent: threadID, operation: runID, generation: kind === "resume" ? 2 : 1,
      epoch: (kind === "resume" ? "e" : "f").repeat(32), fence: kind === "resume" ? 2 : 1, eventSha: "a".repeat(64)},
    work_kind: kind, checkpoint_revision: revision,
    authorized_input: {mode, text: kind === "resume" ? "" : syntheticPrompt, device_ids: [deviceID],
      ...(checkpoint ? {node_state: checkpoint, proposal_id: proposalID, verified_evidence_sha: verifiedSHA} : {})},
  };
}

function toolResult(name: string, id: string) {
  const prefixes: Record<string, string> = {device_status: "device:", device_alerts: "alerts:", log_summary: "logs:"};
  return {tool: name, device_id: id, summary: "SYNTHETIC", facts: [{code: "COUNT", count: name === "device_alerts" ? 1 : 0}],
    evidence_refs: prefixes[name] ? [prefixes[name] + id] : []};
}

test("symlinked worker entry rejects invalid arguments and runs an authorized one-shot pull", t => {
  const directory = mkdtempSync(join(tmpdir(), "jarvis-worker-entry-"));
  t.after(() => rmSync(directory, {recursive: true, force: true}));
  chmodSync(directory, 0o700);
  const worker = new URL("./jarvis-agent-worker.js", import.meta.url);
  const link = join(directory, "worker.mjs");
  symlinkSync(fileURLToPath(worker), link);
  const env = {JARVIS_AGENT_OFFLINE: "1", JARVIS_AGENT_WORKER_ORIGIN: "https://127.0.0.1:8443",
    JARVIS_AGENT_WORKER_TLS_DIR: directory, JARVIS_AGENT_WORKER_ID: "fixture"};
  const invalid = spawnSync(process.execPath, [link, "--invalid"], {env, encoding: "utf8", timeout: 10_000});
  assert.ifError(invalid.error);
  assert.equal(invalid.status, 1);
  assert.equal(invalid.stderr.trim(), "JARVIS_WORKER_STOPPED");

  for (const filename of ["worker-ca.pem", "fixture.pem", "fixture.key"]) {
    writeFileSync(join(directory, filename), "synthetic transport mock input", {mode: 0o600});
  }
  // Substitute only the child process's HTTP transport. Observe the real
  // CLI validating its environment and invoking the one-shot endpoint.
  const preload = join(directory, "offline-transport.mjs");
  writeFileSync(preload, `
    import assert from "node:assert/strict";
    import { EventEmitter } from "node:events";
    import https from "node:https";
    import { syncBuiltinESMExports } from "node:module";
    import { Readable } from "node:stream";
    https.request = (endpoint, options, respond) => {
      assert.equal(endpoint.href, "https://127.0.0.1:8443/jarvis-agent-worker/v1/pull");
      assert.equal(options.method, "POST");
      const request = new EventEmitter();
      request.end = body => {
        assert.deepEqual(JSON.parse(body), {limit: 1});
        const response = Readable.from([Buffer.from("[]")]);
        response.statusCode = 200;
        respond(response);
        process.stdout.write("WORKER_PULL_OBSERVED\\n");
      };
      return request;
    };
    syncBuiltinESMExports();
  `);
  const valid = spawnSync(process.execPath, ["--import", pathToFileURL(preload).href, link, "--once"], {env, encoding: "utf8", timeout: 10_000});
  assert.ifError(valid.error);
  assert.equal(valid.status, 0, valid.stderr);
  assert.equal(valid.stderr, "");
  assert.equal(valid.stdout.trim(), "WORKER_PULL_OBSERVED");

  const imported = spawnSync(process.execPath, ["--input-type=module", "-e",
    `process.argv[1] = ${JSON.stringify(join(directory, "missing"))}; await import(${JSON.stringify(worker.href)});`],
  {env, encoding: "utf8", timeout: 10_000});
  assert.ifError(imported.error);
  assert.equal(imported.status, 0, imported.stderr);
  assert.equal(imported.stderr, "");
});

test("official graph suspends in one process and resumes in another with only the Go checkpoint projection", () => {
  const workerURL = new URL("./jarvis-agent-worker.js", import.meta.url).href;
  const providerURL = new URL("./jarvis-agent-provider.js", import.meta.url).href;
  const child = `
    import { readFileSync } from "node:fs";
    import { processJarvisWork } from ${JSON.stringify(workerURL)};
    import { stubJarvisProvider } from ${JSON.stringify(providerURL)};
    const work=JSON.parse(readFileSync(0,"utf8"));
    const writes=[];
    const reads=[];
    const toolResult=${toolResult.toString()};
    const call=async (route,body)=>{
      if(route==="tool-read"){
        reads.push(body.tool);
        return toolResult(body.tool,body.args.device_id);
      }
      if(route!=="checkpoint" || body.expected_revision!==work.checkpoint_revision+writes.length) throw Error("wrong route or revision");
      writes.push(body);
      const states={investigating:"INVESTIGATING",awaiting_review:"INTERRUPTED",reviewing:"REVIEWING",completed:"COMPLETED"};
      return {revision:body.expected_revision+1,fence:work.lease.fence,state:states[body.node_state.node],
        ...(body.kind==="interrupt"?{proposal_id:${JSON.stringify(proposalID)}}:{})};
    };
    await processJarvisWork(work,call,stubJarvisProvider);
    const traceDisabled = !process.env.LANGCHAIN_TRACING && !process.env.LANGCHAIN_TRACING_V2 && !process.env.LANGSMITH_TRACING;
    console.log(JSON.stringify({writes,reads,traceDisabled}));
  `;
  const invoke = (work: object) => {
    const result = spawnSync(process.execPath, ["--input-type=module", "-e", child], {
      input: JSON.stringify(work), encoding: "utf8", timeout: 15_000,
      env: {...process.env, LANGCHAIN_TRACING: "true", LANGCHAIN_TRACING_V2: "true", LANGSMITH_TRACING: "true"},
    });
    assert.equal(result.stderr, "");
    assert.equal(result.status, 0);
    assert.doesNotMatch(result.stdout, new RegExp(syntheticPrompt));
    return JSON.parse(result.stdout) as {traceDisabled: boolean; reads: string[]; writes: {
      kind: string; node_state: {node: string; graph?: {recommendation: string}}; draft?: {evidence_refs: string[]};
    }[]};
  };
  const first = invoke(assignment("draft_recovery"));
  assert.equal(first.traceDisabled, true);
  assert.deepEqual(first.reads, ["device_status", "device_alerts", "log_summary", "governance_refs"]);
  assert.deepEqual(first.writes.map(write => write.kind), ["checkpoint", "interrupt"]);
  assert.deepEqual(first.writes[1].draft?.evidence_refs, ["device:" + deviceID, "alerts:" + deviceID, "logs:" + deviceID]);
  const checkpoint = first.writes[1].node_state;
  assert.equal(checkpoint.node, "awaiting_review");
  assert.equal(checkpoint.graph?.recommendation, "REVIEW_ALERTS");
  const second = invoke(assignment("read_only", "resume", checkpoint, 4, "b".repeat(64)));
  assert.equal(second.traceDisabled, true);
  assert.equal(second.reads.length, 4, "only the resumed review reads tools in the new process");
  assert.deepEqual(second.writes.map(write => write.kind), ["checkpoint", "complete"]);
  assert.deepEqual(second.writes[1].node_state, {version: 1, node: "completed", summary_code: "VERIFIED_REVIEW_COMPLETE"});
  assert.equal(Object.hasOwn(second.writes[1], "draft"), false);
});

test("read-only worker never drafts, handles post-commit loss with same-fence readback", async () => {
  const work = assignment();
  let receipt: object;
  const routes: string[] = [];
  const call: JarvisWorkerCall = async (route, body) => {
    routes.push(route);
    if (route === "readback") return receipt;
    if (route === "tool-read") {
      const read = body as {tool: string; args: {device_id: string}};
      return toolResult(read.tool, read.args.device_id);
    }
    const write = body as {expected_revision: number; kind: string; node_state: {node: string; summary_code?: string}};
    assert.equal(Object.hasOwn(write, "draft"), false);
    const complete = write.kind === "complete";
    receipt = {revision: write.expected_revision + 1, fence: work.lease.fence, state: complete ? "COMPLETED" : "INVESTIGATING",
      node_state: write.node_state};
    if (complete) {
      assert.equal(write.node_state.summary_code, "REVIEW_ALERTS");
      throw new WorkerHTTPError(503);
    }
    return receipt;
  };
  assert.equal((await processJarvisWork(work, call, stubJarvisProvider)).state, "COMPLETED");
  assert.deepEqual(routes, ["checkpoint", "tool-read", "tool-read", "tool-read", "tool-read", "checkpoint", "readback"]);
});

test("rejected resume or wrong queue never calls checkpoint or tool endpoints", async () => {
  const noCall: JarvisWorkerCall = async () => assert.fail("unexpected request");
  await assert.rejects(processJarvisWork(assignment("read_only", "resume", {graph: {}}, 4, "UNVERIFIED"), noCall, stubJarvisProvider),
    /UNVERIFIED_WORK_ASSIGNMENT/);
  const wrong = assignment();
  wrong.lease.tenant = "other-queue";
  await assert.rejects(processJarvisWork(wrong, noCall, stubJarvisProvider), /INVALID_WORK_ASSIGNMENT/);
  assert.throws(() => jarvisWorkerTransport("https://localhost:8123", "/private/tmp/fixture", "synthetic-worker"), /WORKER_TRANSPORT_CONFIG/);
});

test("untrusted provider output and extra tool fields cannot enter checkpoint payloads", async () => {
  for (const poisonTool of [false, true]) {
    const work = assignment("draft_recovery");
    const writes: object[] = [];
    let providerCalls = 0;
    const call: JarvisWorkerCall = async (route, body) => {
      if (route === "tool-read") {
        const read = body as {tool: string; args: {device_id: string}};
        return {...toolResult(read.tool, read.args.device_id), ...(poisonTool ? {unexpected: syntheticKey} : {})};
      }
      assert.equal(route, "checkpoint");
      writes.push(body);
      const write = body as {expected_revision: number; kind: string};
      return {revision: write.expected_revision + 1, fence: work.lease.fence, state: write.kind === "failed" ? "FAILED" : "INVESTIGATING"};
    };
    const result = await processJarvisWork(work, call, async () => {
      providerCalls++;
      throw new JarvisProviderError("PROVIDER_JSON");
    });
    assert.equal(result.state, "FAILED");
    assert.equal(providerCalls, poisonTool ? 0 : 1);
    assert.equal(writes.length, 2);
    assert.deepEqual((writes[1] as {node_state: unknown}).node_state,
      {version: 1, node: "failed", summary_code: poisonTool ? "WORKER_FAULT" : "PROVIDER_JSON"});
    const serialized = JSON.stringify(writes);
    assert.ok(!serialized.includes(syntheticKey) && !serialized.includes(syntheticPrompt));
    assert.ok(writes.every(write => !Object.hasOwn(write, "draft")));
  }
});

test("external provider configuration is opt-in, forces Stub offline, and fails closed outside the HTTPS allowlist", async () => {
  const env = {JARVIS_AGENT_PROVIDER: "deepseek", LLM_API_KEY: syntheticKey, LLM_BASE_URL: "http://127.0.0.1:1",
    JARVIS_AGENT_ENABLE_EXTERNAL: "1"};
  assert.throws(() => configureJarvisProvider(env), {message: "PROVIDER_CONFIG"});
  assert.equal(await configureJarvisProvider({...env, CI: "true"})(facts), "REVIEW_ALERTS");
  assert.equal(await configureJarvisProvider({...env, DEVICEOPS_DEVLAB: "1"})(facts), "REVIEW_ALERTS");
  assert.equal(await configureJarvisProvider({...env, DEVLAB_PROFILE: "w2d-review"})(facts), "REVIEW_ALERTS");
  assert.equal(await configureJarvisProvider({...env, JARVIS_AGENT_OFFLINE: "1"})(facts), "REVIEW_ALERTS");
  assert.equal(await configureJarvisProvider({...env, JARVIS_AGENT_ENABLE_EXTERNAL: "0"})(facts), "REVIEW_ALERTS");
  assert.equal(await configureJarvisProvider({})(facts), "REVIEW_ALERTS");
});

test("configured external providers pass the 60_000 ms deadline to the request", {timeout: 10_000}, async t => {
  const server = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(200, {"Content-Type": "application/json"}).end(JSON.stringify({choices: [
        {finish_reason: "stop", message: {role: "assistant", content: '{"recommendation":"REVIEW_ALERTS"}'}},
      ]}));
    });
  });
  t.after(() => {server.closeAllConnections(); server.close();});
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const loopback = new URL("http://127.0.0.1:" + address.port);
  const deadlines: number[] = [];
  const endpoints: string[] = [];
  const realTimeout = AbortSignal.timeout;
  t.mock.method(AbortSignal, "timeout", (milliseconds: number) => {
    deadlines.push(milliseconds);
    return realTimeout(2_000);
  });
  const localRequest = (endpoint: URL, options: RequestOptions, respond: (response: IncomingMessage) => void) => {
    endpoints.push(endpoint.href);
    return httpRequest(loopback, {method: options.method, signal: options.signal, headers: options.headers, agent: false}, respond);
  };
  t.mock.method(https, "request", localRequest as typeof https.request);
  syncBuiltinESMExports();
  try {
    for (const mode of ["deepseek", "openai-compatible"]) {
      const provider = configureJarvisProvider({JARVIS_AGENT_PROVIDER: mode, JARVIS_AGENT_ENABLE_EXTERNAL: "1", LLM_API_KEY: syntheticKey});
      assert.equal(await provider(facts), "REVIEW_ALERTS");
    }
    assert.deepEqual(endpoints, ["https://api.deepseek.com/chat/completions", "https://api.openai.com/v1/chat/completions"]);
    assert.deepEqual(deadlines, [60_000, 60_000]);
  } finally {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  }
});

test("loopback compatible provider classifies auth, limit, timeout, mid-body disconnect and invalid JSON without echo", async t => {
  const requests: string[] = [];
  const completion = (content: string) => JSON.stringify({choices: [{finish_reason: "stop", message: {role: "assistant", content}}]});
  const server = createServer((req, res) => {
    if (req.headers.authorization !== "Bearer " + syntheticKey) {res.writeHead(500); res.end(); return;}
    requests.push(req.url ?? "");
    req.resume();
    req.on("end", () => {
      const json = (status: number, body: string) => res.writeHead(status, {"Content-Type": "application/json"}).end(body);
      switch (req.url) {
        case "/success": json(200, completion('{"recommendation":"REVIEW_ALERTS"}')); break;
        case "/auth": json(401, syntheticKey); break;
        case "/limit": json(429, syntheticKey); break;
        case "/bad_json": json(200, syntheticKey); break;
        case "/extra": json(200, completion('{"recommendation":"REVIEW_ALERTS","material":"' + syntheticKey + '"}')); break;
        case "/redirect": res.writeHead(302, {Location: "/success"}).end(); break;
        case "/timeout": break;
        case "/disconnect":
          res.writeHead(200, {"Content-Type": "application/json", "Content-Length": 2_048});
          res.write("{\"partial\":\"" + syntheticKey);
          setImmediate(() => res.destroy());
          break;
        default: res.writeHead(404).end();
      }
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {server.closeAllConnections(); server.close();});
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const make = (path: string) => loopbackMockProvider("http://127.0.0.1:" + address.port + path, syntheticKey, 250);
  assert.equal(await make("/success")(facts), "REVIEW_ALERTS");
  for (const [path, code] of Object.entries({"/auth": "PROVIDER_AUTH", "/limit": "PROVIDER_LIMIT", "/timeout": "PROVIDER_TIMEOUT",
    "/disconnect": "PROVIDER_STREAM", "/bad_json": "PROVIDER_JSON", "/extra": "PROVIDER_JSON", "/redirect": "PROVIDER_HTTP"})) {
    await assert.rejects(make(path)(facts), (error: unknown) => error instanceof JarvisProviderError &&
      error.code === code && error.message === code && !String(error.stack).includes(syntheticKey));
  }
  assert.equal(requests.filter(path => path === "/success").length, 1);
});
