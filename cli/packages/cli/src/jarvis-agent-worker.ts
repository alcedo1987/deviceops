import { Agent, request } from "node:https";
import { lstatSync, realpathSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { fileURLToPath } from "node:url";
import { setTimeout as wait } from "node:timers/promises";
import { checkLease, privateFile, WorkerHTTPError, type WorkerLease } from "./persistent-worker.js";
import { configureJarvisProvider, JarvisProviderError, type JarvisAgentProvider } from "./jarvis-agent-provider.js";
import type { JarvisDraft, JarvisMode, WorkerNodeState } from "./jarvis-agent-graph.js";

const workerQueue = "jarvis-console-agent-v1";
const workerPath = "/jarvis-agent-worker/v1/";
const workerNamePattern = /^[A-Za-z0-9._-]{1,96}$/;
const renewInterval = 10_000;
const maxJSON = 32 * 1024;
export type JarvisWorkerRoute = "pull" | "renew" | "readback" | "checkpoint" | "tool-read";
export type JarvisWorkerCall = (route: JarvisWorkerRoute, body: object, signal?: AbortSignal) => Promise<unknown>;

type Assignment = {
  lease: WorkerLease;
  kind: "investigate" | "resume";
  revision: number;
  mode: JarvisMode;
  deviceIds: string[];
  resume?: {checkpoint: unknown; proposalID: string; verifiedEvidenceSHA: string};
};

type CheckpointKind = "checkpoint" | "interrupt" | "complete" | "failed";
type CheckpointResult = {revision: number; fence: number; state: string; proposalID?: string; nodeState?: unknown};

function record(input: unknown): Record<string, unknown> | undefined {
  return input && typeof input === "object" && !Array.isArray(input) ? input as Record<string, unknown> : undefined;
}

const revisionNumber = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value > 0;
const graphModule = async () => {
  // This dedicated process never inherits SDK traces or default callbacks.
  for (const name of ["LANGCHAIN_TRACING", "LANGCHAIN_TRACING_V2", "LANGSMITH_TRACING", "LANGSMITH_TRACING_V2",
    "LANGCHAIN_VERBOSE", "LANGCHAIN_DEBUG", "LANGSMITH_DEBUG"]) delete process.env[name];
  return import("./jarvis-agent-graph.js");
};

async function readAssignment(raw: unknown): Promise<Assignment> {
  const graph = await graphModule();
  const value = record(raw);
  const input = record(value?.authorized_input);
  if (!value || !input || !revisionNumber(value.checkpoint_revision)) throw Error("INVALID_WORK_ASSIGNMENT");
  const lease = checkLease(value.lease);
  const kind = value.work_kind;
  const mode = input.mode;
  const deviceIds = input.device_ids;
  if (lease.tenant !== workerQueue || !graph.isJarvisUUID(lease.parent) || !graph.isJarvisUUID(lease.operation) ||
      (kind !== "investigate" && kind !== "resume") || lease.generation !== (kind === "investigate" ? 1 : 2) ||
      (mode !== "read_only" && mode !== "draft_recovery") || typeof input.text !== "string" ||
      Buffer.byteLength(input.text) > 8 * 1024 || !Array.isArray(deviceIds) || deviceIds.length > 16 ||
      new Set(deviceIds).size !== deviceIds.length || !deviceIds.every(graph.isJarvisDeviceID)) {
    throw Error("INVALID_WORK_ASSIGNMENT");
  }
  const work: Assignment = {lease, kind, mode, deviceIds, revision: value.checkpoint_revision};
  if (kind === "resume") {
    if (mode !== "read_only" || deviceIds.length !== 1 || input.text !== "" || !graph.isJarvisUUID(input.proposal_id) ||
        typeof input.verified_evidence_sha !== "string" || !graph.jarvisSHA.test(input.verified_evidence_sha) ||
        !record(input.node_state)) throw Error("UNVERIFIED_WORK_ASSIGNMENT");
    work.resume = {checkpoint: input.node_state, proposalID: input.proposal_id, verifiedEvidenceSHA: input.verified_evidence_sha};
  }
  return work;
}

function parseCheckpoint(raw: unknown, lease: WorkerLease): CheckpointResult {
  const value = record(raw);
  if (!value || !revisionNumber(value.revision) || value.fence !== lease.fence || typeof value.state !== "string" ||
      !/^[A-Z][A-Z_]{0,31}$/.test(value.state)) throw Error("CHECKPOINT_UNCONFIRMED");
  return {revision: value.revision, fence: lease.fence, state: value.state, nodeState: value.node_state,
    proposalID: typeof value.proposal_id === "string" ? value.proposal_id : undefined};
}

/** The official graph's suspension and the Go governance handoff commit under one revision and fence. */
class GoHTTPCheckpointer {
  private revision: number;

  constructor(private readonly call: JarvisWorkerCall, private readonly work: Assignment, private readonly signal: AbortSignal) {
    this.revision = work.revision;
  }

  async write(kind: CheckpointKind, state: WorkerNodeState, draft?: JarvisDraft) {
    const lease = this.work.lease;
    const expected = this.revision;
    if (expected >= Number.MAX_SAFE_INTEGER) throw Error("CHECKPOINT_UNCONFIRMED");
    const expectedState = {investigating: "INVESTIGATING", reviewing: "REVIEWING", awaiting_review: "INTERRUPTED",
      completed: "COMPLETED", failed: "FAILED"}[state.node];
    const payload = {lease, expected_revision: expected, kind, node_state: state, ...(draft ? {draft} : {})};
    const committed = (item: CheckpointResult) => item.revision === expected + 1 && item.state === expectedState &&
      (item.nodeState === undefined || isDeepStrictEqual(state, item.nodeState)) &&
      (kind !== "interrupt" || (typeof item.proposalID === "string" && item.proposalID !== "00000000-0000-0000-0000-000000000000" &&
        /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(item.proposalID)));
    for (let attempt = 0; attempt < 2; attempt++) {
      this.signal.throwIfAborted();
      try {
        const written = parseCheckpoint(await this.call("checkpoint", payload, this.signal), lease);
        if (committed(written)) {
          this.revision = written.revision;
          return written;
        }
      } catch (error) {
        if (error instanceof WorkerHTTPError && error.status < 500 && error.status !== 429) throw error;
        this.signal.throwIfAborted();
      }
      // Read the same revision, fence and result before any repeat. Previous
      // progress from another lease can never authorize this work.
      const prior = parseCheckpoint(await this.call("readback", {lease}, this.signal), lease);
      if (committed(prior)) {
        this.revision = prior.revision;
        return prior;
      }
      if (prior.revision !== expected) break;
    }
    throw Error("CHECKPOINT_UNCONFIRMED");
  }
}

function beginRenewal(call: JarvisWorkerCall, lease: WorkerLease, controller: AbortController) {
  let renewing = false;
  const timer = setInterval(() => {
    if (renewing || controller.signal.aborted) return;
    renewing = true;
    void call("renew", {lease}, controller.signal).then(raw => parseCheckpoint(raw, lease)).catch(() => {
      controller.abort();
    }).finally(() => {
      renewing = false;
    });
  }, renewInterval);
  timer.unref();
  return () => clearInterval(timer);
}

export async function processJarvisWork(raw: unknown, call: JarvisWorkerCall, provider: JarvisAgentProvider, signal?: AbortSignal) {
  const work = await readAssignment(raw);
  const controller = new AbortController();
  const scopedSignal = signal ? AbortSignal.any([signal, controller.signal]) : controller.signal;
  const stopRenewal = beginRenewal(call, work.lease, controller);
  const checkpoints = new GoHTTPCheckpointer(call, work, scopedSignal);
  try {
    await checkpoints.write("checkpoint", {version: 1, node: work.kind === "resume" ? "reviewing" : "investigating"});
    const graph = await graphModule();
    let outcome: Awaited<ReturnType<typeof graph.runJarvisAgentGraph>>;
    try {
      outcome = await graph.runJarvisAgentGraph({runID: work.lease.operation, mode: work.mode, deviceIds: work.deviceIds,
        read: (tool, deviceId, toolSignal) => call("tool-read", {lease: work.lease, tool, args: {device_id: deviceId}}, toolSignal),
        provider, resume: work.resume, signal: scopedSignal});
    } catch (error) {
      scopedSignal.throwIfAborted();
      if (error instanceof WorkerHTTPError) throw error;
      const summaryCode = error instanceof JarvisProviderError && error.code !== "PROVIDER_CONFIG" ? error.code : "WORKER_FAULT";
      return await checkpoints.write("failed", {version: 1, node: "failed", summary_code: summaryCode});
    }
    if (outcome.kind === "interrupt") return await checkpoints.write("interrupt", outcome.nodeState, outcome.draft);
    return await checkpoints.write("complete", outcome.nodeState);
  } finally {
    stopRenewal();
    controller.abort();
  }
}

export function jarvisWorkerTransport(origin: string, tlsDir: string, identity: string): {call: JarvisWorkerCall; close: () => void} {
  try {
    const originURL = new URL(origin);
    if (originURL.origin !== origin.replace(/\/$/, "") || originURL.protocol !== "https:" || originURL.hostname !== "127.0.0.1" ||
        !originURL.port || !isAbsolute(tlsDir) || !workerNamePattern.test(identity)) throw Error("WORKER_TRANSPORT_CONFIG");
    const dir = lstatSync(tlsDir);
    if (!dir.isDirectory() || (dir.mode & 0o777) !== 0o700) throw Error("WORKER_TRANSPORT_CONFIG");
    const agent = new Agent({minVersion: "TLSv1.3", rejectUnauthorized: true, keepAlive: true, maxSockets: 4,
      ca: privateFile(join(tlsDir, "worker-ca.pem")), cert: privateFile(join(tlsDir, identity + ".pem")), key: privateFile(join(tlsDir, identity + ".key"))});
    const routes = new Set<JarvisWorkerRoute>(["pull", "renew", "readback", "checkpoint", "tool-read"]);
    const call: JarvisWorkerCall = (route, body, signal) => new Promise((resolve, reject) => {
      if (!routes.has(route)) { reject(Error("WORKER_ROUTE_DENIED")); return; }
      const encoded = JSON.stringify(body);
      if (Buffer.byteLength(encoded) > maxJSON) { reject(Error("WORKER_REQUEST_TOO_LARGE")); return; }
      const timeout = AbortSignal.timeout(4_000);
      const req = request(new URL(workerPath + route, originURL), {
        method: "POST", agent, signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
        headers: {"Content-Type": "application/json", "Content-Length": Buffer.byteLength(encoded)},
      }, res => {
        res.on("error", () => reject(Error("WORKER_TRANSPORT")));
        res.on("aborted", () => reject(Error("WORKER_TRANSPORT")));
        if (res.statusCode !== 200) {
          res.destroy();
          reject(new WorkerHTTPError(res.statusCode ?? 503));
          return;
        }
        const parts: Buffer[] = [];
        let size = 0;
        res.on("data", (part: Buffer) => {
          size += part.length;
          if (size > maxJSON) { req.destroy(Error("WORKER_RESPONSE_TOO_LARGE")); return; }
          parts.push(part);
        });
        res.on("end", () => {
          try {
            resolve(JSON.parse(new TextDecoder("utf-8", {fatal: true}).decode(Buffer.concat(parts))));
          } catch {
            reject(Error("WORKER_RESPONSE_INVALID"));
          }
        });
      });
      req.on("error", () => reject(Error("WORKER_TRANSPORT")));
      req.end(encoded);
    });
    return {call, close: () => agent.destroy()};
  } catch {
    throw Error("WORKER_TRANSPORT_CONFIG");
  }
}

export async function pollJarvisWork(call: JarvisWorkerCall, provider: JarvisAgentProvider, signal?: AbortSignal) {
  const batch = await call("pull", {limit: 1}, signal);
  if (!Array.isArray(batch) || batch.length > 1) throw Error("INVALID_WORK_BATCH");
  if (batch.length === 0) return false;
  await processJarvisWork(batch[0], call, provider, signal);
  return true;
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length && (args.length !== 1 || args[0] !== "--once")) throw Error("WORKER_ARGUMENTS");
  const provider = configureJarvisProvider();
  const io = jarvisWorkerTransport(process.env.JARVIS_AGENT_WORKER_ORIGIN ?? "", process.env.JARVIS_AGENT_WORKER_TLS_DIR ?? "",
    process.env.JARVIS_AGENT_WORKER_ID ?? "");
  const controller = new AbortController();
  const shutdown = () => controller.abort();
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);
  try {
    if (args.length) { await pollJarvisWork(io.call, provider, controller.signal); return; }
    while (!controller.signal.aborted) {
      try {
        if (!await pollJarvisWork(io.call, provider, controller.signal)) await wait(250, undefined, {signal: controller.signal});
      } catch (error) {
        if (controller.signal.aborted) break;
        if (error instanceof WorkerHTTPError && [401, 403, 404].includes(error.status)) throw error;
        await wait(500, undefined, {signal: controller.signal}).catch(() => {});
      }
    }
  } finally {
    process.off("SIGTERM", shutdown);
    process.off("SIGINT", shutdown);
    io.close();
  }
}

function isMainModule(entry: string | undefined): boolean {
  if (!entry) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMainModule(process.argv[1])) {
  main().catch(() => { console.error("JARVIS_WORKER_STOPPED"); process.exitCode = 1; });
}
