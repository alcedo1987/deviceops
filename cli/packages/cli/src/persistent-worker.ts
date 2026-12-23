// The isolated worker only receives and acknowledges bounded Go leases.
import { Agent, request } from "node:https";
import { readFileSync, lstatSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { setTimeout as wait } from "node:timers/promises";

export type WorkerLease = {
  tenant: string; parent: string; operation: string; generation: number;
  epoch: string; fence: number; eventSha: string;
};
type Progress = { state: "PENDING" | "PUBLISHED" | "HOLD" | "CLAIMED" | "TERMINAL"; attempt: number };
type Call = (route: "pull" | "advance" | "checkpoint" | "ack" | "readback", body: object) => Promise<unknown>;

const token = /^[A-Za-z0-9._-]{1,96}$/;
const leaseFields = ["tenant", "parent", "operation", "generation", "epoch", "fence", "eventSha"];
const positive = (value: unknown) => typeof value === "number" && Number.isSafeInteger(value) && value > 0;

export function checkLease(input: unknown): WorkerLease {
  if (typeof input !== "object" || input === null || Array.isArray(input)) throw Error("INVALID_LEASE");
  const lease = input as WorkerLease;
  if (Object.keys(lease).length !== leaseFields.length || !leaseFields.every(k => Object.hasOwn(lease,k)) ||
    ![lease.tenant,lease.parent,lease.operation].every(v => typeof v === "string" && token.test(v)) ||
    !positive(lease.generation) || !positive(lease.fence) ||
    typeof lease.epoch !== "string" || !/^[0-9a-f]{32}$/.test(lease.epoch) ||
    typeof lease.eventSha !== "string" || !/^[0-9a-f]{64}$/.test(lease.eventSha)) throw Error("INVALID_LEASE");
  return lease;
}

function progress(value: unknown): Progress {
  const v = value as Progress | null;
  if (!v || !["PENDING","PUBLISHED","HOLD","CLAIMED","TERMINAL"].includes(v.state) ||
    !Number.isSafeInteger(v.attempt) || v.attempt < 0) throw Error("INVALID_PROGRESS");
  return v;
}

export class WorkerHTTPError extends Error {
  constructor(readonly status: number) { super("HTTP_" + status); }
}

export async function advance(call: Call, input: unknown, checkpointBarrier?: () => Promise<void>): Promise<Progress> {
  const lease = checkLease(input);
  const checkpoint = await call("checkpoint", lease) as {revision?: number; fence?: number} | null;
  if (!checkpoint || !positive(checkpoint.revision) || checkpoint.fence !== lease.fence) throw Error("CHECKPOINT_UNCONFIRMED");
  await checkpointBarrier?.();
  try {
    return progress(await call("ack", lease));
  } catch (err) {
    // A bounded transport failure may be after commit. Read the immutable
    // result before retrying the same event, without a new execution identity.
    if (err instanceof WorkerHTTPError && err.status < 500) throw err;
    const prior = progress(await call("readback", lease));
    if (prior.state !== "PENDING") return prior;
    return progress(await call("ack", lease));
  }
}

export function privateFile(path: string): Buffer {
  const s = lstatSync(path);
  if (!s.isFile() || (s.mode & 0o777) !== 0o600 || s.size > 65536) throw Error("PRIVATE_TLS_FILE_REQUIRED");
  return readFileSync(path);
}

export function workerTransport(origin: string, root: string, identity: string): {call: Call; close: () => void} {
  const url = new URL(origin);
  if (url.protocol !== "https:" || url.hostname !== "127.0.0.1" || !url.port || url.pathname !== "/" ||
    url.username || url.password || url.search || url.hash || !/^\/private\/tmp\/deviceops-e2e\.[A-Za-z0-9]+$/.test(root) ||
    !token.test(identity)) throw Error("LOOPBACK_PRIVATE_WORKER_REQUIRED");
  const dir = lstatSync(root);
  if (!dir.isDirectory() || (dir.mode & 0o777) !== 0o700) throw Error("PRIVATE_DIRECTORY_REQUIRED");
  const agent = new Agent({minVersion:"TLSv1.3", keepAlive:true, maxSockets:8,
    ca:privateFile(join(root,"worker-ca.pem")), cert:privateFile(join(root,identity+".pem")), key:privateFile(join(root,identity+".key"))});
  const call: Call = (route,body) => new Promise((resolve,reject) => {
    const encoded = JSON.stringify(body);
    const req = request(new URL("/worker/"+route,url), {
      method:"POST", agent, signal:AbortSignal.timeout(2000), headers:{"Content-Type":"application/json","Content-Length":Buffer.byteLength(encoded)},
    },res => {
      if (res.statusCode !== 200) {
        res.resume(); reject(new WorkerHTTPError(res.statusCode ?? 503)); return;
      }
      const parts: Buffer[] = [];
      let size = 0;
      res.on("data", (data: Buffer) => {
        size += data.length;
        if (size > 32768) {req.destroy(Error("OVERSIZED_REPLY")); return;}
        parts.push(data);
      });
      res.on("error",reject);
      res.on("end",() => {
        try {resolve(JSON.parse(Buffer.concat(parts).toString("utf8"))); }
        catch (e) {reject(e);}
      });
    });
    req.on("error",reject);
    req.end(encoded);
  });
  return {call,close:() => agent.destroy()};
}

async function run() {
  const [origin,root,identity,...rest] = process.argv.slice(2);
  if (!origin || !root || !identity || rest.length) throw Error("WORKER_ARGUMENTS");
  const io = workerTransport(origin,root,identity);
  let stopped = false;
  const stop = () => { stopped=true; };
  process.on("SIGTERM",stop);
  process.on("SIGINT",stop);
  try {
    while (!stopped) {
      try {
        const items = await io.call("pull",{limit:8});
        if (!Array.isArray(items) || items.length>8) throw Error("INVALID_WORK_BATCH");
        if (!items.length) {await wait(25); continue;}
        const leases = items.map(checkLease);
        try {
          const states = await io.call("advance",{leases});
          if (!Array.isArray(states) || states.length!==leases.length) throw Error("INVALID_PROGRESS");
          states.forEach(progress);
        } catch (err) {
          if (err instanceof WorkerHTTPError && err.status===429) {await wait(50);continue;}
          // A transport error can follow the batch commit. Resolve each
          // digest-bound lease before any single-item fallback.
          await Promise.allSettled(leases.map(async l => {
            const prior=progress(await io.call("readback",l));
            if (prior.state==="PENDING") await advance(io.call,l);
          }));
        }
      } catch (err) {
        if (err instanceof WorkerHTTPError && err.status<429) throw err;
        await wait(100);
      }
    }
  } finally {io.close();}
}

if (process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  run().catch(() => {console.error("isolated persistent worker stopped"); process.exitCode=1;});
}
