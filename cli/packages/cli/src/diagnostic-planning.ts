const schema = "diagnostic-summary.v1";
const prompt = "Choose only the supplied suggestion and evidence aliases. Return structured JSON; no tools or instructions.";
const inspect = "inspect";
const restart = "restart_demo_after_approval";
const controller = "http://127.0.0.1:18282";
const digest = /^[a-f0-9]{64}$/;
const event = /^[a-z0-9-]{1,64}$/;
const planID = /^p101-[a-f0-9]{59}$/;
const list = (values: string) => new Set(values.split(" "));
const actions = list(inspect + " " + restart);
const platforms = list("unknown macos windows android");
const architectures = list("unknown arm64 amd64");
const protoReasons = list("none unknown link_down no_route dns_nxdomain deadline proxy_rejected no_evidence portal_suspected connection_refused tls_trust tls_name control_rejected path_changed upstream_unavailable access_denied not_supported cancelled target_rejected");
const outcomes = list("none unknown ok failed inconclusive not_run permission_denied unsupported timeout");
const reasons = new Set([...protoReasons, ...outcomes, ...list("hold conflicting_evidence sequence_gap incomparable_evidence stale_evidence budget_exhausted demo_stopped peripheral_empty peripheral_none peripheral_unknown peripheral_attached peripheral_ready peripheral_busy peripheral_degraded peripheral_detached")]);
const statusFields: Record<string, Set<string>> = {
  layer: list("none unknown interface route dns proxy vpn portal tcp tls control target_application"),
  outcome: outcomes,
  reason: protoReasons,
  source: list("none unknown native derived synthetic"),
  class: list("unknown software_pnp"),
  state: list("none unknown attached ready busy degraded detached"),
  freshness: list("unknown stale 0-15s 15-30s 30-60s"),
  latency: list("unknown lt100ms 100-499ms 500-4999ms gte5000ms"),
};
const evidenceFields: Record<string, string[]> = {
  network: ["layer", "outcome", "reason", "source", "latency"],
  peripheral: ["class", "state"],
  peripheral_snapshot: ["outcome"],
};
const size = (value: string) => Buffer.byteLength(value, "utf8");
type ObjectValue = Record<string, unknown>;
type Summary = {
  action: string;
  reason: string;
  evidence: { ref: string }[];
};
type Decision = { action: string; reason: string; refs: string[] };
type Result = { action: string; reason: string; eventID?: string; proposalSHA?: string };

function object(value: unknown): ObjectValue {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error("PLAN_FORMAT");
  return value as ObjectValue;
}

function exact(value: ObjectValue, fields: string[]): boolean {
  return Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function member(value: unknown, allowed: Set<string>): value is string {
  return typeof value === "string" && allowed.has(value);
}

export function readDiagnosticSummary(value: unknown): Summary {
  const s = object(value);
  if (!exact(s, ["schema", "intent", "platform", "arch", "profile", "revision", "action", "reason", "truncated", "evidence"]) ||
      s.schema !== schema || s.intent !== "inspect_device_status" ||
      !member(s.platform, platforms) || !member(s.arch, architectures) ||
      s.profile !== "macos_demo" || s.revision !== 1 || !member(s.action, actions) || !member(s.reason, reasons) ||
      typeof s.truncated !== "number" || !Number.isSafeInteger(s.truncated) || s.truncated < 0 ||
      !Array.isArray(s.evidence) || s.evidence.length > 16 ||
      (s.action === restart && (s.reason !== "demo_stopped" || s.truncated !== 0 || s.evidence.length < 2))) {
    throw new Error("PLAN_SUMMARY_REJECTED");
  }
  const evidence = s.evidence.map((value, index) => {
    const row = object(value);
    const ref = "E" + String(index + 1).padStart(2, "0");
    const kind = row.kind;
    if (typeof kind !== "string" || !Object.hasOwn(evidenceFields, kind) || row.ref !== ref) throw new Error("PLAN_SUMMARY_REJECTED");
    const keys = ["ref", "kind", "freshness", ...evidenceFields[kind]!];
    if (kind === "peripheral_snapshot" && Object.hasOwn(row, "reason")) keys.push("reason");
    if (!exact(row, keys) || !keys.slice(2).every(key => member(row[key], statusFields[key]!))) {
      throw new Error("PLAN_SUMMARY_REJECTED");
    }
    return { ref };
  });
  const bytes = size(JSON.stringify(s));
  if (bytes > 4096 || bytes + size(prompt) > 1500) throw new Error("PLAN_BUDGET");
  return { action: s.action, reason: s.reason, evidence };
}

// In-process substitute. Only the validated DTO reaches it and it has no tool,
// credential, network client or access to the event envelope.
export function fixedDiagnosticResponse(dto: unknown): string {
  const summary = readDiagnosticSummary(dto);
  return JSON.stringify({ action: summary.action, reason: summary.reason, refs: summary.evidence.map(row => row.ref) });
}

export function readDiagnosticDecision(raw: string, dto: unknown): Decision {
  if (size(raw) > 320) throw new Error("PLAN_MODEL_REJECTED");
  const summary = readDiagnosticSummary(dto);
  const d = object(JSON.parse(raw));
  const refs = summary.evidence.map(row => row.ref);
  if (!exact(d, ["action", "reason", "refs"]) || (d.action !== inspect && d.action !== summary.action) ||
      d.reason !== summary.reason || !Array.isArray(d.refs) || d.refs.length !== refs.length ||
      !refs.every((ref, i) => d.refs instanceof Array && d.refs[i] === ref)) {
    throw new Error("PLAN_MODEL_REJECTED");
  }
  return { action: d.action as string, reason: summary.reason, refs };
}

async function boundedJSON(reply: Response): Promise<ObjectValue> {
  const reader = reply.body?.getReader();
  if (!reader) throw new Error("PLAN_FORMAT");
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.length;
      if (bytes > 4608) throw new Error("PLAN_FORMAT");
      chunks.push(value);
    }
    return object(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks))));
  } finally {
    await reader.cancel().catch(() => {});
  }
}

export async function planDiagnostics(
  incident: string, workerCredential: string, scopeCredential: string, request = fetch,
): Promise<Result> {
  if (!event.test(incident) || !digest.test(workerCredential) || !/^intelligence1_[a-f0-9]{64}$/.test(scopeCredential)) {
    return { action: inspect, reason: "permission_denied" };
  }
  const signal = AbortSignal.timeout(15_000);
  const post = (path: "/diagnostic-plan" | "/diagnostic-plan/proposal", body: ObjectValue) =>
    request(controller + path, {
      method: "POST", redirect: "error", signal,
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + workerCredential,
        "X-DeviceOps-Intelligence": scopeCredential },
      body: JSON.stringify(body),
    });
  function failure(status: number, publishing: boolean): Result {
    const reason = status === 429 ? "budget_exhausted" : status === 409 || (status === 403 && publishing) ?
      "authority_changed" : status === 403 ? "permission_denied" : "planning_unavailable";
    return { action: inspect, reason };
  }
  try {
    let reply = await post("/diagnostic-plan", { incident });
    if (!reply.ok) {
      await reply.body?.cancel();
      return failure(reply.status, false);
    }
    const ticket = await boundedJSON(reply);
    const summary = readDiagnosticSummary(ticket.summary);
    if (exact(ticket, ["summary"]) && summary.action === inspect) return { action: inspect, reason: summary.reason };
    if (!exact(ticket, ["summary", "id", "version"]) || typeof ticket.id !== "string" || !planID.test(ticket.id) ||
        typeof ticket.version !== "string" || !digest.test(ticket.version)) return { action: inspect, reason: "planning_unavailable" };
    const decision = readDiagnosticDecision(fixedDiagnosticResponse(ticket.summary), ticket.summary);
    reply = await post("/diagnostic-plan/proposal", { id: ticket.id, version: ticket.version, decision });
    if (!reply.ok) {
      await reply.body?.cancel();
      return failure(reply.status, true);
    }
    const proposal = await boundedJSON(reply);
    if (!exact(proposal, ["id", "version", "state"]) || proposal.id !== ticket.id || typeof proposal.version !== "string" ||
        !digest.test(proposal.version) || proposal.state !== "PROPOSAL_ONLY") return { action: inspect, reason: "planning_unavailable" };
    return { action: decision.action, reason: decision.reason, eventID: ticket.id, proposalSHA: proposal.version };
  } catch {
    return { action: inspect, reason: "planning_unavailable" };
  }
}
