import type { RunnableConfig } from "@langchain/core/runnables";
import { tool } from "@langchain/core/tools";
import { Annotation, BaseCheckpointSaver, Command, END, MemorySaver, START, StateGraph, interrupt,
  type Checkpoint, type CheckpointMetadata, type CheckpointTuple } from "@langchain/langgraph";
import { isDeepStrictEqual } from "node:util";
import { parseMoleSummary, type MoleSummary } from "./jarvis-agent-mole.js";
import { recommendations, type JarvisAgentProvider, type ProviderFacts, type Recommendation } from "./jarvis-agent-provider.js";

export const jarvisTools = ["device_status", "device_alerts", "log_summary", "governance_refs"] as const;
export type JarvisTool = typeof jarvisTools[number];
export type JarvisToolRead = (toolName: JarvisTool, deviceId: string, signal?: AbortSignal) => Promise<unknown>;
export type JarvisMode = ProviderFacts["mode"];
export const jarvisUUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
export const jarvisSHA = /^[0-9a-f]{64}$/;
export const jarvisDeviceID = /^[\p{L}\p{M}\p{N}._:-]{1,100}$/u;
const nilUUID = "00000000-0000-0000-0000-000000000000";
const codePattern = /^[A-Z][A-Z0-9_]{0,47}$/;
const datePattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const maxCount = 1_000_000;

export const isJarvisUUID = (value: unknown): value is string =>
  typeof value === "string" && value !== nilUUID && jarvisUUID.test(value);
export const isJarvisDeviceID = (value: unknown): value is string =>
  typeof value === "string" && value !== "." && value !== ".." && jarvisDeviceID.test(value) && Buffer.byteLength(value) <= 100;

type DurableGraph = {
  checkpoint_id: string; checkpoint_ts: string; task_id: string; interrupt_id: string;
  alerts: number; logs: number; governance: number; recommendation: Recommendation;
};
export type AwaitingReview = {version: 1; node: "awaiting_review"; graph: DurableGraph};
export type WorkerNodeState = AwaitingReview |
  {version: 1; node: "investigating" | "reviewing"} |
  {version: 1; node: "completed" | "failed"; summary_code: string};
export type JarvisDraft = {kind: "reboot"; reason: string; evidence_refs: string[]};
type GraphOutcome = {kind: "interrupt"; nodeState: AwaitingReview; draft: JarvisDraft} |
  {kind: "complete"; nodeState: {version: 1; node: "completed"; summary_code: Recommendation | "VERIFIED_REVIEW_COMPLETE"}};
type ToolFacts = {count: number; evidenceRefs: string[]; moleSummary?: MoleSummary};
type InterruptWrite = [string, string, unknown];

type GraphInput = {
  runID: string;
  mode: JarvisMode;
  deviceIds: string[];
  read: JarvisToolRead;
  provider: JarvisAgentProvider;
  signal?: AbortSignal;
  resume?: {checkpoint: unknown; proposalID: string; verifiedEvidenceSHA: string};
};

function record(value: unknown): Record<string, unknown> | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  return value as Record<string, unknown>;
}

function exact(value: Record<string, unknown>, keys: readonly string[]) {
  return Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= maxCount;
}

function allowedRecommendation(value: unknown): value is Recommendation {
  return recommendations.some(item => item === value);
}

function validatedAwaitingReview(input: unknown): AwaitingReview {
  const saved = record(input);
  const graph = record(saved?.graph);
  if (!saved || !exact(saved, ["version", "node", "graph"]) || saved.version !== 1 || saved.node !== "awaiting_review" ||
      !graph || !exact(graph, ["checkpoint_id", "checkpoint_ts", "task_id", "interrupt_id", "alerts", "logs", "governance", "recommendation"]) ||
      !isJarvisUUID(graph.checkpoint_id) || !isJarvisUUID(graph.task_id) || typeof graph.interrupt_id !== "string" ||
      !/^[0-9a-f]{32}$/.test(graph.interrupt_id) || typeof graph.checkpoint_ts !== "string" ||
      !datePattern.test(graph.checkpoint_ts) || !Number.isFinite(Date.parse(graph.checkpoint_ts)) ||
      !isCount(graph.alerts) || !isCount(graph.logs) || !isCount(graph.governance) || !allowedRecommendation(graph.recommendation)) {
    throw Error("INVALID_DURABLE_GRAPH");
  }
  return {version: 1, node: "awaiting_review", graph: {
    checkpoint_id: graph.checkpoint_id, checkpoint_ts: graph.checkpoint_ts, task_id: graph.task_id, interrupt_id: graph.interrupt_id,
    alerts: graph.alerts, logs: graph.logs, governance: graph.governance, recommendation: graph.recommendation,
  }};
}

const awaitingReview = "GO_VERIFIED_REQUIRED";
const verifiedReview = "GO_VERIFIED";

function graphConfig(runID: string, checkpointID?: string): RunnableConfig {
  return {configurable: {thread_id: runID, checkpoint_ns: "", ...(checkpointID ? {checkpoint_id: checkpointID} : {})}};
}

// This is the sole durable shape of the locked graph's suspension superstep.
// Persist approved facts and IDs only. Reconstruct internal channels rather
// than store arbitrary LangGraph configuration, writes, or tool results.
function awaitingTuple(runID: string, saved: AwaitingReview): CheckpointTuple {
  const graph = saved.graph;
  return {
    config: graphConfig(runID, graph.checkpoint_id),
    checkpoint: {v: 4, id: graph.checkpoint_id, ts: graph.checkpoint_ts,
      channel_values: {mode: "draft_recovery", alerts: graph.alerts, logs: graph.logs, governance: graph.governance,
        recommendation: graph.recommendation, reviewed: false, __pregel_tasks: [], "branch:to:handoff": "investigate"},
      channel_versions: {__start__: 2, mode: 2, "branch:to:prepare": 3, alerts: 4, logs: 4, governance: 4, reviewed: 3,
        "branch:to:investigate": 4, recommendation: 4, "branch:to:handoff": 4},
      versions_seen: {__input__: {}, __start__: {__start__: 1}, prepare: {"branch:to:prepare": 2},
        investigate: {"branch:to:investigate": 3}},
    },
    metadata: {source: "loop", step: 2, parents: {}},
    pendingWrites: [[graph.task_id, "__interrupt__", [{id: graph.interrupt_id, value: awaitingReview}]]],
  };
}

/** One process stages read-only steps in memory. Go atomically commits the durable suspension or final result. */
class JarvisGraphCheckpointer extends BaseCheckpointSaver {
  private readonly memory = new MemorySaver();
  private readonly loaded?: CheckpointTuple;
  private consumed = false;

  constructor(private readonly runID: string, previous?: AwaitingReview) {
    super();
    if (previous) {
      this.loaded = awaitingTuple(runID, previous);
    }
  }

  private validate(config: RunnableConfig) {
    if (config.configurable?.thread_id !== this.runID || (config.configurable.checkpoint_ns ?? "") !== "") {
      throw Error("INVALID_GRAPH_NAMESPACE");
    }
  }

  async getTuple(config: RunnableConfig): Promise<CheckpointTuple | undefined> {
    this.validate(config);
    const stored = await this.memory.getTuple(config);
    if (stored) return stored;
    const target = config.configurable?.checkpoint_id;
    if (this.loaded && (target === this.loaded.checkpoint.id || (!target && !this.consumed))) return structuredClone(this.loaded);
  }

  async *list(config: RunnableConfig): AsyncGenerator<CheckpointTuple> {
    const tuple = await this.getTuple(config);
    if (tuple) yield tuple;
  }

  async put(config: RunnableConfig, checkpoint: Checkpoint, metadata: CheckpointMetadata) {
    this.validate(config);
    const saved = await this.memory.put(config, checkpoint, metadata);
    this.consumed = true;
    return saved;
  }

  async putWrites(config: RunnableConfig, writes: [string, unknown][], taskID: string, taskPath?: string) {
    this.validate(config);
    await this.memory.putWrites(config, writes, taskID, taskPath);
  }

  async deleteThread(): Promise<void> {
    throw Error("GRAPH_DELETE_DISABLED");
  }

  async suspension(): Promise<AwaitingReview> {
    const tuple = await this.memory.getTuple(graphConfig(this.runID));
    const pending = tuple?.pendingWrites?.[0] as InterruptWrite | undefined;
    const checkpoint = tuple?.checkpoint;
    if (!checkpoint || !pending || !Array.isArray(pending[2]) || pending[2].length !== 1) throw Error("CHECKPOINT_UNCONFIRMED");
    const saved = validatedAwaitingReview({version: 1, node: "awaiting_review", graph: {
      checkpoint_id: checkpoint.id, checkpoint_ts: checkpoint.ts, task_id: pending[0], interrupt_id: pending[2][0]?.id,
      alerts: checkpoint.channel_values.alerts, logs: checkpoint.channel_values.logs, governance: checkpoint.channel_values.governance,
      recommendation: checkpoint.channel_values.recommendation,
    }});
    const expected = awaitingTuple(this.runID, saved);
    if (!isDeepStrictEqual(checkpoint, expected.checkpoint) || !isDeepStrictEqual(tuple.metadata, expected.metadata) ||
        !isDeepStrictEqual(tuple.pendingWrites, expected.pendingWrites)) throw Error("CHECKPOINT_FORMAT_CHANGED");
    return saved;
  }
}

function safeEvidence(ref: unknown, deviceId: string, name: JarvisTool): ref is string {
  if (typeof ref !== "string") return false;
  const prefixes = {device_status: "device:", device_alerts: "alerts:", log_summary: "logs:"};
  if (name !== "governance_refs") return ref === prefixes[name] + deviceId;
  const value = /^(?:incident|recovery|canary|shadow):(.+)$/.exec(ref)?.[1];
  return isJarvisUUID(value);
}

function toolFacts(raw: unknown, name: JarvisTool, deviceId: string): ToolFacts {
  const value = record(raw);
  const keys = ["tool", "device_id", "summary", "facts", "evidence_refs"];
  const hasMole = name === "device_status" && value !== undefined && Object.hasOwn(value, "mole_summary");
  const moleSummary = hasMole ? parseMoleSummary(value?.mole_summary) : undefined;
  if (hasMole) keys.push("mole_summary");
  if (!value || !exact(value, keys) || (hasMole && !moleSummary) ||
      value.tool !== name || value.device_id !== deviceId || typeof value.summary !== "string" || !codePattern.test(value.summary) ||
      !Array.isArray(value.facts) || value.facts.length > 12 || !Array.isArray(value.evidence_refs) ||
      value.evidence_refs.length > 32 || !value.evidence_refs.every(ref => safeEvidence(ref, deviceId, name))) {
    throw Error("INVALID_TOOL_RESULT");
  }
  let count = 0;
  for (const entry of value.facts) {
    const fact = record(entry);
    if (!fact || !exact(fact, ["code", "count"]) || typeof fact.code !== "string" || !codePattern.test(fact.code) || !isCount(fact.count)) {
      throw Error("INVALID_TOOL_RESULT");
    }
    count = Math.min(maxCount, count + fact.count);
  }
  return {count, evidenceRefs: value.evidence_refs as string[], moleSummary};
}

const deviceToolSchema = {type: "object", properties: {device_id: {type: "string", minLength: 1, maxLength: 100}},
  required: ["device_id"], additionalProperties: false} as const;

async function investigate(input: GraphInput) {
  const authorized = new Set(input.deviceIds);
  const aggregate = {alerts: 0, logs: 0, governance: 0};
  const refs = new Set<string>();
  const moleSummaries = new Map<string, MoleSummary>();
  for (const name of jarvisTools) {
    const localTool = tool(async (raw) => {
      const args = record(raw);
      if (!args || !exact(args, ["device_id"]) || !isJarvisDeviceID(args.device_id) || !authorized.has(args.device_id)) {
        throw Error("TOOL_SCOPE_DENIED");
      }
      return toolFacts(await input.read(name, args.device_id, input.signal), name, args.device_id);
    }, {name, description: "Read a bounded Go-authorized device projection.", schema: deviceToolSchema});
    for (const device_id of authorized) {
      input.signal?.throwIfAborted();
      const output = await localTool.invoke({device_id}, {callbacks: [], signal: input.signal});
      const key = ({device_status: null, device_alerts: "alerts", log_summary: "logs", governance_refs: "governance"} as const)[name];
      if (key) aggregate[key] = Math.min(maxCount, aggregate[key] + output.count);
      if (output.moleSummary) moleSummaries.set(device_id, output.moleSummary);
      for (const ref of output.evidenceRefs) refs.add(ref);
    }
  }
  return {aggregate, evidenceRefs: [...refs].slice(0, 8), moleSummaries: [...moleSummaries.values()]};
}

const graphState = Annotation.Root({
  mode: Annotation<JarvisMode>(), alerts: Annotation<number>(), logs: Annotation<number>(), governance: Annotation<number>(),
  recommendation: Annotation<Recommendation>(), reviewed: Annotation<boolean>(),
});

export async function runJarvisAgentGraph(input: GraphInput): Promise<GraphOutcome> {
  if (!isJarvisUUID(input.runID) || !["read_only", "draft_recovery"].includes(input.mode) ||
      input.deviceIds.length > 16 || new Set(input.deviceIds).size !== input.deviceIds.length || !input.deviceIds.every(isJarvisDeviceID) ||
      (input.mode === "draft_recovery" && input.deviceIds.length !== 1)) throw Error("INVALID_GRAPH_INPUT");
  const resume = input.resume;
  if (resume && (input.mode !== "read_only" || input.deviceIds.length !== 1 ||
      !isJarvisUUID(resume.proposalID) || !jarvisSHA.test(resume.verifiedEvidenceSHA))) {
    throw Error("UNVERIFIED_GRAPH_RESUME");
  }
  const hint = resume ? validatedAwaitingReview(resume.checkpoint) : undefined;
  const checkpointer = new JarvisGraphCheckpointer(input.runID, hint);
  let evidenceRefs: string[] = [];
  const ask = async (stage: ProviderFacts["stage"], totals: {alerts: number; logs: number; governance: number},
    moleSummaries: MoleSummary[]) => {
    // The approval checkpoint and draft recommendation use the original inputs.
    const mole = input.mode === "read_only" && moleSummaries.length ? {mole_summaries: moleSummaries} : {};
    const recommendation = await input.provider({mode: input.mode, stage, devices: input.deviceIds.length,
      alerts: totals.alerts, logEntries: totals.logs, governanceLinks: totals.governance, ...mole}, input.signal);
    if (!allowedRecommendation(recommendation)) throw Error("INVALID_PROVIDER_RESULT");
    return recommendation;
  };
  const graph = new StateGraph(graphState)
    .addNode("prepare", () => ({alerts: 0, logs: 0, governance: 0, reviewed: false}))
    .addNode("investigate", async () => {
      const {aggregate, evidenceRefs: refs, moleSummaries} = await investigate(input);
      if (input.mode === "draft_recovery" && !refs.length) throw Error("EVIDENCE_UNAVAILABLE");
      evidenceRefs = refs;
      return {...aggregate, recommendation: await ask("investigation", aggregate, moleSummaries)};
    })
    .addNode("handoff", () => {
      const value = interrupt<string, unknown>(awaitingReview);
      if (!resume || value !== verifiedReview) throw Error("UNVERIFIED_GRAPH_RESUME");
      return {};
    })
    .addNode("review", async () => {
      if (!resume) throw Error("UNVERIFIED_GRAPH_RESUME");
      const {aggregate, moleSummaries} = await investigate(input);
      return {...aggregate, reviewed: true, recommendation: await ask("review", aggregate, moleSummaries)};
    })
    .addNode("summarize", () => ({}))
    .addEdge(START, "prepare").addEdge("prepare", "investigate")
    .addConditionalEdges("investigate", state => state.mode === "draft_recovery" ? "handoff" : "summarize",
      ["handoff", "summarize"])
    .addEdge("handoff", "review").addEdge("review", "summarize").addEdge("summarize", END)
    .compile({checkpointer});
  const config = {...graphConfig(input.runID), callbacks: [], signal: input.signal, recursionLimit: 12};
  const result = await graph.invoke(resume ? new Command({resume: verifiedReview}) : {mode: input.mode}, config);
  if ("__interrupt__" in result) {
    if (resume || input.mode !== "draft_recovery" || !evidenceRefs.length) throw Error("UNEXPECTED_GRAPH_INTERRUPT");
    const nodeState = await checkpointer.suspension();
    return {kind: "interrupt", nodeState,
      draft: {kind: "reboot", reason: "依据已授权的设备观察结果起草重启提案", evidence_refs: evidenceRefs}};
  }
  if ((!!resume !== result.reviewed) || !allowedRecommendation(result.recommendation)) throw Error("INVALID_GRAPH_COMPLETION");
  return {kind: "complete", nodeState: {version: 1, node: "completed",
    summary_code: result.reviewed ? "VERIFIED_REVIEW_COMPLETE" : result.recommendation}};
}
