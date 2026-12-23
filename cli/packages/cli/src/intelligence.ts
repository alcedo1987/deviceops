import { createIntelligenceTools, intelligenceURL } from "@terminal-agent/tools";
import { alignedReference, compareReferences, type EntryReference } from "./multi-entry.js";

export function prepareIntelligence(base: string, token: string) {
  const url = intelligenceURL(base);
  return {
    tools: createIntelligenceTools(url.origin, token),
    dashboardURL: url.origin + "/dashboard/recovery?state=PROPOSED",
    readRecovery: createRecoveryReader(url.origin, token, fetch, process.env.DEVICEOPS_LAB_MULTI_ENTRY_PREVIEW === "1"),
    readCases: createCaseReader(url.origin, token),
  };
}

const eventPattern = /^[a-z0-9-]{1,64}$/;
const digestPattern = /^[a-f0-9]{64}$/;
const labels = ["故障立案", "提案", "人工批准", "领取", "执行回执", "独立健康"];
const safeText = (value: unknown) => typeof value === "string" && value.length <= 256 &&
  !/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/.test(value);

const states = new Set(["PROPOSED", "APPROVED", "DISPATCHED", "HEALTHY", "HOLD", "EXPIRED"]);

export function createRecoveryReader(base: string, credential: string, request = fetch, aligned = false) {
  const origin = intelligenceURL(base).origin;
  if (!/^intelligence1_[a-f0-9]{64}$/.test(credential)) throw new Error("需要专用服务凭据");
  return async (id = "", signal?: AbortSignal) => {
    if (id && !eventPattern.test(id)) throw new Error("事件引用无效");
    const endpoint = aligned ? "/api/v1/ops/intelligence/incidents" : "/api/v1/ops/intelligence/recovery";
    const reply = await request(origin + endpoint + (id ? "?event_id=" + id : ""), {
      method: "GET", redirect: "error", cache: "no-store", signal,
      headers: {Authorization: "Bearer " + credential, Accept: "application/json"},
    }).catch(() => { throw new Error("恢复视图暂不可用"); });
    if (reply.status === 401 || reply.status === 403) throw new Error("恢复观察授权已失效，请重新取得专用凭据");
    if (reply.status === 404) throw new Error("当前没有可见的恢复事件，请核对事件引用或当前授权范围");
    if (!reply.ok) throw new Error("恢复视图暂不可用");
    if (aligned && reply.headers.get("Cache-Control") !== "no-store") throw Error("事件缓存边界无效");
    const data = await reply.json() as Record<string, unknown> | null;
    if (!data || typeof data.event_id !== "string" || !eventPattern.test(data.event_id) ||
        typeof data.version !== "string" || !digestPattern.test(data.version) ||
        (id && id !== data.event_id) || typeof data.state !== "string" || !states.has(data.state) || !safeText(data.message) ||
        !Array.isArray(data.phases) || data.phases.length !== labels.length ||
        !data.phases.every((phase, i) => phase?.label === labels[i] && safeText(phase.status) &&
          (phase.at === undefined || typeof phase.at === "string" && Number.isFinite(Date.parse(phase.at))))) {
      throw new Error("恢复视图格式无效");
    }
    const link = new URL("/dashboard/recovery", origin);
    link.searchParams.set("event_id", data.event_id);
    link.searchParams.set("version", data.version);
    const reference = aligned ? alignedReference(data, origin, data.event_id) : undefined;
    return {
      eventID: data.event_id as string,
      version: data.version as string,
      state: data.state as string,
      message: data.message as string,
      phases: data.phases.map(({label, status, at}) => ({label, status, at})) as {label:string; status:string; at?:string}[],
      dashboardURL: reference?.dashboardURL ?? link.toString(),
      reference: reference?.reference,
    };
  };
}

export async function trackRecovery(
  read: ReturnType<typeof createRecoveryReader>,
  eventID: string,
  onUpdate: (snapshot: Awaited<ReturnType<typeof read>>) => void,
  signal: AbortSignal = AbortSignal.timeout(60_000),
  interval = 2_000,
) {
  let previous: EntryReference | undefined;
  while (!signal.aborted) {
    let snapshot: Awaited<ReturnType<typeof read>>;
    try {
      snapshot = await read(eventID, signal);
    } catch (error) {
      if (!signal.aborted) throw error;
      break;
    }
    if (signal.aborted) break;
    const verdict = compareReferences(previous, snapshot.reference);
    if (verdict === "clear" || verdict === "conflict") throw Error("事件引用或摘要已变更，请清屏后重新核对");
    if (verdict === "accept") {
      previous = snapshot.reference;
      onUpdate(snapshot);
      if (["HEALTHY", "HOLD", "EXPIRED"].includes(snapshot.state)) return snapshot.state;
    }
    await new Promise<void>(resolve => {
      const finish = () => {
        clearTimeout(timer);
        signal.removeEventListener("abort", finish);
        resolve();
      };
      const timer = setTimeout(finish, interval);
      signal.addEventListener("abort", finish, {once:true});
      if (signal.aborted) finish();
    });
  }
  return "TIMEOUT";
}

// The operator's free text stays in the terminal. The model receives only the
// allowlisted intent, followed by the structured result of the scoped tool.
export function intelligenceIntent(text: string): string {
  return /诊断|故障|异常|掉线|恢复|状态|查看|status|diagnos/i.test(text)
    ? '{"intent":"inspect_device_status"}'
    : "";
}

export function createCaseReader(base: string, credential: string, request = fetch) {
  const origin = intelligenceURL(base).origin;
  if (!/^intelligence1_[a-f0-9]{64}$/.test(credential)) throw new Error("需要专用服务凭据");
  return async (id: string, version: string, signal: AbortSignal = AbortSignal.timeout(3000)) => {
    if (!eventPattern.test(id) || !digestPattern.test(version)) throw new Error("案例事件版本无效");
    const reply = await request(origin + "/api/v1/ops/intelligence/recovery/" + id + "/cases?version=" + version, {
      method: "GET", redirect: "error", cache: "no-store", signal,
      headers: { Authorization: "Bearer " + credential, Accept: "application/json" },
    }).catch(() => { throw new Error("案例建议暂不可用"); });
    if ([401,403,404,409].includes(reply.status)) throw new Error("案例引用已失效或当前不可见");
    if (!reply.ok || reply.headers.get("Cache-Control") !== "no-store") throw new Error("案例建议暂不可用");
    const reader = reply.body?.getReader();
    if (!reader) throw new Error("案例格式无效");
    const chunks: Uint8Array[] = [];
    let size = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > 2048) throw new Error("案例格式无效");
        chunks.push(value);
      }
    } finally {
      await reader.cancel().catch(() => {});
    }
    const data = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    if (!data || Object.keys(data).length !== 3 || data.eventId !== id || data.version !== version ||
        !Array.isArray(data.cards) || data.cards.length > 5 || !data.cards.every((row, i) =>
          row && Object.keys(row).length === 3 && row.rank === i + 1 &&
          ["applicable", "inspect"].includes(row.status) && ["isolated-loop", "fixture"].includes(row.evidence))) {
      throw new Error("案例格式无效");
    }
    return data.cards.map(({rank, status, evidence}) => ({rank, status, evidence})) as {
      rank: number; status: "applicable" | "inspect"; evidence: "isolated-loop" | "fixture"
    }[];
  };
}
