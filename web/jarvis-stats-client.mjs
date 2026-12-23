import phraseVocabulary from "./contracts/observation_phrases.json" with { type: "json" };

export const jarvisStatsPath = "/api/v1/ops/jarvis/agent/stats";
const day = 86_400_000;
const lookbackDays = 30;
const maxCount = 10_000;
const strictPhraseMinimum = 10;
const maxResponseBytes = 64 * 1024;
const rateKeys = ["template_hit", "b_share", "guard_rate", "feedback_rate"];
const countKeys = ["total", "b_delivered", "b_safe_fallback", "zero_model_fallback"];

export const diagnosticGroups = [
  ["前置与上下文", ["preflight", "前置判定"], ["context_bindings", "上下文绑定"], ["context_blocks", "上下文阻断"]],
  ["混合检索", ["retrieval", "检索结果"]],
  ["规划与自愈", ["first_answers", "首次回答"], ["repair_results", "自愈结果"]],
  ["A/B 解释与安检", ["decision_routes", "决策路线"], ["delivery_routes", "最终送达"],
    ["templates", "已送达模板"], ["guard_codes", "安检原因"]],
];

// Keep this vocabulary aligned with ObservationV1.Valid. Rendering only known
// codes prevents a newly introduced or malformed field from carrying raw text.
const labels = {
  preflight: {
    pass: "通过", invalid_input: "输入无效", invalid_entity_slot: "实体槽位无效", historical_trend: "历史趋势超出范围",
    cross_dataset: "跨数据集", unsupported_filter: "筛选条件不支持", monitoring_operation: "操作超出范围",
    permission_denied: "权限不足", remote_forbidden: "远程操作受限", ambiguous_target: "目标不明确", missing_device: "缺少设备",
    collection_conflict: "集合冲突", clarification_required: "需要澄清",
  },
  context_bindings: {
    none: "未绑定", collection_refine: "细化集合", collection_list: "列出集合", collection_explain: "解释集合",
    single_device: "绑定单设备", release_task: "绑定发布任务", blocked: "绑定受阻",
  },
  context_blocks: {
    none: "未阻断", no_anchor: "缺少锚点", ambiguous_ref: "引用不明确", no_legacy_proof: "旧记录缺少依据",
    aggregate_position: "汇总无法确定位置", truncated_position: "列表截断无法确定位置", draft_barrier: "遇到草稿",
    failed_turn_barrier: "遇到失败轮次", clarification_barrier: "遇到澄清轮次", lineage_budget: "来源链达到上限",
    context_bytes: "上下文达到大小上限", scope_changed: "授权范围变更", organization_denied: "组织权限不足",
    authz_version_changed: "授权版本变更", authority_unavailable: "权限无法核验",
  },
  retrieval: {
    hybrid_hit: "混合检索命中", embed_timeout: "嵌入超时", embed_error: "嵌入失败", embed_invalid: "嵌入无效",
    below_floor: "未达相关性阈值", bm25_only: "仅关键词检索", canceled: "检索取消", not_requested: "未发起检索",
  },
  first_answers: { not_called: "未调用模型", ok: "通过", rejected: "被拒绝", transport_error: "传输失败" },
  repair_results: { not_attempted: "未尝试自愈", recovered: "自愈成功", failed: "自愈失败" },
  decision_routes: { query: "结构化查询", template_a: "路线 A · 模板", model_b: "路线 B · 模型", reject: "拒绝", rule_fallback: "规则兜底" },
  delivery_routes: { query: "查询结果", template_a: "模板回答", model_b: "模型回答", safe_fallback: "安全兜底", reject: "拒绝", interrupted: "中断" },
  templates: { platform_unknown: "系统平台未上报", online_zero: "在线数量为零", list_truncated: "设备列表截断" },
  guard_codes: {
    number_mismatch: "数字不一致", entity_not_allowed: "实体越界", intent_out_of_bounds: "意图越界", format_invalid: "格式无效",
    invalid_envelope: "响应结构无效", template_inapplicable: "模板条件不满足", source_lost: "事实来源失效",
  },
  feedback: { helpful: "有帮助", not_helpful: "没解决" },
};

const legacyCoverage = {
  platform_unknown: "covered", online_zero: "covered", list_truncated: "covered",
  platform_meaning: "candidate", status_meaning: "candidate",
  historical_trend: "excluded", monitoring_operation: "excluded",
  collection_scope: "review_scope", scope_exclusion: "review_scope",
};
const phraseTopics = new Map([[1, phraseVocabulary.v1], [2, { ...phraseVocabulary.v1, ...phraseVocabulary.v2_additions }]]);
const legacyPhrases = new Map();
for (const [baseKey, phrase] of Object.entries(phraseVocabulary.v1)) {
  for (const [suffix, prefix] of Object.entries(phraseVocabulary.prefixes)) {
    legacyPhrases.set(prefix + phrase, {
      key: suffix ? baseKey + ":" + suffix : baseKey,
      coverage: suffix && legacyCoverage[baseKey] !== "excluded" ? "review_scope" : legacyCoverage[baseKey],
    });
  }
}
const coverageStates = new Set(["covered", "candidate", "review_scope", "excluded", "ignored"]);
const phraseSignals = new Set(["safe_fallback_high", "not_helpful_high", "b_delivery_high"]);
export const previousCardLabels = { summary: "汇总后", list: "列表后", none: "无前序卡片" };

export class JarvisStatsError extends Error {
  constructor(state, serverTime = null) {
    super(state);
    this.state = state;
    this.serverTime = serverTime;
  }
}

const record = value => value !== null && typeof value === "object" && !Array.isArray(value);
const isCount = value => Number.isSafeInteger(value) && value >= 0 && value <= maxCount;
const validWindow = kind => kind === "day" || kind === "week";
const utcDay = epoch => Math.floor(epoch / day) * day;
const utcMonday = epoch => epoch - ((new Date(epoch).getUTCDay() + 6) % 7) * day;

export function statsWindows(kind, now = Date.now()) {
  if (!validWindow(kind) || !Number.isFinite(now)) return [];
  const today = utcDay(now);
  const nextEdge = kind === "day" ? today : utcMonday(today);
  const duration = kind === "day" ? day : 7 * day;
  const windows = [];
  for (let end = nextEdge; end - duration >= today - lookbackDays * day; end -= duration) {
    windows.push({ offset: windows.length, start: end - duration, end });
  }
  return windows;
}

function windowInstant(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T00:00:00(?:\.0{1,9})?Z$/.test(value)) return null;
  const instant = Date.parse(value);
  return Number.isFinite(instant) && new Date(instant).toISOString().slice(0, 10) === value.slice(0, 10) ? instant : null;
}

function projectCount(value, strict) {
  if (!isCount(value)) return null;
  return !strict || value >= 5 ? value : null;
}

function projectRate(value, strict) {
  if (!record(value)) return null;
  const { numerator, denominator } = value;
  if (!isCount(numerator) || !isCount(denominator) || denominator === 0 || numerator > denominator) return null;
  const remainder = denominator - numerator;
  if (strict && (denominator < 5 || numerator > 0 && numerator < 5 || remainder > 0 && remainder < 5)) return null;
  return { numerator, denominator };
}

function projectDimension(field, values, strict) {
  if (!record(values)) return [];
  return Object.entries(labels[field]).flatMap(([code, label]) => {
    const count = projectCount(Object.hasOwn(values, code) ? values[code] : null, strict);
    return count === null ? [] : [{ code, label, count }];
  }).sort((left, right) => right.count - left.count || left.code.localeCompare(right.code));
}

function canonicalPhrase(version, key) {
  const topics = phraseTopics.get(version);
  if (!topics || typeof key !== "string" || key.length > 80) return null;
  const colon = key.indexOf(":");
  const topic = colon < 0 ? key : key.slice(0, colon);
  const suffix = colon < 0 ? "" : key.slice(colon + 1);
  if (colon >= 0 && !suffix || !Object.hasOwn(topics, topic) || !Object.hasOwn(phraseVocabulary.prefixes, suffix)) return null;
  return phraseVocabulary.prefixes[suffix] + topics[topic];
}

const phraseIdentity = (version, key) => version + "/" + key;

function projectCoverage(value) {
  const entries = new Map();
  if (!record(value) || value.schema !== 1 || !Number.isSafeInteger(value.catalog_revision) || value.catalog_revision < 1 ||
      !Array.isArray(value.entries) || value.entries.length > 20) return { revision: null, entries };
  for (const entry of value.entries) {
    if (!record(entry) || !canonicalPhrase(entry.phrase_version, entry.phrase_key)) continue;
    const id = phraseIdentity(entry.phrase_version, entry.phrase_key);
    entries.set(id, entries.has(id) || !coverageStates.has(entry.state) ? "unknown" : entry.state);
  }
  return { revision: value.catalog_revision, entries };
}

function projectContextCounts(value, total, strict) {
  if (!record(value) || total === null) return null;
  const entries = Object.entries(value);
  if (entries.length === 0 || entries.some(([key, count]) =>
    !Object.hasOwn(previousCardLabels, key) || !isCount(count) || strict && count < strictPhraseMinimum)) return null;
  const published = entries.reduce((sum, [, count]) => sum + count, 0);
  const remainder = total - published;
  if (remainder < 0 || strict && remainder > 0 && remainder < strictPhraseMinimum) return null;
  return Object.fromEntries(entries);
}

function projectWindowContexts(value, total, phrases, strict) {
  const counts = projectContextCounts(value, total, strict);
  if (!strict || !counts) return counts;
  for (const kind of Object.keys(previousCardLabels)) {
    const published = phrases.reduce((sum, row) => sum + (row.previousCardContext?.[kind] ?? 0), 0);
    const remainder = (counts[kind] ?? 0) - published;
    if (remainder < 0 || remainder > 0 && remainder < strictPhraseMinimum) return null;
  }
  return counts;
}

function projectUnclassified(value, total, phrases, strict) {
  const count = projectCount(value, strict);
  if (count === null || total === null || strict && count < strictPhraseMinimum) return null;
  const remainder = total - count - phrases.reduce((sum, row) => sum + row.count, 0);
  if (remainder < 0 || strict && remainder > 0 && remainder < 5) return null;
  return count;
}

function projectPhrases(values, coverage, strict) {
  if (!Array.isArray(values)) return [];
  const rows = [];
  const seen = new Set();
  for (const entry of values.slice(0, 20)) {
    if (!record(entry)) continue;
    const { phrase, count } = entry;
    const legacy = !Object.hasOwn(entry, "phrase_key") && !Object.hasOwn(entry, "phrase_version") ? legacyPhrases.get(phrase) : null;
    const key = legacy?.key ?? entry.phrase_key;
    const version = legacy ? 1 : entry.phrase_version;
    const fixedPhrase = canonicalPhrase(version, key);
    if (fixedPhrase === null || fixedPhrase !== phrase || !isCount(count) || count < (strict ? strictPhraseMinimum : 1)) continue;
    const id = phraseIdentity(version, key);
    if (seen.has(id)) continue;
    seen.add(id);
    rows.push({ key, version, phrase: fixedPhrase, count,
      coverage: coverage.entries.get(id) ?? (coverage.revision === null ? legacy?.coverage : null) ?? "unknown",
      previousCardContext: projectContextCounts(entry.previous_card_context, count, strict),
      signal: !strict && count >= 3 && phraseSignals.has(entry.signal) ? entry.signal : null,
    });
  }
  return rows;
}

export function projectJarvisStats(payload, kind) {
  if (!record(payload) || !validWindow(kind) || payload.window !== kind ||
      !["standard", "strict"].includes(payload.privacy_mode)) throw new JarvisStatsError("unavailable");
  const start = windowInstant(payload.start);
  const end = windowInstant(payload.end);
  if (start === null || end === null || end - start !== (kind === "day" ? day : 7 * day) ||
      kind === "week" && utcMonday(start) !== start) throw new JarvisStatsError("unavailable");

  const strict = payload.privacy_mode === "strict";
  const counts = Object.fromEntries(countKeys.map(key => [key, projectCount(payload[key], strict)]));
  if (!strict && counts.total === null) throw new JarvisStatsError("unavailable");
  const coverage = projectCoverage(payload.coverage);
  const phrases = projectPhrases(payload.phrase_buckets, coverage, strict);
  return {
    kind, start, end, strict, counts,
    rates: Object.fromEntries(rateKeys.map(key => [key, projectRate(payload[key], strict)])),
    dimensions: Object.fromEntries(Object.keys(labels).map(key => [key, projectDimension(key, payload[key], strict)])),
    coverageRevision: coverage.revision,
    unclassified: projectUnclassified(payload.unclassified, counts.total, phrases, strict),
    previousCardContext: projectWindowContexts(payload.previous_card_context, counts.total, phrases, strict),
    phrases,
  };
}

export function candidatePacket(report) {
  return {
    schema: "jarvis.stats.candidates.v1",
    window: report.kind,
    start: new Date(report.start).toISOString(),
    end: new Date(report.end).toISOString(),
    candidates: report.phrases.filter(row => row.coverage === "candidate").map(row => ({
      phrase_key: row.key, phrase_version: row.version, count: row.count,
      ...(row.previousCardContext ? { previous_card_context: row.previousCardContext } : {}),
    })),
  };
}

async function readJSON(response) {
  const reader = response.body?.getReader();
  if (!reader) return null;
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytes = 0;
  let input = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > maxResponseBytes) return null;
      input += decoder.decode(value, { stream: true });
    }
    return JSON.parse(input + decoder.decode());
  } catch {
    return null;
  } finally {
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export async function readJarvisStats(kind, offset, signal, fetchImpl = globalThis.fetch) {
  if (!validWindow(kind) || !Number.isInteger(offset) || offset < 0 || offset >= lookbackDays) {
    throw new JarvisStatsError("invalid-window");
  }
  const query = new URLSearchParams({ window: kind, offset });
  let response;
  try {
    response = await fetchImpl(jarvisStatsPath + "?" + query, {
      method: "GET", mode: "same-origin", credentials: "same-origin", cache: "no-store", redirect: "error", signal,
    });
  } catch (failure) {
    if (signal?.aborted || failure?.name === "AbortError") throw failure;
    throw new JarvisStatsError("network");
  }
  const date = Date.parse(response.headers.get("Date") ?? "");
  const serverTime = Number.isFinite(date) ? date : null;
  if (response.status === 401) throw new JarvisStatsError("unauthenticated");
  if (response.status === 403) throw new JarvisStatsError("forbidden");
  if (response.status === 400) throw new JarvisStatsError("invalid-window", serverTime);
  if (response.status === 503) {
    const error = await readJSON(response);
    const state = error?.error === "UNAVAILABLE" && error?.reason === "stats_budget" ? "budget" : "unavailable";
    throw new JarvisStatsError(state, serverTime);
  }
  if (response.status !== 200) throw new JarvisStatsError("unavailable", serverTime);
  return { report: projectJarvisStats(await readJSON(response), kind), serverTime };
}
