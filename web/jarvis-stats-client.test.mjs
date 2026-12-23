import assert from "node:assert/strict";
import test from "node:test";
import { candidatePacket, jarvisStatsPath, projectJarvisStats, readJarvisStats, statsWindows } from "./jarvis-stats-client.mjs";

const day = 86_400_000;
const start = "2026-12-10T00:00:00Z";
const end = "2026-12-11T00:00:00Z";
const candidate = "怎样理解系统平台口径";
const report = {
  window: "day", start, end,
  privacy_mode: "standard",
  total: 4, b_delivered: 0, b_safe_fallback: 1, zero_model_fallback: 4,
  template_hit: { numerator: 0, denominator: 5 },
  b_share: { numerator: 4, denominator: 5 },
  guard_rate: { numerator: 0, denominator: 0 },
  feedback_rate: { numerator: 1, denominator: 4 },
  decision_routes: { model_b: 1, query: 4, template_a: 0, "raw-device": 80 },
  feedback: { helpful: 1 },
  phrase_buckets: [
    { phrase: "为什么在线为 <NUMBER>", count: 14 },
    { phrase: candidate, count: 1 },
    { phrase: "<DEVICE> " + candidate, count: 1 },
    { phrase: "能否诊断或处置故障", count: 1 },
    { phrase: "actual account or device", count: 80 },
  ],
};

test("daily and weekly choices use only complete UTC windows inside 30 days", () => {
  const monday = Date.parse("2027-01-04T02:01:00Z");
  const today = Date.parse("2027-01-04T00:00:00Z");
  const days = statsWindows("day", monday);
  assert.equal(days.length, 30);
  assert.deepEqual(days[0], { offset: 0, start: today - day, end: today });
  assert.deepEqual(days.at(-1), { offset: 29, start: today - 30 * day, end: today - 29 * day });
  const weeks = statsWindows("week", monday);
  assert.equal(weeks.length, 4);
  assert.equal(new Date(weeks[0].start).toISOString(), "2026-12-28T00:00:00.000Z");
  assert.deepEqual([0, 1, 2, 3, 4, 5, 6].map(delta => statsWindows("week", monday + delta * day).length),
    [4, 4, 4, 3, 3, 3, 3]);
  assert.deepEqual(statsWindows("rolling", monday), []);
});

test("standard preserves the explicit zero and low counts while an undefined denominator remains absent", () => {
  const output = projectJarvisStats(report, "day");
  assert.deepEqual(output.counts, { total: 4, b_delivered: 0, b_safe_fallback: 1, zero_model_fallback: 4 });
  assert.deepEqual(output.rates, {
    template_hit: { numerator: 0, denominator: 5 },
    b_share: { numerator: 4, denominator: 5 },
    guard_rate: null,
    feedback_rate: { numerator: 1, denominator: 4 },
  });
  assert.deepEqual(output.dimensions.decision_routes.map(({ code, count }) => [code, count]),
    [["query", 4], ["model_b", 1], ["template_a", 0]]);
  assert.deepEqual(output.dimensions.feedback.map(({ code, count }) => [code, count]), [["helpful", 1]]);
  assert.deepEqual(projectJarvisStats({ ...report, total: 0 }, "day").counts.total, 0);
});

test("strict does not emit suppressed counts or a suppressed rate complement", () => {
  const output = projectJarvisStats({ ...report, privacy_mode: "strict", total: null }, "day");
  assert.deepEqual(output.counts, { total: null, b_delivered: null, b_safe_fallback: null, zero_model_fallback: null });
  assert.deepEqual(output.rates.template_hit, { numerator: 0, denominator: 5 });
  assert.equal(output.rates.b_share, null);
  assert.equal(output.rates.feedback_rate, null);
  assert.deepEqual(output.dimensions.decision_routes, []);
  assert.deepEqual(output.dimensions.feedback, []);
  assert.deepEqual(output.phrases.map(row => row.count), [14]);
  assert.equal(projectJarvisStats({ ...report, privacy_mode: "strict", total: 5 }, "day").counts.total, 5);
});

test("export contains only allowed v1 uncovered candidate keys and published counts", () => {
  const output = projectJarvisStats(report, "day");
  assert.deepEqual(output.phrases.map(({ key, coverage }) => [key, coverage]), [
    ["online_zero", "covered"], ["platform_meaning", "candidate"], ["platform_meaning:device", "review_scope"],
    ["monitoring_operation", "excluded"],
  ]);
  assert.deepEqual(candidatePacket(output), {
    schema: "jarvis.stats.candidates.v1",
    window: "day",
    start: "2026-12-10T00:00:00.000Z",
    end: "2026-12-11T00:00:00.000Z",
    candidates: [{ phrase_key: "platform_meaning", phrase_version: 1, count: 1 }],
  });
  assert.deepEqual(candidatePacket(projectJarvisStats({ ...report, privacy_mode: "strict" }, "day")).candidates, []);
});

const heartbeat = {
  phrase_key: "heartbeat_policy", phrase_version: 2, phrase: "怎样理解心跳超时口径", count: 12,
  previous_card_context: { summary: 10, list: 2 }, signal: "safe_fallback_high",
};
const heartbeatCoverage = { phrase_key: "heartbeat_policy", phrase_version: 2, state: "candidate" };

function slice2Report(overrides = {}) {
  return {
    ...report, total: 24, unclassified: 6, previous_card_context: { summary: 12, none: 9 },
    phrase_buckets: [heartbeat, { phrase: candidate, count: 1 }],
    coverage: { schema: 1, catalog_revision: 2, entries: [heartbeatCoverage] },
    ...overrides,
  };
}

test("mixed versions use exact compiled vocabulary and only current coverage marks candidates", () => {
  const output = projectJarvisStats(slice2Report(), "day");
  assert.equal(output.coverageRevision, 2);
  assert.equal(output.unclassified, 6);
  assert.deepEqual(output.previousCardContext, { summary: 12, none: 9 });
  assert.deepEqual(output.phrases.map(({ key, version, coverage, signal }) => [key, version, coverage, signal]), [
    ["heartbeat_policy", 2, "candidate", "safe_fallback_high"],
    ["platform_meaning", 1, "unknown", null],
  ]);
  assert.deepEqual(candidatePacket(output).candidates, [{
    phrase_key: "heartbeat_policy", phrase_version: 2, count: 12, previous_card_context: { summary: 10, list: 2 },
  }]);
  const bothVersions = projectJarvisStats(slice2Report({
    phrase_buckets: [1, 2].map(phrase_version => ({ phrase: candidate, phrase_key: "platform_meaning", phrase_version, count: 1 })),
  }), "day");
  assert.deepEqual(bothVersions.phrases.map(row => row.version), [1, 2]);
});

test("strict discards coarse signals and protects suppressed unclassified counts and context complements", () => {
  const output = projectJarvisStats(slice2Report({ privacy_mode: "strict", unclassified: 4,
    phrase_buckets: [heartbeat, { ...heartbeat, count: 10, previous_card_context: { summary: 10 },
      phrase_version: 1, phrase_key: "platform_meaning", phrase: candidate }],
  }), "day");
  assert.equal(output.unclassified, null);
  assert.equal(output.previousCardContext, null); // Only three rows outside the reported cells.
  assert.equal(output.phrases[0].signal, null);
  assert.equal(output.phrases[0].previousCardContext, null);
  assert.equal(output.phrases[1].signal, null);
  assert.deepEqual(output.phrases[1].previousCardContext, { summary: 10 });
  assert.deepEqual(candidatePacket(output).candidates, [{ phrase_key: "heartbeat_policy", phrase_version: 2, count: 12 }]);
  const reportable = projectJarvisStats(slice2Report({ privacy_mode: "strict", unclassified: 10, total: 32,
    previous_card_context: { summary: 12, list: 10 },
  }), "day");
  assert.equal(reportable.unclassified, 10);
  assert.deepEqual(reportable.previousCardContext, { summary: 12, list: 10 });
  const crosscut = projectJarvisStats(slice2Report({ privacy_mode: "strict", unclassified: 10, total: 25,
    previous_card_context: { summary: 15, list: 10 },
    phrase_buckets: [{ ...heartbeat, previous_card_context: { summary: 12 } }],
  }), "day");
  assert.equal(crosscut.unclassified, null); // Three other rounds after the published bucket.
  assert.equal(crosscut.previousCardContext, null); // Three other summaries after the published bucket's breakdown.
});

test("untrusted display strings, keys, coverage states, signals and context details do not survive projection", () => {
  const canary = "private-serial-1228";
  const output = projectJarvisStats(slice2Report({ unclassified: 25,
    previous_card_context: { summary: 2, [canary]: 1 },
    phrase_buckets: [
      { ...heartbeat, phrase: canary },
      { ...heartbeat, phrase_key: canary },
      { ...heartbeat, signal: canary, previous_card_context: { summary: 13 }, [canary]: canary },
      { phrase_key: "status_meaning", phrase_version: 2, phrase: "怎样理解设备在线状态", count: 2, signal: "not_helpful_high" },
      { phrase_key: "platform_meaning:", phrase_version: 2, phrase: candidate, count: 1 },
      { phrase_key: "platform_meaning", phrase: candidate, count: 1 },
    ],
    coverage: { schema: 1, catalog_revision: 2, entries: [heartbeatCoverage, { ...heartbeatCoverage, state: canary }] },
  }), "day");
  assert.equal(output.unclassified, null);
  assert.equal(output.previousCardContext, null);
  assert.deepEqual(output.phrases.map(row => [row.key, row.coverage, row.signal, row.previousCardContext]), [
    ["heartbeat_policy", "unknown", null, null], ["status_meaning", "unknown", null, null],
  ]);
  assert.deepEqual(candidatePacket(output).candidates, []);
  assert.doesNotMatch(JSON.stringify(output), new RegExp(canary));
});

test("incompatible privacy mode and invalid window shape fail closed", () => {
  for (const payload of [
    { ...report, privacy_mode: undefined },
    { ...report, privacy_mode: "future" },
    { ...report, total: null },
    { ...report, start: "2026-02-29T00:00:00Z", end: "2026-03-02T00:00:00Z" },
    { ...report, start: "2026-12-10T08:00:00+08:00" },
  ]) assert.throws(() => projectJarvisStats(payload, "day"), { state: "unavailable" });
  const week = { ...report, window: "week", start: "2026-11-30T00:00:00Z", end: "2026-12-07T00:00:00Z" };
  assert.equal(projectJarvisStats(week, "week").end, Date.parse(week.end));
  assert.throws(() => projectJarvisStats({ ...week, start: "2026-12-01T00:00:00Z", end: "2026-12-08T00:00:00Z" }, "week"), {
    state: "unavailable",
  });
});

test("stats GET is fixed, same origin, cookie authenticated, non-redirecting and abortable", async () => {
  const signal = new AbortController().signal;
  const serverDate = "Fri, 11 Dec 2026 00:01:00 GMT";
  const output = await readJarvisStats("day", 2, signal, async (url, request) => {
    assert.equal(url, jarvisStatsPath + "?window=day&offset=2");
    assert.deepEqual(request, {
      method: "GET", mode: "same-origin", credentials: "same-origin", cache: "no-store", redirect: "error", signal,
    });
    return Response.json(report, { headers: { Date: serverDate } });
  });
  assert.equal(output.serverTime, Date.parse(serverDate));
  assert.equal(output.report.counts.total, 4);

  const controller = new AbortController();
  controller.abort();
  const abort = new DOMException("aborted", "AbortError");
  await assert.rejects(readJarvisStats("day", 0, controller.signal, async () => { throw abort; }), failure => failure === abort);
  for (const args of [["rolling", 0], ["day", 30], ["week", -1], ["day", 1.1]]) {
    await assert.rejects(readJarvisStats(...args, signal, () => assert.fail("invalid input called fetch")), { state: "invalid-window" });
  }
});

test("only the dedicated 503 reason is a budget failure and other errors expose no response text", async () => {
  for (const [status, data, state] of [
    [503, { error: "UNAVAILABLE", reason: "stats_budget" }, "budget"],
    [503, { error: "UNAVAILABLE" }, "unavailable"],
    [503, { reason: "stats_budget" }, "unavailable"],
    [403, { error: "SENSITIVE" }, "forbidden"],
    [401, { error: "SENSITIVE" }, "unauthenticated"],
    [400, { error: "SENSITIVE" }, "invalid-window"],
    [500, { error: "SENSITIVE" }, "unavailable"],
  ]) await assert.rejects(readJarvisStats("day", 0, undefined, async () => Response.json(data, { status })), {
    state, message: state,
  });
  await assert.rejects(readJarvisStats("day", 0, undefined, async () => { throw new Error("private address"); }), {
    state: "network", message: "network",
  });
  await assert.rejects(readJarvisStats("day", 0, undefined, async () => new Response("x".repeat(64 * 1024 + 1))), {
    state: "unavailable",
  });
});
