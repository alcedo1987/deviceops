import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const origin = process.env.UI_FIXTURE_ORIGIN;
assert.match(origin, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
const previewPath = "/dashboard/recovery-preview";
const statsView = previewPath + "?view=agent-stats";
const statsAPI = "/api/v1/ops/jarvis/agent/stats";
const whoamiAPI = "/api/v1/ops/auth/whoami";
const statsGrant = "agent.stats.read";
const reference = new Date("2026-12-11T06:00:00Z");
const dayMS = 24 * 60 * 60 * 1000;
const reportStart = { day: Date.UTC(2026, 11, 10), week: Date.UTC(2026, 10, 30) };
const permitPaths = new Set([previewPath, previewPath + "/app.js", previewPath + "/app.css",
  "/favicon.ico", "/favicon.svg", "/apple-touch-icon.png"]);
const heartbeat = { phrase: "怎样理解心跳超时口径", phrase_key: "heartbeat_policy", phrase_version: 2 };
const coverage = { schema: 1, catalog_revision: 2, entries: [
  { phrase_key: "heartbeat_policy", phrase_version: 2, state: "candidate" },
  { phrase_key: "platform_unknown", phrase_version: 1, state: "covered", template_id: "platform_unknown" },
] };

function statsSpec(window, offset, mode) {
  const duration = (window === "week" ? 7 : 1) * dayMS;
  const start = reportStart[window] - offset * duration;
  const span = { window, start: new Date(start).toISOString(), end: new Date(start + duration).toISOString() };
  if (mode === "strict") {
    return { ...span, privacy_mode: "strict", total: null };
  }
  if (mode === "strict-published") {
    return { ...span, privacy_mode: "strict", total: 20, unclassified: 10, previous_card_context: { summary: 10, none: 10 },
      coverage, phrase_buckets: [{ ...heartbeat, count: 10, previous_card_context: { summary: 10 }, signal: "not_helpful_high" }] };
  }
  const base = { ...span, privacy_mode: "standard" };
  if (mode === "empty") {
    return { ...base, total: 0, b_delivered: 0, b_safe_fallback: 0, zero_model_fallback: 0,
      feedback: { helpful: 0, not_helpful: 0 } };
  }
  const total = window === "week" ? 32 : 4;
  return {
    ...base,
    total,
    template_hit: { numerator: 0, denominator: total },
    b_share: { numerator: total, denominator: total },
    b_delivered: 1,
    b_safe_fallback: total - 1,
    zero_model_fallback: 0,
    guard_rate: { numerator: 1, denominator: total },
    feedback_rate: { numerator: 2, denominator: total },
    feedback: { helpful: 2, not_helpful: 0 },
    preflight: { pass: total },
    context_bindings: { collection_explain: total },
    context_blocks: { none: total },
    retrieval: { not_requested: total },
    first_answers: { ok: total },
    repair_results: { not_attempted: total },
    decision_routes: { model_b: total },
    delivery_routes: { model_b: 1, safe_fallback: total - 1 },
    guard_codes: { number_mismatch: 1 },
    unclassified: window === "week" ? 4 : 0,
    previous_card_context: { summary: 2, list: 1, none: 1 },
    coverage,
    phrase_buckets: [
      { ...heartbeat, count: 3, previous_card_context: { summary: 2, list: 1 }, signal: "safe_fallback_high" },
      { phrase: "为什么没有系统平台", phrase_key: "platform_unknown", phrase_version: 1, count: 1 },
    ],
  };
}

function identity(revoked) {
  const actions = revoked ? ["account.session.read"] : ["account.session.read", statsGrant];
  return {
    user_id: "stats-browser-reviewer",
    username: "stats-browser-reviewer",
    authz_version: revoked ? "2" : "1",
    capabilities_sha256: (revoked ? "2" : "1").repeat(64),
    emergency_read_only: false,
    actions,
    scopes: Object.fromEntries(actions.map(action => [action, { global: true, nodes: [] }])),
  };
}

const send = (route, data, status = 200) => route.fulfill({
  status,
  json: data,
  headers: { "Cache-Control": "no-store", Date: reference.toUTCString() },
});

const statsStatus = status => '[data-stats-status="' + status + '"]';
const metricSelector = name => '[data-stats-metric="' + name + '"]';
const statsNav = 'a[href="' + statsView + '"]';
const chart = "[data-stats-diagnostic]";
const exportButton = "[data-stats-export]";
const exportDialog = "[data-stats-export-dialog]";

async function checkViewport(page, viewport) {
  assert.deepEqual(await page.evaluate(() => ({
    viewport: innerWidth,
    content: document.documentElement.scrollWidth,
  })), { viewport: viewport.width, content: viewport.width });
}

async function runViewport(browser, viewport) {
  const context = await browser.newContext({ viewport, serviceWorkers: "block", timezoneId: "Asia/Shanghai" });
  try {
    const denied = [];
    const assets = new Set();
    const requests = [];
    const errors = [];
    const expectedHTTP = new Set();
    let expectedNativeDiagnostics = 0;
    let mode = "standard";
    let revoked = false;
    let identityReads = 0;
    let delayedDay;
    let releaseDay;

    await context.route("**/*", async route => {
      const req = route.request();
      const url = new URL(req.url());
      if (url.origin !== origin || req.method() !== "GET") {
        denied.push(req.method() + " " + url.origin + url.pathname);
        return route.abort("blockedbyclient");
      }
      if (permitPaths.has(url.pathname)) {
        assets.add(url.pathname);
        return route.continue();
      }
      if (url.pathname === whoamiAPI && !url.search) {
        identityReads++;
        return send(route, identity(revoked));
      }
      if (url.pathname === statsAPI) {
        const window = url.searchParams.get("window");
        const rawOffset = url.searchParams.get("offset");
        const offset = Number(rawOffset);
        if (!Object.hasOwn(reportStart, window) || !/^(0|[1-9][0-9]?)$/.test(rawOffset ?? "") ||
            [...url.searchParams.keys()].sort().join(",") !== "offset,window" ||
            offset > (window === "week" ? 2 : 29) || req.headers()["authorization"]) {
          denied.push(req.method() + " " + url.pathname + " [request shape]");
          return route.abort("blockedbyclient");
        }
        requests.push([window, offset]);
        if (mode === "budget") {
          expectedHTTP.add(503);
          return send(route, { error: "UNAVAILABLE", reason: "stats_budget", message: "Synthetic budget limit" }, 503);
        }
        if (mode === "forbidden") {
          expectedHTTP.add(403);
          revoked = true;
          return send(route, { error: "FORBIDDEN", message: "Synthetic revoked grant" }, 403);
        }
        if (mode === "delay" && window === "day") {
          await delayedDay;
          // A canceled request can no longer be fulfilled by the fixture.
          await send(route, statsSpec(window, offset, "standard")).catch(() => {});
          return;
        }
        return send(route, statsSpec(window, offset, mode));
      }
      denied.push(req.method() + " " + url.pathname);
      return route.abort("blockedbyclient");
    });

    const page = await context.newPage();
    page.setDefaultTimeout(8000);
    await page.clock.setFixedTime(reference);
    await page.addInitScript(() => {
      window.statsFixtureCSP = [];
      addEventListener("securitypolicyviolation", event => {
        window.statsFixtureCSP.push(event.violatedDirective);
      });
      const resolve = Intl.DateTimeFormat.prototype.resolvedOptions;
      Intl.DateTimeFormat.prototype.resolvedOptions = function() {
        const options = resolve.call(this);
        return window.statsFixtureInvalidLocalZone ? { ...options, timeZone: "Invalid/Time_Zone" } : options;
      };
    });
    page.on("pageerror", error => errors.push(error.message));
    const cdp = await context.newCDPSession(page);
    await cdp.send("Log.enable");
    await cdp.send("Runtime.enable");
    cdp.on("Runtime.consoleAPICalled", event => {
      if (event.type === "error" || event.type === "assert") {
        errors.push(event.args.map(arg => arg.value ?? arg.description).join(" "));
      }
    });
    cdp.on("Log.entryAdded", ({ entry }) => {
      if (entry.level !== "error") return;
      // Chrome reports deliberately tested HTTP error statuses as network log
      // entries independently of the application's console and CSP events.
      const status = Number(entry.text.match(/status of ([0-9]{3})\b/)?.[1]);
      if (entry.source === "network" && entry.url?.startsWith(origin + statsAPI + "?") && expectedHTTP.delete(status)) {
        expectedNativeDiagnostics++;
        return;
      }
      errors.push(entry.text);
    });

    const shellResponse = await page.goto(origin + statsView);
    assert.equal(shellResponse.status(), 200);
    assert.match(shellResponse.headers()["content-security-policy"], /default-src 'none'/);
    await page.locator(statsStatus("success")).waitFor();
    assert.equal(await page.locator('a[href="' + previewPath + '?view=agent"]').count(), 0);
    assert.equal(await page.locator(statsNav).count(), 1);
    assert.equal(await page.locator(statsNav + " svg.lucide-activity").count(), 1);
    assert.equal(await page.locator("[data-stats-offset] option").count(), 30);
    const readMetric = name => page.locator(metricSelector(name)).innerText();
    assert.match(await readMetric("total"), /^4$/);
    assert.match(await readMetric("b_delivered"), /^1$/);
    assert.match(await readMetric("b_safe_fallback"), /^3$/);
    assert.match(await readMetric("zero_model_fallback"), /^0$/);
    assert.equal(await readMetric("helpful"), "2");
    assert.equal(await readMetric("not_helpful"), "0");
    assert.match(await readMetric("template_hit"), /^0(?:\.0)?%$/);
    assert.equal(await page.locator(chart).count(), 4);
    assert.ok(await page.locator(chart + " svg").count() > 0);
    const initialText = await page.locator("[data-agent-stats]").innerText();
    assert.match(initialText, /UTC/);
    assert.match(initialText, /00:00:00/);
    assert.match(initialText, /Asia\/Shanghai/);
    assert.match(initialText, /08:00:00/);
    assert.match(initialText, /30\s*(秒|s)/);
    assert.equal(await page.locator(statsStatus("success")).getAttribute("aria-live"), "polite");
    assert.equal(await page.locator("[data-stats-phrase]").count(), 2);
    assert.equal(await page.locator("[data-stats-unclassified]").innerText(), "0");
    assert.match(await page.locator('[data-stats-context-summary] [data-card-context="none"]').innerText(), /无前序卡片 1/);
    const candidateRow = page.locator("[data-stats-phrase]").filter({ hasText: heartbeat.phrase });
    assert.match(await candidateRow.locator('[data-card-context="summary"]').innerText(), /汇总后 2/);
    assert.equal(await candidateRow.locator('[data-stats-signal="safe_fallback_high"]').innerText(), "安全降级偏高");
    await checkViewport(page, viewport);

    await page.locator(exportButton).focus();
    await page.keyboard.press("Enter");
    const dialog = page.getByRole("dialog", { name: "脱敏候选 JSON 预览", exact: true });
    await dialog.waitFor();
    assert.equal(await dialog.evaluate(element => element.matches(":modal") && element.contains(document.activeElement)), true);
    const exported = JSON.parse(await page.locator("[data-stats-export-json]").inputValue());
    assert.deepEqual(exported, {
      schema: "jarvis.stats.candidates.v1",
      window: "day",
      start: "2026-12-10T00:00:00.000Z",
      end: "2026-12-11T00:00:00.000Z",
      candidates: [{ phrase_key: "heartbeat_policy", phrase_version: 2, count: 3, previous_card_context: { summary: 2, list: 1 } }],
    });
    await checkViewport(page, viewport);
    await page.keyboard.press("Escape");
    await dialog.waitFor({ state: "hidden" });
    await page.waitForFunction(selector => document.activeElement?.matches(selector), exportButton);

    mode = "delay";
    await page.evaluate(() => { window.statsFixtureInvalidLocalZone = true; });
    delayedDay = new Promise(resolve => { releaseDay = resolve; });
    const waitingDay = page.waitForRequest(req => req.url().startsWith(origin + statsAPI + "?") &&
      new URL(req.url()).searchParams.get("window") === "day");
    await page.locator("[data-stats-refresh]").click();
    await waitingDay;
    assert.equal(await page.locator("[data-stats-refresh]").isDisabled(), true);
    await page.locator('[data-stats-window="week"]').click();
    await page.locator(statsStatus("success")).waitFor();
    assert.equal(await page.locator("[data-stats-offset] option").count(), 3);
    assert.equal(await readMetric("total"), "32");
    assert.equal(await page.locator("[data-stats-unclassified]").innerText(), "4");
    assert.match(await page.locator(".agent-stats-times").innerText(), /本地 · UTC\s+.*00:00:00/s);
    assert.doesNotMatch(await page.locator(".agent-stats-times").innerText(), /Invalid\/Time_Zone/);
    await page.evaluate(() => { window.statsFixtureInvalidLocalZone = false; });
    releaseDay();
    await page.locator("[data-stats-offset]").selectOption("2");
    await page.locator(statsStatus("success")).waitFor();
    assert.equal(await readMetric("total"), "32");
    assert.equal(new URL(page.url()).search, "?view=agent-stats");
    await checkViewport(page, viewport);

    mode = "empty";
    await page.locator('[data-stats-window="day"]').click();
    await page.locator(statsStatus("empty")).waitFor();
    assert.equal(await readMetric("total"), "0");
    assert.equal(await readMetric("helpful"), "0");

    mode = "strict";
    await page.locator("[data-stats-refresh]").click();
    await page.locator(statsStatus("withheld")).waitFor();
    assert.match(await page.locator(statsStatus("withheld")).innerText(), /空窗.*小样本.*无法区分/);
    assert.doesNotMatch(await readMetric("total"), /\b0\b/);
    assert.equal(await page.locator("[data-stats-phrase]").count(), 0);
    assert.equal(await page.locator(exportButton).isDisabled(), true);
    await checkViewport(page, viewport);

    mode = "strict-published";
    await page.locator("[data-stats-refresh]").click();
    await page.locator(statsStatus("success")).waitFor();
    assert.equal(await page.locator("[data-stats-unclassified]").innerText(), "10");
    assert.equal(await candidateRow.locator('[data-stats-signal="unknown"]').innerText(), "原因未判");
    assert.equal(await page.locator('[data-stats-signal="not_helpful_high"]').count(), 0);
    await page.locator(exportButton).click();
    await dialog.waitFor();
    assert.deepEqual(JSON.parse(await page.locator("[data-stats-export-json]").inputValue()).candidates,
      [{ phrase_key: "heartbeat_policy", phrase_version: 2, count: 10, previous_card_context: { summary: 10 } }]);
    await page.keyboard.press("Escape");
    await dialog.waitFor({ state: "hidden" });
    await checkViewport(page, viewport);

    mode = "budget";
    await page.locator("[data-stats-refresh]").click();
    await page.locator(statsStatus("budget")).waitFor();
    assert.equal(await page.locator("[data-stats-metric]").count(), 0);
    await checkViewport(page, viewport);

    mode = "standard";
    await page.locator("[data-stats-refresh]").click();
    await page.locator(statsStatus("success")).waitFor();
    assert.equal(await readMetric("total"), "4");
    const readsBeforeRevocation = identityReads;
    mode = "forbidden";
    await page.locator("[data-stats-refresh]").click();
    await page.getByRole("heading", { name: "访问受限", exact: true }).waitFor();
    assert.ok(identityReads > readsBeforeRevocation, "403 revalidated the current authority");
    assert.equal(await page.locator("[data-agent-stats]," + exportDialog + "," + statsNav).count(), 0);
    await checkViewport(page, viewport);
    assert.deepEqual(requests, [
      ["day", 0], ["day", 0], ["week", 0], ["week", 2], ["day", 0],
      ["day", 0], ["day", 0], ["day", 0], ["day", 0], ["day", 0],
    ]);
    assert.ok(assets.has(previewPath + "/app.js") && assets.has(previewPath + "/app.css"));
    assert.deepEqual(denied, []);
    assert.deepEqual(errors, []);
    assert.deepEqual(await page.evaluate(() => window.statsFixtureCSP), []);
    console.log("JARVIS_STATS_CHROME " + JSON.stringify({ chrome: browser.version(), viewport, scenario: "embedded-assets", statsReads: requests.length,
      expectedNativeDiagnostics, externalRequests: 0, consoleErrors: 0, cspViolations: 0, horizontalOverflow: 0 }));
  } finally {
    await context.close();
  }
}

const chrome = process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const browser = await chromium.launch({
  executablePath: chrome,
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
    "--no-proxy-server", "--disable-gpu", "--disable-crash-reporter",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
try {
  await runViewport(browser, { width: 1280, height: 900 });
  await runViewport(browser, { width: 390, height: 844 });
} finally {
  await browser.close();
}
