import assert from "node:assert/strict";
import { governance, ops } from "./phase1-fixtures.mjs";

const requestText = "我想远程操作一台Android设备";
const devicePath = ops + "/devices";
const orgPath = ops + "/catalog/organization-tree";
const sessionPath = ops + "/remote-desktop/sessions";
const threadPath = governance + "/agent/threads";
const firstLine = "1".repeat(64);
const secondLine = "2".repeat(64);
const deviceID = suffix => "jarvis-android-fixture-" + suffix;
const device = (suffix, org, platform = "android", status = "online") => ({
  id: deviceID(suffix), name: "站台服务终端", platform, status,
  organization_path: [{ key: "line", value: org === firstLine ? "一号线" : "二号线" }],
  attendance_mode: "attended",
});
const devices = [
  device("one", secondLine), device("two", firstLine),
  device("three", secondLine), device("four", firstLine),
  device("offline", firstLine, "android", "offline"),
  device("windows", firstLine, "windows"),
];
const line = {
  id: firstLine, parent_id: null, project_id: "jarvis-rd-fixture", name: "一号线",
  kind: "organization", dimensions: ["line"], path: [{ key: "line", value: "一号线" }],
  device_count: 4, has_children: false, selectable: true,
};
const button = (scope, name) => scope.getByRole("button", { name, exact: true });
const picker = page => page.getByRole("dialog", { name: /选择.*Android/u });
const desktop = page => page.getByRole("dialog", { name: "远程桌面", exact: true });
const row = (scope, suffix) => scope.getByRole("radio", { name: new RegExp(deviceID(suffix), "u") });

async function installFixtures(state) {
  const { page, origin } = state;
  const preflights = [];
  const blocked = [];
  const json = (route, value, status = 200) => route.fulfill({
    status, json: value, headers: { "Cache-Control": "no-store", "X-DeviceOps-Management-Write": "1" },
  });
  await page.route(url => url.origin === origin && url.pathname === devicePath, route => {
    const { searchParams } = new URL(route.request().url());
    const platform = searchParams.get("platform");
    const status = searchParams.get("status");
    const org = searchParams.get("org_node_id");
    const keyword = searchParams.get("keyword");
    const size = Number(searchParams.get("page_size") || 10);
    const number = Number(searchParams.get("page") || 1);
    const matches = devices.filter(candidate => (!platform || candidate.platform === platform) &&
      (!status || candidate.status === status) &&
      (!org || candidate.organization_path[0].value === (org === firstLine ? "一号线" : "二号线")) &&
      (!keyword || candidate.id.includes(keyword) || candidate.name.includes(keyword)));
    return json(route, {
      page: number, page_size: size, total: matches.length,
      devices: matches.slice((number - 1) * size, number * size),
    });
  });
  await page.route(url => url.origin === origin && url.pathname.startsWith(devicePath + "/jarvis-android-fixture-"), route => {
    const found = devices.find(candidate => new URL(route.request().url()).pathname === devicePath + "/" + candidate.id);
    return found ? json(route, found) : json(route, { error: "DEVICE_NOT_FOUND" }, 404);
  });
  await page.route(url => url.origin === origin && url.pathname === orgPath, route => {
    const { searchParams } = new URL(route.request().url());
    const nodes = searchParams.get("q") === line.name ? [line] : [];
    return json(route, {
      page: Number(searchParams.get("page") || 1), page_size: Number(searchParams.get("page_size") || 10),
      total: nodes.length, nodes, ancestors: [],
    });
  });
  await page.route(url => url.origin === origin && (
    url.pathname === threadPath || url.pathname.endsWith("/turns") && url.pathname.startsWith(threadPath + "/") ||
    url.pathname.startsWith(sessionPath + "/") || url.pathname.startsWith("/remote-desktop/")
  ), route => {
    const request = route.request();
    const { pathname } = new URL(request.url());
    if (request.method() === "GET" && (pathname === threadPath || pathname.endsWith("/turns"))) return route.fallback();
    blocked.push(pathname);
    return route.abort();
  });
  await page.route(url => url.origin === origin && url.pathname === sessionPath, route => {
    const request = route.request();
    assert.equal(request.method(), "POST");
    const payload = request.postDataJSON();
    preflights.push(payload);
    const found = devices.find(candidate => candidate.id === payload.device_id);
    if (!found) return json(route, { error: "DEVICE_NOT_FOUND" }, 404);
    return json(route, {
      status: "pending", device: { id: found.id, name: found.name },
      challenge_id: "a".repeat(64), session_id: "00000000-0000-4000-8000-000000000021",
      expires_in_seconds: 90, takeover_available: false,
    });
  });
  return { blocked, preflights };
}

function assertOnlyPreflights(state, traffic, suffixes) {
  assert.deepEqual(traffic.preflights, suffixes.map(suffix => ({ device_id: deviceID(suffix), entry: "dashboard" })));
  assert.deepEqual(traffic.blocked, [], "selection must not run an investigation, confirm, or connect");
  assert.equal(state.context.pages().length, 1, "only explicit confirmation may open a remote desktop");
}

export async function checkBuddyRemoteDesktop(state, openOverview) {
  const { page, requests } = state;
  const traffic = await installFixtures(state);
  await openOverview();
  await button(page, "Jarvis 智能伙伴").click();
  const input = page.getByRole("textbox", { name: "向 Jarvis 发出指令" });
  await input.fill("我想远程操作一台安卓设备");
  const response = page.waitForResponse(item => new URL(item.url()).pathname === governance + "/buddy/query" && item.request().method() === "POST");
  response.catch(() => {});
  await input.press("Enter");
  assert.equal((await response).status(), 200);
  assert.equal((await (await response).json()).delivery, "open_remote_picker");
  const choose = picker(page);
  await row(choose, "one").waitFor();
  assert.equal(await input.isVisible(), false, "one-shot buddy remained open over the device picker");
  assert.equal(await row(choose, "offline").count(), 0);
  assert.equal(await row(choose, "windows").count(), 0);
  assert.ok(requests.some(({ pathname, searchParams }) => pathname === devicePath &&
    searchParams.get("platform") === "android" && searchParams.get("status") === "online"));
  assert.equal(await button(choose, "开始预检").isDisabled(), true);
  await row(choose, "one").check();
  assert.deepEqual(traffic.preflights, []);
  assert.deepEqual(traffic.blocked, []);
  await button(choose, "开始预检").click();
  await desktop(page).getByText("预检通过", { exact: true }).waitFor();
  assert.equal(await button(desktop(page), "确认连接").isEnabled(), true);
  assertOnlyPreflights(state, traffic, ["one"]);
  await button(desktop(page), "取消").click();
}


const suffixGroup = pathname => pathname.startsWith(sessionPath + "/") || pathname.startsWith("/remote-desktop/");

async function watchNativePreflights(state) {
  const {page, origin} = state;
  const initiated = [];
  const blocked = [];
  await page.route(url => url.origin === origin && suffixGroup(url.pathname), route => {
    blocked.push(new URL(route.request().url()).pathname);
    return route.abort();
  });
  const onRequest = request => {
    const url = new URL(request.url());
    if (url.origin === origin && url.pathname === sessionPath && request.method() === "POST") initiated.push(request.postDataJSON());
  };
  page.on("request", onRequest);
  return {initiated, blocked};
}

function assertNativePreflights(state, traffic, expected) {
  assert.deepEqual(traffic.initiated, expected);
  assert.deepEqual(traffic.blocked, [], "selection must not confirm or connect");
  assert.equal(state.context.pages().length, 1, "only explicit confirmation may open a remote desktop");
}

function responseFor(page, path, method = "POST") {
  const pending = page.waitForResponse(response => new URL(response.url()).pathname === path && response.request().method() === method);
  pending.catch(() => {});
  return pending;
}

async function readHistory(state, path) {
  const response = await state.context.request.get(state.origin + path + "?limit=20", {
    headers: {"Sec-Fetch-Site": "same-origin"}, maxRedirects: 0,
  });
  try {
    assert.equal(response.status(), 200);
    return await response.json();
  } finally {
    await response.dispose();
  }
}

function turnAt(page, turn) {
  return page.locator(`[data-turn-ordinal="${turn.ordinal}"]`);
}

async function sendConsole(state, text, { expected = 200 } = {}) {
  const {page, fixture} = state;
  const pending = responseFor(page, threadPath + "/" + fixture.history.operator.id + "/queries");
  await page.getByRole("textbox", {name: "输入运维指令", exact: true}).fill(text);
  await button(page, "发送").click();
  const response = await pending;
  assert.equal(response.status(), expected);
  return response.json();
}

export async function checkBatch3BuddyRemoteDesktop(state, openOverview) {
  const {page, requests, fixture} = state;
  const traffic = await watchNativePreflights(state);
  await openOverview();
  await button(page, "Jarvis 智能伙伴").click();
  const input = page.getByRole("textbox", {name: "向 Jarvis 发出指令"});
  const pending = responseFor(page, governance + "/buddy/query");
  await input.fill("连上设备名 " + fixture.batch3AndroidName);
  await input.press("Enter");
  const response = await pending;
  assert.equal(response.status(), 200);
  const reply = await response.json();
  assert.equal(reply.delivery, "open_remote_picker");
  assert.ok(reply.filters.some(filter => filter.field === "name" && filter.op === "eq" && filter.value === fixture.batch3AndroidName));
  const chooser = page.getByRole("dialog", {name: /选择.*Android|快速连接远程桌面/u});
  const row = chooser.getByRole("radio", {name: new RegExp(fixture.batch3AndroidID, "u")});
  await row.waitFor();
  assert.equal(await chooser.getByRole("radio").count(), 1);
  assert.equal(await input.isVisible(), false);
  assert.equal(await button(chooser, "开始预检").isDisabled(), true);
  assert.ok(requests.some(({pathname, searchParams}) => pathname === devicePath &&
    searchParams.get("name_eq") === fixture.batch3AndroidName && searchParams.get("remote_platforms") === "1"));
  assertNativePreflights(state, traffic, []);
  await row.check();
  assertNativePreflights(state, traffic, []);
  const preflight = responseFor(page, sessionPath);
  await button(chooser, "开始预检").click();
  assert.equal((await preflight).status(), 200);
  await desktop(page).getByText("预检通过", {exact: true}).waitFor();
  assert.equal(await button(desktop(page), "确认连接").isEnabled(), true);
  assertNativePreflights(state, traffic, [{device_id: fixture.batch3AndroidID, entry: "dashboard"}]);
  await button(desktop(page), "取消").click();
}

export async function checkAgentRemoteDesktop(state, openThread, control) {
  const {page, requests, fixture} = state;
  const traffic = await watchNativePreflights(state);
  await openThread();
  const all = await sendConsole(state, requestText);
  assert.equal(all.turn_kind, "remote_select");
  assert.equal(all.dataset_id, "devices.current");
  assert.equal(all.remote_interactive, true);
  assert.equal(all.normalized_query.remote_selection, true);
  assert.equal(all.result_payload.rows.length, 3);
  assert.equal(all.result_payload.has_more, true);
  assert.equal(all.result_payload.totals.device_count, 4);
  assert.equal(all.surface.createSurface.catalogId, "deviceops:jarvis.console.v1");
  const firstCard = turnAt(page, all).getByRole("region", {name: "选择 Android 设备"});
  await firstCard.getByRole("radio").first().waitFor();
  await turnAt(page, all).locator('[data-jarvis-a2ui="DeviceCandidatePicker"]').waitFor();
  assert.equal(await firstCard.getByRole("radio").count(), 3);
  await firstCard.getByText("设备状态 · 在线", {exact: true}).waitFor();
  assert.equal(await button(firstCard, "清除设备状态条件").count(), 0, "online is required for remote selection");
  assert.equal(await button(firstCard, "清除系统平台条件").count(), 1, "other filters stay editable");
  assert.equal(await button(firstCard, "开始预检").isDisabled(), true);
  await button(firstCard, "查看更多设备").click();
  const expanded = picker(page);
  await expanded.getByRole("radio").first().waitFor();
  assert.equal(await expanded.getByRole("radio").count(), 4, "native picker uses same authorized scope beyond inline rows");
  assert.ok(requests.some(({pathname, searchParams}) => pathname === devicePath &&
    searchParams.get("platform") === "android" && searchParams.get("remote_platforms") === "1"));
  await button(expanded, "取消").click();

  const narrow = await sendConsole(state, "只看一号线的");
  assert.equal(narrow.turn_kind, "remote_select");
  assert.equal(narrow.result_payload.totals.device_count, 1);
  assert.equal(narrow.result_payload.rows[0]?.device_id, fixture.batch3AndroidID);
  assert.ok(narrow.display?.conditions?.some(condition => condition.field === "platform" &&
    condition.value === "android" && condition.origin === "inherited"));
  const narrowCard = turnAt(page, narrow).getByRole("region", {name: "选择 Android 设备"});
  const one = narrowCard.getByRole("radio", {name: new RegExp(fixture.batch3AndroidID, "u")});
  await one.waitFor();
  await turnAt(page, all).locator("[data-remote-desktop-history]").waitFor();
  assert.equal(await firstCard.count(), 0, "advanced selection reactivated a stale card");
  assert.equal(await button(narrowCard, "开始预检").isDisabled(), true, "single candidate must not auto-select");
  assertNativePreflights(state, traffic, []);
  await one.check();
  assertNativePreflights(state, traffic, []);

  const initiated = responseFor(page, sessionPath);
  await button(narrowCard, "开始预检").click();
  assert.equal((await initiated).status(), 200);
  await desktop(page).getByText("预检通过", {exact: true}).waitFor();
  assert.equal(await button(desktop(page), "确认连接").isEnabled(), true);
  const expected = [{
    device_id: fixture.batch3AndroidID, entry: "dashboard",
    selection: {thread_id: fixture.history.operator.id, ordinal: narrow.ordinal},
  }];
  assertNativePreflights(state, traffic, expected);
  await button(desktop(page), "取消").click();

  const historyPath = threadPath + "/" + fixture.history.operator.id + "/turns";
  const historyJSON = await readHistory(state, historyPath);
  await page.reload();
  await turnAt(page, narrow).locator("[data-remote-desktop-history]").waitFor();
  assert.equal(await turnAt(page, narrow).getByRole("radio").count(), 0);
  assertNativePreflights(state, traffic, expected);
  const old = historyJSON.items.find(item => item.ordinal === narrow.ordinal);
  for (const field of ["surface", "remote_interactive", "result_payload", "normalized_query", "user_input"]) {
    assert.equal(old[field] == null, true, "history exposed " + field);
  }

  // Narrow a separate label grant without losing the pre-existing thread target.
  try {
    await control("/query-shrink");
    const masked = await readHistory(state, historyPath);
    await page.reload();
    await turnAt(page, narrow).getByText(/权限已变更/u).waitFor();
    const seen = masked.items.find(item => item.ordinal === narrow.ordinal);
    assert.equal(seen.masked, true);
    for (const field of ["surface", "remote_interactive", "result_payload", "normalized_query", "display", "user_input"]) {
      assert.equal(seen[field] == null, true, "masked remote exposed " + field);
    }
    assert.equal(await page.getByText(fixture.batch3AndroidName, {exact: true}).count(), 0);
  } finally {
    await control("/query-restore");
  }
  const restored = await readHistory(state, historyPath);
  assert.equal(restored.items.find(item => item.ordinal === narrow.ordinal)?.masked, true,
    "regranting the same node must not restore details from an earlier grant generation");
  await page.reload();
  await turnAt(page, narrow).getByText(/权限已变更/u).waitFor();
  const normal = await sendConsole(state, "现在有多少台设备在线？");
  assert.equal(normal.turn_kind, "query");
  assert.ok(!normal.result_payload.filters.some(filter => filter.field === "org_node_id" || filter.field === "platform"),
    "remote filters reached the ordinary query");
  await turnAt(page, normal).getByRole("article", {name: "设备汇总"}).waitFor();
  assertNativePreflights(state, traffic, expected);
  console.log("JARVIS_REMOTE_BREAKS_CONSOLE_INHERITANCE_PASS");
  console.log("JARVIS_BATCH3_REMOTE_CHROME_PASS buddy_exact=1 native_single=1 native_more=1 refinement=1 reload_readonly=1 shrink=1");
}

export async function checkBatch3HybridAndA2UI(state) {
  const {page, requests, fixture} = state;
  const path = threadPath + "/" + fixture.history.operator.id + "/queries";
  const initiated = () => requests.filter(request => request.pathname === sessionPath && request.method === "POST").length;
  const before = initiated();
  const errors = [];
  const onError = error => errors.push(error.message);
  page.on("pageerror", onError);
  const dialect = await sendConsole(state, "哪些终端罢工了");
  assert.equal(dialect.status, "completed");
  assert.equal(dialect.dataset_id, "devices.current");
  assert.ok(dialect.result_payload.filters.some(filter => filter.field === "status" && ["error", "offline"].includes(filter.value)));
  await turnAt(page, dialect).getByRole("article", {name: "设备明细"}).waitFor();
  const tablet = await sendConsole(state, "帮我连一下那台平板屏幕");
  assert.equal(tablet.turn_kind, "remote_select");
  assert.ok(tablet.result_payload.filters.some(filter => filter.field === "status" && filter.value === "online"));
  assert.equal(tablet.result_payload.filters.some(filter => filter.field === "platform"), false);
  assert.ok(tablet.result_payload.totals.device_count >= 1);
  await turnAt(page, tablet).locator('[data-jarvis-a2ui="DeviceCandidatePicker"]').waitFor();
  console.log("JARVIS_BATCH3_HYBRID_CHROME_PASS dialect_query=1 dialect_remote=1");

  // Alter the already-authenticated native browser response. Go receives
  // exactly the same cookie, Fetch Metadata and body as the unmodified call.
  await page.addInitScript(queryPath => {
    const originalFetch = globalThis.fetch.bind(globalThis);
    globalThis.fetch = async (input, options) => {
      const response = await originalFetch(input, options);
      const fault = globalThis.jarvisFixtureSurfaceFault;
      if (!fault || options?.method !== "POST" ||
          new URL(input, globalThis.location.href).pathname !== queryPath || response.status !== 200) return response;
      globalThis.jarvisFixtureSurfaceFault = null;
      const raw = await response.clone().json();
      const component = raw.surface?.createSurface?.components?.[0];
      if (!component) return response;
      if (fault === "component") component.component = "UnexpectedWidget";
      else component.turn["@path"] = "/turn/secret";
      globalThis.jarvisFixtureSurfaceFaultApplied = fault;
      const headers = new Headers(response.headers);
      headers.delete("content-length");
      return new Response(JSON.stringify(raw), {status: 200, headers});
    };
  }, path);
  await page.reload();
  for (const invalid of ["component", "path"]) {
    await page.evaluate(value => { globalThis.jarvisFixtureSurfaceFault = value; }, invalid);
    const real = await sendConsole(state, requestText);
    const row = turnAt(page, real);
    await row.locator("[data-jarvis-a2ui-fallback]").waitFor();
    assert.equal(await page.evaluate(() => globalThis.jarvisFixtureSurfaceFaultApplied), invalid);
    assert.equal(await row.locator("[data-jarvis-a2ui]").count(), 0);
    assert.equal(await row.getByRole("radio").count(), 0);
    assert.equal(await button(row, "开始预检").count(), 0);
  }
  assert.equal(initiated(), before, "semantic and malformed-surface rendering initiated preflight");
  assert.deepEqual(errors, [], "invalid surface caused a browser error");
  page.off("pageerror", onError);
  console.log("JARVIS_BATCH3_A2UI_CHROME_PASS live=1 host_preflight=1 unregistered_component=1 invalid_path=1 page_errors=0");
}
