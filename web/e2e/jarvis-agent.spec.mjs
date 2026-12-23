import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chromium } from "playwright-core";
import { login } from "./phase1-flows.mjs";
import { governance, ops, preview, roles, viewports } from "./phase1-fixtures.mjs";
import {
  checkAgentRemoteDesktop, checkBatch3BuddyRemoteDesktop, checkBatch3HybridAndA2UI, checkBuddyRemoteDesktop,
} from "./jarvis-remote-desktop-flow.mjs";

const fixture = JSON.parse(process.env.DEVICEOPS_JARVIS_CHROME_FIXTURE ?? "null");
const password = process.env.DEVICEOPS_JARVIS_CHROME_PASSWORD;
const controlKey = process.env.DEVICEOPS_JARVIS_CHROME_CONTROL;
assert.ok(fixture && password && controlKey, "requires the isolated Go fixture");
for (const origin of [fixture.origin, fixture.offOrigin, fixture.controlOrigin]) {
  assert.match(origin, /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/);
}
const threads = governance + "/agent/threads";
const buddyQuery = governance + "/buddy/query";
const button = (scope, name) => scope.getByRole("button", { name, exact: true });
const heading = (scope, name) => scope.getByRole("heading", { name, exact: true });
const exactText = (scope, text) => scope.getByText(text, { exact: true });
const href = (view, params = {}) => preview + "?" + new URLSearchParams({ view, ...params });
const agent = id => href("agent", id ? { id } : {});
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const digest = data => createHash("sha256").update(data).digest("hex");
const validID = id => /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id ?? "") &&
  id !== "00000000-0000-0000-0000-000000000000";
const secretCount = { output: 0, external: 0, csp_violations: 0 };
const checked = { cells: 0, viewerWrites: 0, reconnects: 0, ledgers: 0 };

const isAgentPath = path => path.startsWith(threads);
const isRecoveryPath = path => path.startsWith(governance + "/recovery/") || path.startsWith(governance + "/incidents/");
const operationPath = ops + "/operation-requests";
const isOperationPath = path => path === operationPath || path.startsWith(operationPath + "/");
const stage = (page, state) => page.locator(`[data-agent-state="${state}"]`);
const buddy = page => page.getByRole("button", { name: "Jarvis 智能伙伴", exact: true });
const composer = page => page.getByRole("textbox", { name: "输入运维指令", exact: true });
const historyList = page => page.locator(".agent-history-results");
const toolSteps = page => page.getByText("工具调用与执行步骤", { exact: true });
const matching = (response, path, method = "GET") => new URL(response.url()).pathname === path &&
  response.request().method() === method;

function responseFor(page, predicate) {
  const upcoming = page.waitForResponse(predicate);
  // Consume early rejection when an earlier click or navigation fails.
  // Awaiting this same promise still enforces the original assertion.
  upcoming.catch(() => {});
  return upcoming;
}

async function control(path) {
  const response = await fetch(fixture.controlOrigin + path, {
    method: "POST", headers: { "X-W2E-Fixture": controlKey }, redirect: "error",
    signal: AbortSignal.timeout(30_000),
  });
  assert.equal(response.status, 200, path);
  return response.json();
}

async function protectedGet(state, path, status = 200) {
  const response = await state.context.request.get(state.origin + path, {
    headers: { "Sec-Fetch-Site": "same-origin" }, maxRedirects: 0,
  });
  try {
    assert.equal(response.status(), status, path);
    const body = await response.body();
    assert.equal(body.includes(fixture.sentinel) || (isAgentPath(path) && body.includes(fixture.logSentinel)), false, "private source bytes reached a browser API");
    return body;
  } finally {
    await response.dispose();
  }
}

async function setup(browser, role, viewport, origin = fixture.origin) {
  const context = await browser.newContext({ viewport, serviceWorkers: "block" });
  const page = await context.newPage();
  page.setDefaultTimeout(12_000);
  const requests = [];
  const inspecting = new Set();
  await context.route("**/*", route => {
    if (new URL(route.request().url()).origin === origin) return route.continue();
    secretCount.external++;
    return route.abort();
  });
  page.on("request", request => {
    const { pathname, searchParams } = new URL(request.url());
    requests.push({ pathname, searchParams, method: request.method(), last: request.headers()["last-event-id"] });
  });
  await page.exposeBinding("recordW2ECSPViolation", () => { secretCount.csp_violations++; });
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", () => window.recordW2ECSPViolation());
  });
  page.on("console", message => { if (message.text().includes(fixture.sentinel)) secretCount.output++; });
  page.on("pageerror", error => { if (error.message.includes(fixture.sentinel)) secretCount.output++; });
  page.on("response", response => {
    const { pathname } = new URL(response.url());
    if ((!isAgentPath(pathname) && !isRecoveryPath(pathname) && !isOperationPath(pathname)) || pathname.endsWith("/stream")) return;
    const pending = response.body().then(body => {
      if (body.includes(fixture.sentinel) || (isAgentPath(pathname) && body.includes(fixture.logSentinel)) || body.includes(password) || body.includes(controlKey)) secretCount.output++;
    }).catch(() => {});
    inspecting.add(pending);
    pending.finally(() => inspecting.delete(pending));
  });
  return { context, page, origin, fixture, requests, password, role,
    async close() {
      await Promise.allSettled([...inspecting]);
      await context.close();
    },
  };
}

async function until(label, predicate, timeout = 10_000) {
  const deadline = performance.now() + timeout;
  do {
    const result = await predicate();
    if (result) return result;
    await delay(100);
  } while (performance.now() < deadline);
  assert.fail(label);
}

async function expandHistory(page) {
  const toggle = button(page, "切换历史会话");
  if (await toggle.isVisible() && await toggle.getAttribute("aria-expanded") === "false") await toggle.click();
  await historyList(page).waitFor();
}

async function checkGeometry(page, role) {
  await historyList(page).waitFor();
  await page.locator(".agent-conversation-scroll").waitFor();
  const measured = await page.evaluate(({ writable }) => {
    const doc = document.documentElement;
    const message = document.querySelector(".agent-conversation-scroll");
    const history = document.querySelector(".agent-history-results");
    const composer = document.querySelector(".agent-conversation-composer");
    const input = composer?.querySelector("textarea");
    const button = composer?.querySelector('button[type="submit"]');
    const rect = el => {
      const box = el?.getBoundingClientRect();
      return box ? { width: box.width, left: box.left, right: box.right, top: box.top, bottom: box.bottom } : null;
    };
    function scroll(box) {
      const previous = box.scrollTop;
      box.scrollTop = Math.abs(previous) < 1 ? box.scrollHeight : 0;
      const moved = Math.abs(previous - box.scrollTop) > 1;
      box.scrollTop = previous;
      return { moved, x: box.scrollWidth - box.clientWidth, y: box.scrollHeight - box.clientHeight,
        overflowY: getComputedStyle(box).overflowY };
    }
    const first = rect(composer);
    const historyTop = history.scrollTop;
    const historyState = scroll(history);
    const messageState = scroll(message);
    const clips = [rect(history), rect(message)];
    function hit(element) {
      const b = element?.getBoundingClientRect();
      if (!b) return false;
      const at = document.elementFromPoint((b.left + b.right) / 2, (b.top + b.bottom) / 2);
      return element === at || element.contains(at);
    }
    return { width: doc.clientWidth, pageX: doc.scrollWidth - doc.clientWidth,
      bodyX: document.body.scrollWidth - doc.clientWidth, height: innerHeight, historyState, messageState, clips,
      first, final: rect(composer), input: rect(input), button: rect(button),
      inputHit: writable ? hit(input) : null, buttonHit: writable ? hit(button) : null,
      independent: historyTop === history.scrollTop && history !== message };
  }, { writable: role.writes });
  const name = `${page.viewportSize().width}x${page.viewportSize().height}/${role.key}`;
  assert.ok(measured.pageX <= 1 && measured.bodyX <= 1, `${name}: page overflow`);
  assert.equal(measured.independent, true, `${name}: independent viewports`);
  assert.ok(measured.messageState.y > 0 && measured.messageState.moved, `${name}: long messages must scroll`);
  for (const [kind, panel] of [["history", measured.historyState], ["messages", measured.messageState]]) {
    assert.ok(panel.x <= 1, `${name}: ${kind} horizontal overflow`);
    assert.match(panel.overflowY, /^(auto|scroll)$/u, `${name}: ${kind} has its own vertical viewport`);
    if (panel.y > 1) assert.equal(panel.moved, true, `${name}: ${kind} did not scroll`);
  }
  assert.ok(measured.historyState.y > 0, `${name}: can't test history scroll with sparse data`);
  if (measured.width <= 1024) assert.ok(measured.clips[0].bottom <= measured.clips[1].top + 1, `${name}: vertical layout`);
  if (role.writes) {
    const { first, final, input, button: send, height } = measured;
    assert.deepEqual(first, final, `${name}: composer moves when inner areas scroll`);
    assert.ok(final.top >= 0 && final.bottom <= height + 1 && input.top >= final.top && send.bottom <= final.bottom + 1,
      `${name}: composer must be visible at the bottom of the conversation`);
    assert.ok(final.top >= measured.clips[1].bottom - 1, `${name}: messages overlap composer`);
    assert.ok(measured.inputHit && measured.buttonHit, `${name}: composer hit areas are obstructed`);
  }
  checked.cells++;
  console.log(`W2E_CHROME_CELL ${name} long-message-scroll=1 history-scroll=1 no-overflow=1`);
}

async function checkCell(state) {
  const { page, role, requests } = state;
  const seeded = fixture.history[role.key];
  const details = threads + "/" + seeded.id;
  const loaded = responseFor(page, r => matching(r, details));
  const identity = await login(state, agent(seeded.id));
  assert.ok(identity.actions.includes("agent.thread.read"));
  assert.equal(identity.actions.includes("agent.thread.write"), role.writes);
  if (role.key === "operator") assert.equal(identity.role, "viewer", "Agent write authority comes from a custom role");
  assert.equal((await loaded).status(), 200);
  await heading(page, "Agent 控制台").waitFor();
  await expandHistory(page);
  await exactText(page, fixture.markup).waitFor();
  await button(page, "活跃（24）").waitFor();
  await button(page, "已归档（1）").waitFor();
  assert.equal(await page.locator("#w2e-inert-markup").count(), 0, "browser parsed a historical message as HTML");
  assert.equal(await buddy(page).isVisible(), false, "buddy must avoid Agent page");
  if (!role.writes) {
    for (const name of ["新建会话", "发送", "会话操作", "归档", "取消归档", "删除", "取消调查"]) {
      assert.equal(await button(page, name).isVisible(), false, `viewer saw ${name}`);
    }
    assert.equal(await composer(page).isVisible(), false);
  }
  await checkGeometry(page, role);
  if (page.viewportSize().width === 1440 && role.key === "admin") {
    const scroll = page.getByRole("region", { name: "会话消息", exact: true });
    const previous = await scroll.evaluate(region => {
      region.scrollTop = Math.floor((region.scrollHeight - region.clientHeight) / 2);
      return { top: region.scrollTop, height: region.scrollHeight };
    });
    const older = responseFor(page, response => matching(response, details) &&
      new URL(response.url()).searchParams.has("cursor"));
    const earlier = button(page, "更早消息");
    // Pointer automation would first scroll this button into view.
    await earlier.evaluate(node => node.click());
    assert.equal((await older).status(), 200);
    await earlier.waitFor({ state: "hidden" });
    const after = await scroll.evaluate(region => ({
      top: region.scrollTop, height: region.scrollHeight, viewport: region.clientHeight,
    }));
    assert.ok(after.height > previous.height && previous.top > 0);
    assert.ok(Math.abs(after.top - previous.top - (after.height - previous.height)) <= 1, "earlier history moved the reading anchor");
    assert.ok(after.top + after.viewport < after.height - 1, "earlier history jumped to the newest message");
    console.log("W2E_P3_EARLIER_MESSAGE_ANCHOR_PASS");
  }
  const nextPage = responseFor(page, response => matching(response, threads) &&
    new URL(response.url()).searchParams.has("cursor"));
  await button(page, "下一页会话").click();
  assert.equal((await nextPage).status(), 200);
  await exactText(historyList(page), "W2E " + role.key + " 历史 23").waitFor();
  const list = JSON.parse((await protectedGet(state, threads + "?bucket=active&limit=10")).toString("utf8"));
  assert.equal(list.counts.active, 24);
  assert.equal(list.counts.archived, 1);
  assert.equal(list.items.length, 10);
  assert.ok(list.next_cursor);
  const second = JSON.parse((await protectedGet(state, threads + "?bucket=active&limit=10&cursor=" +
    encodeURIComponent(list.next_cursor))).toString("utf8"));
  assert.equal(second.items.length, 10);
  assert.ok(second.items.every(item => list.items.every(first => first.id !== item.id)));
  if (seeded.hiddenID) {
    await protectedGet(state, threads + "/" + seeded.hiddenID, 404);
    assert.equal(await page.getByText(fixture.hiddenTitle, { exact: true }).count(), 0);
  }
  const filter = page.getByRole("searchbox", { name: "过滤历史会话" });
  const filtered = responseFor(page, response => matching(response, threads) &&
    new URL(response.url()).searchParams.get("q") === "可见长会话");
  await filter.fill("可见长会话");
  assert.equal((await filtered).status(), 200);
  await exactText(historyList(page), seeded.title).waitFor();
  if (!role.writes) {
    const writes = requests.filter(item => isAgentPath(item.pathname) && item.method !== "GET");
    assert.deepEqual(writes, [], "viewer emitted Agent write requests");
    checked.viewerWrites += writes.length;
  }
}

async function changeBucket(page, label) {
  await expandHistory(page);
  await page.getByRole("button", { name: new RegExp(`^${label}（`) }).click();
}

async function openThreadMenu(page, title, selected = false) {
  const rows = historyList(page).locator(".agent-history-row").filter({ has: exactText(page, title) });
  const row = selected ? rows.filter({ has: page.locator(".agent-thread-button[aria-current='true']") }) : rows;
  await button(row, "会话操作").click();
  return page.getByRole("dialog", { name: "会话操作", exact: true });
}

async function change(page, path, method, label, container = page, status = 200) {
  const done = responseFor(page, response => matching(response, path, method));
  await button(container, label).click();
  const response = await done;
  assert.equal(response.status(), status, path + (response.status() === status ? "" : ": " + await response.text()));
  return response.json();
}

async function originLabelAndBacklink(page, threadID, name) {
  await exactText(page, "Agent 调查起草（LangGraph）").first().waitFor();
  const link = page.getByRole("link").filter({ hasText: /Agent.*会话|返回会话|查看会话/u });
  const candidates = page.locator(`a[href="${agent(threadID)}"]`);
  await candidates.first().waitFor();
  assert.ok(await candidates.count() >= 1, `${name} lost its Agent back-link`);
  if (await link.count()) {
    const value = await link.first().getAttribute("href");
    assert.equal(value, agent(threadID));
  }
  return candidates.first();
}

async function fullFlow(state) {
  const { page, origin, requests } = state;
  await login(state, agent());
  await heading(page, "Agent 控制台").waitFor();
  await expandHistory(page);
  const thread = await change(page, threads, "POST", "新建会话", page, 201);
  assert.ok(validID(thread.id), "a newly created UI thread needs a persistent UUID");
  await page.waitForURL(url => url.searchParams.get("id") === thread.id);
  const threadPath = threads + "/" + thread.id;
  const staleDraft = "合成并发测试，409 后应保留这段草稿。";
  assert.equal(await page.getByLabel(/^目标设备 ID/u).count(), 0);
  assert.equal(await button(page, "只起草恢复提案").count(), 0);
  assert.equal(await page.getByRole("region", { name: "LangGraph 任务检查点" }).count(), 0);
  await button(page, "发起设备恢复调查").click();
  await composer(page).fill(staleDraft);
  await page.route(url => url.origin === origin && url.pathname === threadPath + "/turns", route => {
    const body = route.request().postDataJSON();
    return route.continue({ postData: JSON.stringify({ ...body, expected_revision: body.expected_revision + 1 }) });
  }, { times: 1 });
  const conflictReadback = responseFor(page, response => matching(response, threadPath));
  await change(page, threadPath + "/turns", "POST", "开始调查", page, 409);
  assert.equal((await conflictReadback).status(), 200, "409 did not trigger an authoritative thread readback");
  assert.equal(await composer(page).inputValue(), staleDraft, "failed send cleared the operator's input");
  await control("/arm-disconnect");
  await button(page, "只起草恢复提案").click();
  await page.getByLabel(/^目标设备 ID/u).fill(fixture.deviceID);
  await composer(page).fill("请先查看这个合成终端的状态，再起草单设备恢复提案，等待人工审批。");
  const run = await change(page, threadPath + "/turns", "POST", "提交起草", page, 202);
  assert.ok(validID(run.run_id), "a UI turn needs a persistent Run");
  const runPath = threadPath + "/runs/" + run.run_id;
  const firstStream = await until("UI did not establish an SSE stream", () =>
    requests.find(item => item.pathname === runPath + "/stream"));
  await control("/investigate");
  await stage(page, "INTERRUPTED").waitFor();
  await toolSteps(page).waitFor();
  const toolRows = page.getByRole("region", { name: "工具调用与执行步骤", exact: true }).getByRole("listitem");
  await until("read-only tools were not rendered after the stream reconnected", async () => await toolRows.count() === 4);
  const summaries = await toolRows.allTextContents();
  assert.equal(new Set(summaries).size, 4, "reconnect repeated a read-only tool step");
  assert.equal(await toolRows.getByText("治理记录", { exact: true }).count(), 1, "governance_refs was not localized");
  const continued = await until("SSE was not resumed with the last committed cursor", () =>
    requests.find(item => item !== firstStream && item.pathname === runPath + "/stream" &&
      item.last?.startsWith(run.run_id + ":") && Number(item.last.split(":")[1]) > 1));
  assert.equal(continued.method, "GET");
  assert.equal(await stage(page, "INTERRUPTED").getByRole("listitem").count(), 5);
  const reconnectRequests = requests.slice(requests.indexOf(firstStream) + 1, requests.indexOf(continued));
  assert.ok(reconnectRequests.some(item => item.pathname === runPath && item.method === "GET"),
    "stream interruption did not re-read persisted status before replay");
  checked.reconnects++;
  const interrupted = JSON.parse((await protectedGet(state, runPath)).toString("utf8"));
  const job = interrupted.governance?.recovery_id;
  const incident = interrupted.governance?.incident_id;
  assert.ok(validID(job) && validID(incident));
  assert.equal(await button(page, "查看恢复提案").count(), 1, "reconnect duplicated the proposed action");
  const recoveryPath = governance + "/recovery/" + job;
  await button(page, "查看恢复提案").click();
  await page.waitForURL(url => url.searchParams.get("view") === "recovery" && url.searchParams.get("id") === job);
  await originLabelAndBacklink(page, thread.id, "recovery");
  const original = await protectedGet(state, recoveryPath + "/proposal");
  const sha = digest(original);
  assert.match(sha, /^[a-f0-9]{64}$/);
  await button(page, "校验摘要并审批").click();
  const approval = page.getByRole("dialog", { name: "校验摘要并审批", exact: true });
  await exactText(approval, "原件 SHA-256 核对一致").waitFor();
  assert.equal(await buddy(page).isVisible(), false, "buddy overlapping the approval dialog");
  await approval.getByRole("tab", { name: "精确原件", exact: true }).click();
  assert.equal(digest(Buffer.from(await approval.getByLabel("审批提案原件", { exact: true }).textContent())), sha,
    "visible exact original must match the full SHA-256");
  assert.equal(await button(approval, "确认审批").isDisabled(), true);
  await approval.getByRole("checkbox", { name: "我已核对原文、完整 SHA-256、目标与有效期", exact: true }).check();
  assert.equal((await change(page, recoveryPath + "/approve", "POST", "确认审批", approval)).state, "APPROVED");

  const previewResponse = responseFor(page, response => matching(response, operationPath + "/preview", "POST"));
  await button(page, "派发受控重启").click();
  const dispatch = page.getByRole("dialog", { name: "派发受控重启", exact: true });
  const checkedPreview = await previewResponse;
  assert.equal(checkedPreview.status(), 200, "native Recovery has a valid short-lived operation preview");
  const reviewed = await checkedPreview.json();
  await dispatch.getByTestId("operation-mode").waitFor();
  assert.equal(await dispatch.getByTestId("operation-mode").getAttribute("data-mode"), "direct");
  const submit = dispatch.getByTestId("operation-submit");
  await until("Recovery does not offer an enabled operation after a valid preview", async () =>
    await submit.isVisible() && await submit.isEnabled());

  const rejectedRequests = [];
  function rememberFailure(request) {
    if (new URL(request.url()).pathname === operationPath && request.method() === "POST") {
      rejectedRequests.push(request.failure()?.errorText ?? "request failed");
    }
  }
  page.on("requestfailed", rememberFailure);
  const operationResponse = responseFor(page, response => matching(response, operationPath, "POST"));
  let submitted;
  try {
    await submit.click();
    submitted = await operationResponse;
  } catch (error) {
    const postCount = requests.filter(item => item.pathname === operationPath && item.method === "POST").length;
    const uiErrors = await dispatch.getByRole("alert").count();
    throw new Error(`Recovery operation response missing (POST attempts=${postCount}, failed=${rejectedRequests.join(",")}, UI alerts=${uiErrors})`, { cause: error });
  } finally {
    page.off("requestfailed", rememberFailure);
  }
  assert.equal(submitted.status(), 202, "native Recovery submits over the unified operation route");
  const request = submitted.request();
  const body = request.postDataJSON();
  assert.ok(validID(request.headers()["idempotency-key"]), "browser submitted one valid idempotency key");
  assert.equal(body.verb, "reboot.recovery");
  assert.equal(body.object_id, job);
  assert.equal(body.input.proposal_sha256, sha);
  assert.equal(body.preview_sha256, reviewed.preview_sha256);
  for (const key of ["policy_version", "authz_version"]) assert.equal(body["expected_" + key], reviewed[key]);
  assert.ok(typeof body.preview_proof === "string" && body.preview_proof.length > 0, "unified submit binds the preview proof");
  assert.equal(requests.filter(item => item.pathname === operationPath && item.method === "POST").length, 1);
  assert.equal(requests.filter(item => item.pathname === recoveryPath + "/dispatch" && item.method === "POST").length, 0);
  const queued = await submitted.json();
  assert.equal(queued.state, "queued");
  assert.ok(validID(queued.request_id));
  await until("synthetic mTLS receipt did not reach SCHEDULED", async () =>
    JSON.parse((await protectedGet(state, recoveryPath + "/execution")).toString("utf8")).state === "SCHEDULED");
  const receiptOnly = JSON.parse((await protectedGet(state, runPath)).toString("utf8"));
  assert.notEqual(receiptOnly.state, "RESUME_READY", "a device receipt cannot resume the agent");
  await control("/verified?job=" + job);
  const verified = JSON.parse((await protectedGet(state, recoveryPath + "/execution")).toString("utf8"));
  assert.equal(verified.state, "VERIFIED");
  await page.goto(origin + href("events", { id: incident }));
  const incidentBack = await originLabelAndBacklink(page, thread.id, "incident");
  await incidentBack.click();
  await page.waitForURL(url => url.searchParams.get("view") === "agent" && url.searchParams.get("id") === thread.id);
  await stage(page, "RESUME_READY").waitFor();
  await control("/resume");
  await stage(page, "COMPLETED").waitFor();
  await exactText(page, "已核对独立健康验证证据，复盘完成。").waitFor();
  assert.equal(await exactText(page, "已核对独立健康验证证据，复盘完成。").count(), 1, "terminal replay duplicated the message");
  const before = await control("/ledgers");
  assert.equal(before.length, 5);
  assert.ok(before.every(hash => /^[a-f0-9]{64}$/.test(hash)));

  await expandHistory(page);
  const snapshot = JSON.parse((await protectedGet(state, threadPath)).toString("utf8"));
  assert.equal(snapshot.manageable, true);
  const title = snapshot.title || "未命名会话";
  const archive = await openThreadMenu(page, title, true);
  await change(page, threadPath + "/archive", "POST", "归档", archive);
  assert.deepEqual(await control("/ledgers"), before, "archival changed a governance ledger");
  await changeBucket(page, "已归档");
  const remove = await openThreadMenu(page, title);
  await button(remove, "删除").click();
  const confirm = page.getByRole("dialog", { name: "删除会话", exact: true });
  await confirm.waitFor();
  assert.equal(requests.filter(item => item.pathname === threadPath && item.method === "DELETE").length, 0,
    "delete must require a separate confirmation");
  const deleted = responseFor(page, response => matching(response, threadPath, "DELETE"));
  await button(confirm, "确认删除").click();
  assert.ok([200, 204].includes((await deleted).status()));
  await confirm.waitFor({ state: "hidden" });
  await until("delete didn't return focus to archived history", () =>
    page.evaluate(() => /^已归档/u.test(document.activeElement?.textContent?.trim() ?? "")));
  await protectedGet(state, threadPath, 404);
  assert.deepEqual(await control("/ledgers"), before, "soft deletion changed a governance ledger");
  checked.ledgers = before.length;
  for (const [view, id] of [["recovery", job], ["events", incident]]) {
    await page.goto(origin + href(view, { id }));
    await exactText(page, "Agent 调查起草（LangGraph）").first().waitFor();
    assert.equal(await page.locator(`a[href="${agent(thread.id)}"]`).count(), 0, "deleted thread back-link remains visible");
  }
}

async function checkBoundaries(browser) {
  const profile = await setup(browser, roles.profileOnly, viewports[3]);
  try {
    await login(profile, agent());
    assert.equal(await buddy(profile.page).isVisible(), false, "profile-only account saw a buddy launcher");
    assert.deepEqual(profile.requests.filter(item => isAgentPath(item.pathname)), [], "profile-only attempted Agent reads");
  } finally { await profile.close(); }

  const disabled = await setup(browser, roles.operator, viewports[0], fixture.offOrigin);
  try {
    await login(disabled, href("overview"));
    await heading(disabled.page, "运维总览").waitFor();
    const rejected = await disabled.context.request.get(disabled.origin + agent(), { maxRedirects: 0 });
    assert.equal(rejected.status(), 403, "the disabled Agent page must reject direct navigation");
    await rejected.dispose();
    assert.equal(await disabled.page.getByRole("link", { name: "Agent 控制台", exact: true }).count(), 0);
    assert.equal(await buddy(disabled.page).isVisible(), false);
    assert.deepEqual(disabled.requests.filter(item => isAgentPath(item.pathname)), [], "disabled shell made hidden Agent requests");
  } finally { await disabled.close(); }

  const switched = await setup(browser, roles.operator, viewports[1]);
  try {
    const { page, origin } = switched;
    const previous = fixture.history.operator;
    await login(switched, agent(previous.id));
    await expandHistory(page);
    await exactText(historyList(page), previous.title).waitFor();
    const logout = await page.evaluate(async () => (await fetch("/dashboard/logout", {
      method: "POST", headers: { Accept: "application/json" },
    })).status);
    assert.equal(logout, 204);
    switched.role = roles.viewer;
    await login(switched, agent(fixture.history.viewer.id));
    await expandHistory(page);
    await exactText(historyList(page), fixture.history.viewer.title).waitFor();
    assert.equal(await exactText(page, previous.title).count(), 0, "old-account history persisted after a real logout and switch");
    await protectedGet(switched, threads + "/" + previous.id, 404);
    for (const invalid of ["00000000-0000-0000-0000-000000000000", "invalid-thread-format"]) {
      switched.requests.length = 0;
      const response = await page.goto(origin + agent(invalid));
      assert.ok(response.status() < 500, "invalid link must be rejected safely");
      assert.ok(response.status() === 400 || response.status() === 404 || new URL(page.url()).searchParams.get("id") !== invalid,
        "invalid or zero UUID left in the canonical route");
      assert.equal(switched.requests.some(item => item.pathname === threads + "/" + invalid), false,
        "invalid deep link reached the Agent thread API");
    }
  } finally { await switched.close(); }
}

async function askBuddy(page, text) {
  const input = page.getByRole("textbox", { name: "向 Jarvis 发出指令" });
  await buddy(page).click();
  await input.fill(text);
  const read = responseFor(page, response => matching(response, buddyQuery, "POST"));
  await input.press("Enter");
  const response = await read;
  const data = await response.json();
  assert.equal(response.status(), 200, JSON.stringify(data));
  assert.equal(response.request().postDataJSON().input, text);
  return { data, request: response.request().postDataJSON() };
}

async function checkBuddy(browser) {
  const state = await setup(browser, roles.admin, viewports[0]);
  try {
    const { page, origin } = state;
    await login(state, href("overview"));
    await buddy(page).focus();
    await page.keyboard.press("Enter");
    const input = page.getByRole("textbox", { name: "向 Jarvis 发出指令" });
    assert.equal(await input.evaluate(element => document.activeElement === element), true);
    await page.keyboard.press("Escape");
    assert.equal(await buddy(page).evaluate(element => document.activeElement === element), true);
    const start = state.requests.length;
    const reply = page.locator(".ops-buddy-reply");
    const listPath = ops + "/devices";
    async function checkList(text, count, expected = {}) {
      const listed = responseFor(page, response => {
        const url = new URL(response.url());
        return matching(response, listPath) && url.searchParams.get("status") === "online" &&
          url.searchParams.get("page") === "1" && Object.entries(expected).every(([key, value]) =>
            url.searchParams.has(key) && (value == null || url.searchParams.get(key) === value));
      });
      const { data, request } = await askBuddy(page, text);
      assert.equal(request.editing, false);
      assert.equal(data.delivery, "auto_navigate");
      assert.equal(data.result.result_status, "READY");
      assert.equal(data.result.totals.device_count, count);
      const list = await listed;
      assert.equal(list.status(), 200);
      assert.equal((await list.json()).total, count);
      await page.waitForURL(url => url.searchParams.get("view") === "devices" && url.searchParams.get("status") === "online" &&
        Object.keys(expected).every(key => url.searchParams.has(key)));
      await reply.getByRole("status").filter({ hasText: new RegExp(`${count}\\s*台`, "u") }).waitFor();
      return data;
    }
    await checkList("有多少台设备在线", 2);
    await page.goto(origin + href("devices", { status: "offline", platform: "android", q: "previous-filter" }));
    await control("/buddy-hide-windows");
    try {
      await checkList("有多少台 windwos 设备在线", 0, { platform: "windows" });
      const params = new URL(page.url()).searchParams;
      assert.equal(params.has("q"), false, "conflicting keyword survived Buddy navigation");
      assert.equal(params.get("platform"), "windows");
    } finally {
      await control("/buddy-restore-windows");
    }
    await checkList("列出东区在线的设备", 1, { org_node_id: null });
    assert.equal(new URL(page.url()).searchParams.has("platform"), false);
    const exactName = "Phase 1 合成设备 A";
    await checkList(`列出设备名“${exactName}”的在线设备`, 1, { name_eq: exactName });
    assert.equal((await page.reload()).status(), 200, "exact list filters broke hard refresh");

    const ambiguous = await askBuddy(page, "有多少台组织“A”的设备在线？");
    assert.equal(ambiguous.data.delivery, "clarify");
    assert.deepEqual(ambiguous.data.options.map(option => option.org_path.join(" / ")).sort(), ["东区 / A", "备用区 / A"]);
    const choice = ambiguous.data.options.find(option => option.org_path[0] === "东区");
    const selected = responseFor(page, response => matching(response, buddyQuery, "POST"));
    await button(reply, `${choice.project_name} · ${choice.org_path.join(" / ")}`).click();
    const selectionResult = await selected;
    assert.equal(selectionResult.status(), 200);
    assert.deepEqual(selectionResult.request().postDataJSON().organization, { project_id: choice.project_id, org_node_id: choice.org_node_id });
    assert.equal((await selectionResult.json()).result.totals.device_count, 1);
    await page.waitForURL(url => url.searchParams.get("org_node_id") === choice.org_node_id);

    await page.goto(origin + href("enrollment", { tab: "register", status: "pending" }));
    const draft = page.getByRole("checkbox", { name: `选择 ${fixture.pendingDeviceID}`, exact: true });
    await draft.check();
    let dialogs = 0;
    const dismiss = async dialog => {
      dialogs++;
      await dialog.dismiss();
    };
    page.on("dialog", dismiss);
    const editingURL = page.url();
    const numeric = await askBuddy(page, "有多少台设备在线？");
    assert.equal(numeric.request.editing, true);
    assert.equal(numeric.data.delivery, "suggest_button");
    await reply.getByRole("status").filter({ hasText: /2\s*台/u }).waitFor();
    await button(reply, "在设备列表查看").waitFor();
    assert.equal(dialogs, 0, "pure numeric question interrupted an editor");
    assert.equal(page.url(), editingURL);
    assert.equal(await page.locator("dialog[open]").count(), 0);
    await button(reply, "在设备列表查看").click();
    await until("draft leave confirmation was not displayed", () => dialogs === 1);
    assert.equal(page.url(), editingURL);
    assert.equal(await draft.isChecked(), true);
    const explicit = await askBuddy(page, "帮我搜一下有多少台设备在线");
    assert.equal(explicit.request.editing, true);
    assert.equal(explicit.data.delivery, "auto_navigate");
    await until("explicit navigation did not ask before leaving", () => dialogs === 2);
    assert.equal(page.url(), editingURL);
    assert.equal(await draft.isChecked(), true);
    page.off("dialog", dismiss);
    await draft.uncheck();

    const outOfScope = "对比华东和华南上周在线率谁下降得更快";
    const handoff = await askBuddy(page, outOfScope);
    assert.equal(handoff.data.delivery, "handoff_to_console");
    assert.ok(!handoff.data.result, "unsupported question carried a query result");
    await button(reply, "在 Agent 控制台继续").click();
    await page.waitForURL(url => url.searchParams.get("view") === "agent" && !url.searchParams.has("id"));
    await composer(page).waitFor();
    assert.equal(await composer(page).inputValue(), outOfScope);
    assert.equal(await buddy(page).isVisible(), false);
    assert.deepEqual(state.requests.slice(start).filter(item => item.method === "POST" &&
      (isAgentPath(item.pathname) || isRecoveryPath(item.pathname))), [], "Buddy created an Agent turn or governance write");
    if (fixture.batch2Ready) {
      const created = responseFor(page, response => matching(response, threads, "POST"));
      const submitted = responseFor(page, response => response.request().method() === "POST" &&
        isAgentPath(new URL(response.url()).pathname) && new URL(response.url()).pathname.endsWith("/queries"));
      await button(page, "发送").click();
      assert.equal((await created).status(), 201);
      const reply = await submitted;
      assert.equal(reply.status(), 200);
      assert.equal(reply.request().postDataJSON().text, outOfScope);
      const result = await reply.json();
      assert.notEqual(result.turn_kind, "ops_run");
      assert.equal(result.result_payload == null, true, "unsupported handoff produced a dataset result");
      await page.waitForURL(url => validID(url.searchParams.get("id")));
      if (result.status === "failed") assert.equal(await composer(page).inputValue(), outOfScope);
      assert.equal(state.requests.slice(start).some(item => item.method === "POST" && item.pathname.endsWith("/turns")), false);
    }
    console.log("JARVIS_BUDDY_BATCH1_CHROME_PASS counts=2 zero=1 organization=1 exact_name=1 clarification=1 editing_suggestion=1 leave_cancel=2 handoff_draft=1 zero_agent_writes=1");
  } finally { await state.close(); }
}

async function checkConsoleTurns(browser) {
  const state = await setup(browser, roles.operator, viewports[0]);
  const { page, requests } = state;
  const id = fixture.history.operator.id;
  const path = threads + "/" + id;
  let changedScope = false;
  const turn = ordinal => page.locator(`[data-turn-ordinal="${ordinal}"]`);
  const summary = ordinal => turn(ordinal).getByRole("article", { name: "设备汇总" });
  const countResult = async (value, total) => {
    assert.equal(value.normalized_query?.action, "aggregate");
    assert.equal(value.result_payload?.totals.device_count, total);
    await summary(value.ordinal).locator(".agent-query-total strong").getByText(String(total), { exact: true }).waitFor();
  };
  const ask = async input => {
    await composer(page).fill(input);
    const response = responseFor(page, result => matching(result, path + "/queries", "POST"));
    await button(page, "发送").click();
    const reply = await response;
    assert.equal(reply.status(), 200);
    return reply.json();
  };
  const filter = (value, field) => value.result_payload?.filters.find(item => item.field === field)?.value;
  const scopedCounts = request => request.pathname === ops + "/catalog/status" && request.searchParams.get("group_by") === "platform";
  const readTimeline = async () => JSON.parse((await protectedGet(state, path + "/turns?limit=20")).toString("utf8")).items;

  try {
    await login(state, agent(id));
    await composer(page).waitFor();
    await button(page, "发起设备恢复调查").waitFor();
    assert.equal(await page.getByLabel(/^目标设备 ID/u).count(), 0);
    assert.equal(await button(page, "只起草恢复提案").count(), 0);

    // 682 three-byte characters plus two ASCII bytes are exactly 2 KiB.
    const queryBoundary = "界".repeat(682) + "ab";
    await composer(page).fill(queryBoundary);
    assert.equal(await button(page, "发送").isEnabled(), true);
    await composer(page).fill(queryBoundary + "c");
    await exactText(page, "查询输入最多 2 KiB（UTF-8），请缩短后发送。").waitFor();
    assert.equal(await composer(page).getAttribute("aria-invalid"), "true");
    assert.equal(await button(page, "发送").isDisabled(), true);

    // Keep a synthetic ops run queued, with no worker control call until
    // both later data cards are rendered and their persisted order is read.
    await button(page, "发起设备恢复调查").click();
    assert.equal(await button(page, "开始调查").isEnabled(), true);
    const opsBoundary = "界".repeat(2730) + "ab";
    await composer(page).fill(opsBoundary);
    assert.equal(await button(page, "开始调查").isEnabled(), true);
    await composer(page).fill(opsBoundary + "c");
    await exactText(page, "调查输入最多 8 KiB（UTF-8），请缩短后发送。").waitFor();
    assert.equal(await button(page, "开始调查").isDisabled(), true);
    await composer(page).fill("离线慢调查校验");
    const slow = await change(page, path + "/turns", "POST", "开始调查", page, 202);
    await stage(page, "QUEUED").waitFor();
    const start = requests.length;
    const all = await ask("现在有多少台设备在线？");
    await countResult(all, 1);
    const table = summary(all.ordinal).getByRole("table", { name: "按系统平台汇总" });
    await table.getByRole("row").filter({ hasText: "未上报或其他" }).waitFor();
    assert.equal(filter(all, "status"), "online");
    const windows = await ask("那 Windows 呢？");
    await countResult(windows, 1);
    assert.equal(filter(windows, "platform"), "windows");
    assert.equal(filter(windows, "status"), "online");
    await stage(page, "QUEUED").waitFor();
    let items = await readTimeline();
    const op = items.find(item => item.run_id === slow.run_id);
    assert.ok(op && op.ordinal < all.ordinal && all.ordinal < windows.ordinal);
    await page.reload();
    await turn(op.ordinal).waitFor();
    await summary(windows.ordinal).waitFor();
    const ordered = await page.locator("[data-turn-ordinal]").evaluateAll(items => items.map(item => Number(item.dataset.turnOrdinal)));
    assert.ok(ordered.indexOf(op.ordinal) < ordered.indexOf(all.ordinal) && ordered.indexOf(all.ordinal) < ordered.indexOf(windows.ordinal));

    const linux = await ask("那 Linux 呢？");
    await countResult(linux, 0);
    assert.equal(filter(linux, "platform"), "linux");
    assert.equal(filter(linux, "status"), "online");
    assert.equal(await summary(linux.ordinal).getByText("替换", { exact: true }).count(), 1);
    assert.equal(await summary(linux.ordinal).getByText("继承自上一轮", { exact: true }).count(), 1);
    const cleared = await change(page, path + "/queries", "POST", "清除设备状态条件", summary(linux.ordinal));
    await countResult(cleared, 0);
    assert.equal(filter(cleared, "status"), undefined);
    assert.equal(filter(cleared, "platform"), "linux");

    const org = await ask("东区有多少设备在线");
    await countResult(org, 1);
    assert.ok(filter(org, "org_node_id"));
    await summary(org.ordinal).getByText(/东区/u).first().waitFor();
    const withoutOrg = await change(page, path + "/queries", "POST", "清除组织条件", summary(org.ordinal));
    assert.equal(filter(withoutOrg, "org_node_id"), undefined);
    assert.equal(filter(withoutOrg, "project_id"), undefined);
    await countResult(withoutOrg, 1);

    const list = await ask("列出东区在线的设备");
    assert.equal(list.normalized_query?.action, "list");
    assert.equal(list.result_payload?.rows[0]?.device_id, fixture.deviceID);
    const detail = turn(list.ordinal).getByRole("article", { name: "设备明细", exact: true });
    await detail.getByRole("table", { name: "设备明细结果" }).getByText(fixture.deviceID, { exact: true }).waitFor();
    const clarify = await ask("有多少台组织“A”的设备在线？");
    assert.equal(clarify.turn_kind, "clarify");
    assert.equal(clarify.display?.clarify_kind, "organization");
    assert.equal(clarify.display?.options.length, 2);
    const choice = clarify.display.options.find(item => item.org_path[0] === "东区");
    const chooser = turn(clarify.ordinal).getByRole("region", { name: "选择目标组织" });
    const resolved = await change(page, path + "/queries", "POST", `${choice.project_name} · ${choice.org_path.join(" / ")}`, chooser);
    await countResult(resolved, 1);

    const android = await ask("Android有多少台?");
    await countResult(android, 0);
    assert.deepEqual(android.result_payload.filters, [{ field: "platform", op: "eq", value: "android" }]);

    const oldIntent = await ask("Android");
    const intent = await ask("Android");
    assert.equal(intent.turn_kind, "clarify");
    assert.equal(intent.display?.clarify_kind, "intent");
    assert.equal(intent.clarification_active, true);
    assert.match(intent.display.message, /Android/u);
    assert.equal(intent.normalized_query, undefined);
    assert.equal(intent.surface, undefined);
    const intentChoice = ordinal => button(turn(ordinal).getByRole("region", { name: "补充查询条件" }), "查看统计总数");
    await page.reload();
    await intentChoice(intent.ordinal).waitFor();
    assert.equal(await intentChoice(intent.ordinal).isEnabled(), true);
    assert.equal(await intentChoice(oldIntent.ordinal).isDisabled(), true);
    const selectedReply = responseFor(page, response => matching(response, path + "/queries", "POST"));
    await intentChoice(intent.ordinal).click();
    const selection = await selectedReply;
    assert.equal(selection.status(), 200);
    const { request_id: choiceRequestID, ...choiceBody } = selection.request().postDataJSON();
    assert.equal(validID(choiceRequestID), true);
    assert.deepEqual(choiceBody, { intent: "query", parent_ordinal: intent.ordinal, option_id: "action:aggregate" });
    const selected = await selection.json();
    await countResult(selected, 0);
    assert.equal(selected.parent_ordinal, intent.ordinal);
    assert.deepEqual(selected.result_payload.filters, [{ field: "platform", op: "eq", value: "android" }]);
    await page.reload();
    await intentChoice(intent.ordinal).waitFor();
    assert.equal(await intentChoice(intent.ordinal).isDisabled(), true);

    await control("/query-shrink");
    changedScope = true;
    const wire = (await protectedGet(state, path + "/turns?limit=20")).toString("utf8");
    await page.reload();
    items = JSON.parse(wire).items;
    for (const ordinal of [all.ordinal, windows.ordinal, linux.ordinal, cleared.ordinal, org.ordinal, withoutOrg.ordinal, list.ordinal,
      resolved.ordinal, android.ordinal, oldIntent.ordinal, intent.ordinal, selected.ordinal]) {
      const hidden = items.find(item => item.ordinal === ordinal);
      assert.equal(hidden?.masked, true);
      for (const field of ["user_input", "result_payload", "normalized_query", "display", "observed_at", "clarification_active"]) {
        assert.equal(hidden[field] == null, true, "masked query delivered " + field);
      }
      await turn(ordinal).getByRole("status").filter({ hasText: /权限已变更/u }).waitFor();
      assert.equal(await summary(ordinal).count(), 0);
      assert.equal(await turn(ordinal).getByRole("article", { name: "设备明细", exact: true }).count(), 0);
    }
    assert.equal(/东区|device_count|org_path/u.test(wire), false, "previous conditions or totals reached the browser");
    await control("/query-restore");
    changedScope = false;
    await page.reload();
    await turn(op.ordinal).waitFor();
    await change(page, path + "/runs/" + slow.run_id + "/cancel", "POST", "取消调查");
    assert.equal(requests.slice(start).some(scopedCounts), false, "console used the deprecated aggregated status route");
    console.log("JARVIS_CONSOLE_BATCH2_CHROME_PASS query=1 inherit=1 zero=1 clear=2 ordered=1 detail=1 clarify=1 intent=1 masked=1 android=1 old_status_route=0");
  } finally {
    if (changedScope) await control("/query-restore");
    await state.close();
  }
}

async function checkStep2Datasets(browser) {
  const state = await setup(browser, roles.operator, viewports[0]);
  const { page } = state;
  const id = fixture.history.operator.id;
  const path = threads + "/" + id;
  const devices = "devices.current";
  const release = "delivery.device_outcomes";
  const health = "telemetry.device_health";
  const faults = "telemetry.fault_events";
  const turn = ordinal => page.locator(`[data-turn-ordinal="${ordinal}"]`);
  const card = (ordinal, name) => turn(ordinal).getByRole("article", { name, exact: true });
  const ask = async (dataset, status = 200) => {
    await composer(page).fill(fixture.step2Inputs[dataset]);
    const posted = responseFor(page, response => matching(response, path + "/queries", "POST"));
    await button(page, "发送").click();
    const response = await posted;
    assert.equal(response.status(), status);
    return response.json();
  };
  const releaseDelayed = Promise.withResolvers();
  let delayedRequest;
  let delayedPayload;
  let delayedFailure;
  let delayedFinished = false;
  let revoked = false;
  const turnsRoute = url => url.pathname === path + "/turns";
  const holdOldTurns = async route => {
    const request = route.request();
    if (request.method() !== "GET" || delayedRequest) return route.fallback();
    delayedRequest = request;
    try {
      // The authenticated browser context supplies the cookie and the
      // protected GET helper preserves the API's same-origin requirement.
      const { pathname, search } = new URL(request.url());
      const body = await protectedGet(state, pathname + search);
      delayedPayload = JSON.parse(body.toString("utf8"));
      await releaseDelayed.promise;
      await route.fulfill({ status: 200, contentType: "application/json", headers: { "Cache-Control": "no-store" }, body });
    } catch (error) {
      // Aborting the stale request is another valid way to discard it.
      if (!delayedPayload || !request.failure()) delayedFailure = error;
    } finally {
      delayedFinished = true;
    }
  };
  try {
    await login(state, agent(id));
    const delivery = await ask(release);
    const snapshot = await ask(health);
    const events = await ask(faults);
    for (const [response, dataset, name, action] of [
      [delivery, release, "发布结果", "list"],
      [snapshot, health, "设备健康快照", "lookup"],
      [events, faults, "故障事件", "list"],
    ]) {
      assert.equal(response.dataset_id, dataset);
      assert.equal(response.normalized_query?.action, action);
      assert.equal(response.result_payload?.rows.length, 1);
      assert.equal(response.result_payload?.rows[0].device_id, fixture.deviceID);
      const article = card(response.ordinal, name);
      await article.waitFor();
      assert.equal(await article.getByRole("button").count(), 0, "reporting cards must contain no device actions");
      assert.equal(await article.getByRole("link").count(), 0, "reporting cards must contain no navigation links");
    }
    assert.equal(delivery.result_payload.rows[0].outcome_status, "installed");
    await card(delivery.ordinal, "发布结果").getByText(fixture.step2ReleaseMarkup, { exact: true }).waitFor();
    assert.equal(await page.locator("#step2-inert-task").count(), 0, "release task name was interpreted as markup");
    assert.equal(events.result_payload.rows[0].fault_id, fixture.step2FaultID);
    assert.equal(events.result_payload.rows[0].severity, "low");
    assert.equal("message_preview" in events.result_payload.rows[0], false);
    await card(events.ordinal, "故障事件").getByText(/原生告警页仅显示高和严重级别/u).waitFor();

    // Buffer a real authorized history response in transit, then let a fresh
    // forbidden POST drive a new snapshot while that earlier response is held.
    await page.route(turnsRoute, holdOldTurns);
    const baseline = await ask(devices);
    await card(baseline.ordinal, "设备汇总").waitFor();
    await until("no authorized pre-revocation history to delay", () => {
      if (delayedFailure) throw delayedFailure;
      return delayedPayload;
    });
    const earlierRelease = delayedPayload.items.find(item => item.ordinal === delivery.ordinal);
    assert.equal(earlierRelease?.result_payload?.rows[0]?.task_name, fixture.step2ReleaseMarkup);

    await control("/step2-release-revoke");
    revoked = true;
    const denial = await ask(release, 403);
    assert.equal(denial.error, "DATASET_FORBIDDEN");
    assert.deepEqual(Object.keys(denial).sort(), ["error", "message"]);
    const masked = turn(delivery.ordinal).getByRole("status").filter({ hasText: /权限已变更/u });
    await masked.waitFor();
    assert.equal(await card(delivery.ordinal, "发布结果").count(), 0);
    await card(snapshot.ordinal, "设备健康快照").waitFor();
    await card(events.ordinal, "故障事件").waitFor();
    await card(baseline.ordinal, "设备汇总").waitFor();
    const history = JSON.parse((await protectedGet(state, path + "/turns?limit=20")).toString("utf8"));
    const hidden = history.items.find(item => item.ordinal === delivery.ordinal);
    assert.equal(hidden?.masked, true);
    for (const field of ["user_input", "result_payload", "normalized_query", "display", "observed_at"]) {
      assert.equal(hidden[field] == null, true, "dataset denial disclosed " + field);
    }

    releaseDelayed.resolve();
    await until("older authorized history request did not settle", () => delayedFinished);
    if (delayedFailure) throw delayedFailure;
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    await masked.waitFor();
    assert.equal(await card(delivery.ordinal, "发布结果").count(), 0, "stale authorized history restored the revoked card");
    const afterDenial = await ask(devices);
    await card(afterDenial.ordinal, "设备汇总").waitFor();
    assert.equal(new URL(page.url()).searchParams.get("id"), id, "dataset denial navigated away from the active session");
    console.log("JARVIS_BATCH3_STEP2A_CHROME_PASS cards=3 literal_markup=1 low_fault=1 dataset_403=1 masked=1 stale_read=1 preserved_session=1");
  } finally {
    releaseDelayed.resolve();
    if (revoked) await control("/step2-release-restore");
    await state.close();
  }
}

const chrome = process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const browser = await chromium.launch({ executablePath: chrome, headless: true,
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync",
    "--disable-features=MediaRouter,OptimizationHints,AutofillServerCommunication",
    "--no-first-run", "--no-proxy-server", "--disable-default-apps",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost"] });
try {
  for (const viewport of viewports) {
    for (const role of [roles.admin, roles.operator, roles.viewer]) {
      const state = await setup(browser, role, viewport);
      try { await checkCell(state); }
      finally { await state.close(); }
    }
  }
  await checkBoundaries(browser);
  if (fixture.buddyReady) await checkBuddy(browser);
  if (fixture.batch2Ready) await checkConsoleTurns(browser);
  if (fixture.batch3Ready) {
    await checkStep2Datasets(browser);
    await control("/batch3-remote-enable");
    try {
      const buddyRemote = await setup(browser, roles.admin, viewports[0]);
      try { await checkBatch3BuddyRemoteDesktop(buddyRemote, () => login(buddyRemote, href("overview"))); }
      finally { await buddyRemote.close(); }
      const agentRemote = await setup(browser, roles.operator, viewports[0]);
      try {
        await checkAgentRemoteDesktop(agentRemote, () => login(agentRemote, agent(fixture.history.operator.id)), control);
        await checkBatch3HybridAndA2UI(agentRemote);
      } finally { await agentRemote.close(); }
    } finally {
      await control("/batch3-remote-disable");
    }
  } else if (fixture.buddyReady) {
    const buddyRemote = await setup(browser, roles.admin, viewports[0]);
    try { await checkBuddyRemoteDesktop(buddyRemote, () => login(buddyRemote, href("overview"))); }
    finally { await buddyRemote.close(); }
  }
  console.log("JARVIS_REMOTE_DESKTOP_BROWSER_PASS");
  // Native Recovery approval and dispatch belong to the protected role. The
  // preceding matrix and dataset paths exercise the separately delegated Agent role.
  const main = await setup(browser, roles.admin, viewports[0]);
  try { await fullFlow(main); }
  finally { await main.close(); }
  assert.equal(checked.cells, 12);
  assert.equal(checked.reconnects, 1);
  assert.equal(checked.ledgers, 5);
  assert.deepEqual(secretCount, { output: 0, external: 0, csp_violations: 0 });
  console.log("W2E_JARVIS_AGENT_CHROME_PASS " + JSON.stringify({ ...checked, ...secretCount }));
} finally {
  await browser.close();
}
