import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { governance, preview, roles } from "./phase1-fixtures.mjs";
import { login } from "./phase1-flows.mjs";

const origin = process.env.JARVIS_COLLECTION_ORIGIN;
const thread = process.env.JARVIS_COLLECTION_THREAD;
const password = process.env.JARVIS_COLLECTION_PASSWORD;
const chrome = process.env.CHROME_PATH;
const feedbackEnabled = process.env.JARVIS_COLLECTION_FEEDBACK === "1";
assert.match(origin ?? "", /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/u);
assert.match(thread ?? "", /^[0-9a-f-]{36}$/u);
assert.ok(password && chrome, "requires the isolated Go and Chrome fixture");

const path = `${governance}/agent/threads/${thread}`;
const url = `${preview}?view=agent&id=${thread}`;
const button = (scope, name) => scope.getByRole("button", {name, exact: true});
const browser = await chromium.launch({executablePath: chrome, headless: true});
const context = await browser.newContext({viewport: {width: 1280, height: 800}, serviceWorkers: "block"});
const page = await context.newPage();
const external = [];
const queryRequests = [];
const feedbackRequests = [];
let releaseFeedback;
const feedbackWait = new Promise(resolve => { releaseFeedback = resolve; });
await context.route("**/*", async route => {
  const destination = new URL(route.request().url());
  if (destination.origin === origin) {
    if (route.request().method() === "PUT" && destination.pathname.endsWith("/feedback")) await feedbackWait;
    return route.continue();
  }
  external.push(destination.origin);
  return route.abort();
});
page.on("request", request => {
  if (new URL(request.url()).pathname === `${path}/queries` && request.method() === "POST") {
    queryRequests.push(request.postDataJSON());
  }
  if (request.method() === "PUT" && new URL(request.url()).pathname.endsWith("/feedback")) {
    feedbackRequests.push({pathname: new URL(request.url()).pathname, body: request.postDataJSON()});
  }
});
page.setDefaultTimeout(12_000);

const turn = ordinal => page.locator(`[data-turn-ordinal="${ordinal}"]`);
async function submit(action) {
  const response = page.waitForResponse(reply => new URL(reply.url()).pathname === `${path}/queries` && reply.request().method() === "POST");
  response.catch(() => {});
  await action();
  const reply = await response;
  assert.equal(reply.status(), 200);
  return reply.json();
}

try {
  await login({origin, password, fixture: {users: {operator: process.env.JARVIS_COLLECTION_USER}}, context, page, role: roles.operator}, url);
  const composer = page.getByRole("textbox", {name: "输入运维指令", exact: true});
  const ask = async text => {
    await composer.fill(text);
    return submit(() => button(page, "发送").click());
  };
  const online = await ask("在线有多少台设备？");
  assert.equal(online.result_payload.totals.device_count, 0);
  const total = await ask("一共有多少台设备？");
  assert.equal(total.result_payload.totals.device_count, 39);
  const aggregate = turn(total.ordinal).getByRole("article", {name: "设备汇总"});
  await aggregate.getByText(/本次范围内的设备均归入“未上报或其他”。/u).waitFor();
  await aggregate.getByRole("link", {name: "查看未上报或其他设备", exact: true}).waitFor();

  const explanation = await ask("这些设备没有系统平台类型吗？");
  assert.equal(explanation.display.explanation.source_ordinal, total.ordinal);
  assert.equal(explanation.recommendation_active, true);
  const bubble = turn(explanation.ordinal).getByRole("article", {name: "Jarvis 结果说明"});
  await bubble.getByText("基于上一轮结果说明", {exact: true}).waitFor();
  const recommended = button(bubble, "查看未上报或其他设备");
  assert.equal(await recommended.isEnabled(), true);
  await page.setViewportSize({width: 390, height: 844});
  const viewport = await bubble.boundingBox();
  assert.ok(viewport && viewport.x >= 0 && viewport.x + viewport.width <= 390);
  const feedback = bubble.getByRole("group", {name: "说明反馈"});
  const feedbackPath = `${path}/turns/${explanation.ordinal}/feedback`;
  if (feedbackEnabled) {
    assert.equal(explanation.feedback_allowed, true);
    assert.equal(explanation.feedback_value, undefined);
    const helpful = button(feedback, "有帮助");
    const notHelpful = button(feedback, "没解决");
    await helpful.waitFor();
    assert.equal(await helpful.getAttribute("aria-pressed"), "false");
    const response = page.waitForResponse(reply => new URL(reply.url()).pathname === feedbackPath && reply.request().method() === "PUT");
    response.catch(() => {});
    await helpful.evaluate(el => { el.click(); el.click(); });
    await bubble.getByText("正在提交反馈…", {exact: true}).waitFor();
    assert.equal(await helpful.isDisabled(), true);
    assert.equal(await notHelpful.isDisabled(), true);
    releaseFeedback();
    const reply = await response;
    assert.equal(reply.status(), 200);
    assert.deepEqual(await reply.json(), {value: "helpful"});
    await bubble.getByText("已记录", {exact: true}).waitFor();
    assert.equal(await helpful.getAttribute("aria-pressed"), "true");
    assert.equal(await notHelpful.getAttribute("aria-pressed"), "false");
  } else {
    assert.equal(explanation.feedback_allowed, undefined);
    assert.equal(await feedback.count(), 0);
  }
  const details = await submit(() => recommended.click());
  assert.equal(details.parent_ordinal, explanation.ordinal);
  assert.equal(details.ordinal, explanation.ordinal + 1);
  assert.equal(details.normalized_query.action, "list");
  assert.equal(details.result_payload.totals.device_count, 39);
  await turn(details.ordinal).getByRole("table", {name: "设备明细结果"}).waitFor();
  assert.equal(await recommended.isDisabled(), true);
  if (feedbackEnabled) {
    await page.reload();
    await bubble.getByText("已记录", {exact: true}).waitFor();
    assert.equal(await button(feedback, "有帮助").getAttribute("aria-pressed"), "true");
  }
  assert.deepEqual(feedbackRequests, feedbackEnabled ? [{pathname: feedbackPath, body: {value: "helpful"}}] : []);
  assert.deepEqual(queryRequests.map(request => request.recommendation_id), [undefined, undefined, undefined, "unknown_platform_list"]);
  assert.deepEqual(external, []);
  console.log(`PASS: 0/39/A explanation/recommendation, desktop and 390px viewports, historical disablement, feedback ${feedbackEnabled ? "enabled and replayed" : "off"}, no external requests`);
} finally {
  releaseFeedback();
  await browser.close();
}
