import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const origin = process.env.UI_FIXTURE_ORIGIN;
assert.match(origin, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
const preview = "/dashboard/recovery-preview";
const api = "/api/v1/ops/recovery";
const controls = "/dashboard/case-preview-fixture";
const controlURL = origin + controls;
const controlButtons = {
  withdraw: "模拟案例撤回",
  deny: "模拟案例读取失权",
  drift: "模拟案例版本漂移",
  reset: "重置演示",
};
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
    "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
const applicable = "演示进程停止，环回连接被拒";
const inspectable = "应用在线，但环回探针超时";

async function checkCases(width, height) {
  const context = await browser.newContext({ viewport: { width, height }, serviceWorkers: "block" });
  const external = [], errors = [], expectedErrors = [], sockets = [];
  let expectedResponse;
  try {
    await context.route("**/*", route => {
      if (new URL(route.request().url()).origin === origin) return route.continue();
      external.push(route.request().url());
      return route.abort();
    });
    const page = await context.newPage();
    page.on("pageerror", error => errors.push(error.message));
    page.on("console", message => {
      if (message.type() !== "error") return;
      const match = expectedResponse && message.location().url.startsWith(origin + api + "/" + expectedResponse.event + "/cases?") &&
        message.text().startsWith("Failed to load resource:") && message.text().includes(String(expectedResponse.status));
      (match ? expectedErrors : errors).push(message.text());
    });
    page.on("websocket", socket => sockets.push(socket.url()));

    const panel = page.getByRole("complementary", { name: "案例建议", exact: true });
    const heading = name => panel.getByRole("heading", { name, exact: true });
    const card = name => panel.getByRole("article", { name, exact: true });
    const refresh = panel.getByRole("button", { name: "刷新案例", exact: true });
    const inspect = page.getByRole("dialog", { name: "Inspect · 当前证据" });
    const detail = page.getByRole("article", { name: "恢复事件详情" });
    const controlPage = await context.newPage();
    const simulated = new Set();
    const checkControlState = () => controlPage.getByText(
      "撤回：" + simulated.has("withdraw") + " · 读取失权：" + simulated.has("deny") + " · 版本漂移：" + simulated.has("drift"),
      { exact: true },
    ).waitFor();
    const toggle = async action => {
      const post = controlPage.waitForResponse(response =>
        response.url() === controlURL && response.request().method() === "POST").then(async response => {
        assert.equal(response.status(), 303, controlButtons[action] + " must redirect after native form submission");
        assert.equal(response.headers().location, controls);
        assert.equal(await response.request().headerValue("origin"), origin);
      });
      const redirected = controlPage.waitForResponse(response =>
        response.url() === controlURL && response.request().method() === "GET" &&
        response.request().redirectedFrom()?.method() === "POST");
      const [, landing] = await Promise.all([
        post,
        redirected,
        controlPage.getByRole("button", { name: controlButtons[action], exact: true }).click(),
      ]);
      assert.equal(landing.status(), 200);
      if (action === "reset") simulated.clear();
      else simulated.add(action);
      await checkControlState();
    };
    async function checkCrossOriginPost() {
      // A different port is cross-origin but same-site, so Chrome sends the session cookie.
      const source = new URL(origin);
      source.port = source.port === "51001" ? "51002" : "51001";
      source.pathname = "/test-cross-origin-form";
      await controlPage.route(source.href, route => route.fulfill({
        contentType: "text/html; charset=utf-8",
        body: `<form method="post" action="${controlURL}"><button name="action" value="withdraw">跨源提交</button></form>`,
      }));
      await controlPage.goto(source.href);
      const [rejected] = await Promise.all([
        controlPage.waitForResponse(response => response.url() === controlURL && response.request().method() === "POST"),
        controlPage.getByRole("button", { name: "跨源提交", exact: true }).click(),
      ]);
      assert.equal(rejected.status(), 403);
      assert.equal(await rejected.request().headerValue("origin"), source.origin);
      await controlPage.getByText("forbidden", { exact: true }).waitFor();
      assert.equal((await controlPage.goto(controlURL)).status(), 200);
      await checkControlState();
    }
    const open = event => page.goto(origin + preview + "?event_id=" + event);
    const checkFit = async () => {
      const dimensions = await page.evaluate(() => {
        const selectors = ".case-panel, .case-card, .case-compare-row, .case-inspect-dialog[open]";
        return {
          viewport: innerWidth,
          page: Math.max(document.documentElement.scrollWidth, document.body.scrollWidth),
          overflowing: [...document.querySelectorAll(selectors)].filter(node => {
            if (!node.getClientRects().length) return false;
            const rect = node.getBoundingClientRect();
            return node.scrollWidth > node.clientWidth + 1 || rect.left < -1 || rect.right > innerWidth + 1;
          }).length,
        };
      });
      assert.equal(dimensions.viewport, width);
      assert.ok(dimensions.page <= width && dimensions.overflowing === 0, JSON.stringify(dimensions));
    };

    const destination = preview + "?event_id=case-applicable";
    await page.goto(origin + "/login?redirect=" + encodeURIComponent(destination));
    await page.locator('input[name="username"]').fill("demo-operator");
    await page.locator('input[name="password"]').fill("DeviceOps-Demo-1101");
    const appResponse = page.waitForResponse(response => response.url() === origin + destination && response.status() === 200);
    await page.getByRole("button", { name: "登录", exact: true }).click();
    const headers = (await appResponse).headers();
    assert.equal(headers["cache-control"], "no-store");
    assert.equal(headers["referrer-policy"], "no-referrer");
    assert.match(headers["content-security-policy"], /connect-src 'self'/);
    const controlsResponse = await controlPage.goto(controlURL);
    assert.equal(controlsResponse.status(), 200);
    await toggle("reset");
    await checkCrossOriginPost();
    await card(applicable).waitFor();
    await card(applicable).getByText("适用", { exact: true }).waitFor();
    await card(applicable).getByText("证据等级").waitFor();
    await card(applicable).getByText("相似排序").waitFor();
    await card(applicable).getByText("查看条件对比", { exact: true }).click();
    await card(applicable).getByText("一致", { exact: true }).first().waitFor();
    assert.equal(await card(applicable).getByRole("button", { name: "打开 inspect" }).count(), 0);
    const rectangles = await Promise.all([detail.boundingBox(), panel.boundingBox()]);
    const [detailBox, panelBox] = rectangles;
    assert(width === 1440 ? panelBox.x >= detailBox.x + detailBox.width : panelBox.y >= detailBox.y + detailBox.height);
    await page.getByRole("button", { name: "案例建议", exact: true }).click();
    await page.waitForFunction(() => {
      const panel = document.activeElement;
      return panel?.id === "case-suggestions" && getComputedStyle(panel).outlineWidth === "2px" &&
        panel.getBoundingClientRect().top < innerHeight;
    });
    await checkFit();

    await open("case-inspect");
    await card(inspectable).getByText("仅供排查", { exact: true }).waitFor();
    await card(inspectable).getByText("查看条件对比", { exact: true }).click();
    await card(inspectable).getByText("有差异", { exact: true }).first().waitFor();
    await card(inspectable).getByText("案例预期", { exact: true }).first().waitFor();
    await card(inspectable).getByRole("button", { name: "打开 inspect", exact: true }).click();
    await inspect.getByRole("heading", { name: "已记录的证据", exact: true }).waitFor();
    await inspect.getByText("fixture-scope", { exact: true }).waitFor();
    await inspect.getByRole("heading", { name: "仍缺少的证据", exact: true }).waitFor();
    await inspect.getByText("独立健康 SHA-256", { exact: true }).waitFor();
    await checkFit();
    await page.keyboard.press("Escape");
    await inspect.waitFor({ state: "detached" });

    const next = page.getByRole("button", { name: /合成事件 · 缺少独立健康观察/ });
    await next.click();
    await heading("暂无合格案例").waitFor();
    await panel.getByRole("button", { name: "查看当前证据", exact: true }).click();
    await inspect.getByText("等待独立观察人提交健康证据", { exact: false }).waitFor();
    await inspect.getByText("暂无记录", { exact: true }).waitFor();
    await inspect.getByRole("button", { name: "关闭", exact: true }).click();
    await checkFit();
    await page.goBack();
    await card(inspectable).waitFor();
    assert.equal(await panel.locator("details[open]").count(), 0);
    assert.equal(await inspect.count(), 0);
    await page.goForward();
    await heading("暂无合格案例").waitFor();
    await page.reload();
    await heading("暂无合格案例").waitFor();

    await open("case-withdraw");
    await card(applicable).getByText("查看条件对比", { exact: true }).click();
    await card(inspectable).getByRole("button", { name: "打开 inspect", exact: true }).click();
    await inspect.waitFor();
    await toggle("withdraw");
    await page.evaluate(() => dispatchEvent(new Event("focus")));
    await panel.getByText("案例已撤回或失效", { exact: true }).waitFor();
    assert.equal(await card(applicable).count(), 0);
    assert.equal(await panel.locator("details[open]").count(), 0);
    assert.equal(await inspect.count(), 0);
    await card(inspectable).waitFor();
    await refresh.click();
    await card(inspectable).waitFor();
    assert.equal(await card(applicable).count(), 0);
    await page.reload();
    await card(inspectable).waitFor();
    assert.equal(await card(applicable).count(), 0);
    await checkFit();

    await open("case-access");
    await card(applicable).waitFor();
    expectedResponse = { event: "case-access", status: 404 };
    await toggle("deny");
    await refresh.click();
    await panel.getByText("当前会话无法读取案例", { exact: true }).waitFor();
    assert.equal(await panel.getByRole("article").count(), 0);
    await detail.getByRole("heading", { name: "恢复时间线" }).waitFor();
    await detail.getByRole("button", { name: "核对提案原件", exact: true }).click();
    await page.getByRole("dialog").getByText("SHA-256 匹配").waitFor();
    await page.getByRole("dialog").getByRole("button", { name: "关闭", exact: true }).click();
    await page.reload();
    await panel.getByText("当前会话无法读取案例", { exact: true }).waitFor();
    assert.equal(await panel.getByRole("article").count(), 0);

    expectedResponse = undefined;
    await open("case-version");
    await card(applicable).waitFor();
    const detailResponse = await context.request.get(origin + api + "/case-version");
    const version = (await detailResponse.json()).proposal_sha;
    const caseURL = origin + api + "/case-version/cases?version=" + version;
    const success = await context.request.get(caseURL);
    assert.equal(success.status(), 200);
    assert.equal(success.headers()["cache-control"], "no-store");
    const blocked = await context.request.get(caseURL, { headers: { "Sec-Fetch-Site": "cross-site" } });
    assert.equal(blocked.status(), 403);
    expectedResponse = { event: "case-version", status: 409 };
    await toggle("drift");
    await refresh.click();
    await panel.getByText("案例所引用的事件版本已变化", { exact: true }).waitFor();
    assert.equal(await card(applicable).count(), 0);
    await panel.getByRole("button", { name: "刷新当前事件", exact: true }).waitFor();
    await detail.getByRole("heading", { name: "恢复时间线" }).waitFor();
    await page.goto(origin + preview + "?event_id=case-version&version=" + "f".repeat(64));
    await panel.getByText("案例所引用的事件版本已变化", { exact: true }).waitFor();
    await toggle("reset");
    expectedResponse = undefined;
    await panel.getByRole("button", { name: "刷新当前事件", exact: true }).click();
    await card(applicable).waitFor();
    await checkFit();

    assert.deepEqual(await page.evaluate(() => [localStorage.length, sessionStorage.length]), [0, 0]);
    assert.deepEqual({ external, errors, sockets }, { external: [], errors: [], sockets: [] });
    console.log(JSON.stringify({ width, height, nativeFormActions: 4, crossOriginFormStatus: 403,
      horizontalOverflow: 0, unhandledErrors: 0, externalRequests: 0,
      expectedHTTPDenials: expectedErrors.length, states: ["applicable", "inspect", "empty", "withdrawn", "access-lost", "version-changed"] }));
  } finally {
    await context.close();
  }
}

try {
  for (const [width, height] of [[1440, 960], [390, 844]]) await checkCases(width, height);
} finally {
  await browser.close();
}
