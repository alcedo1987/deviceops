import assert from "node:assert/strict";
import { test } from "node:test";
import { createDashboardTools, dashboardRequestURL, apiBaseUrl } from "@terminal-agent/tools";
import { SYSTEM_PROMPT } from "./prompts.js";

process.env.DEVICEOPS_NO_BROWSER = "1";
function tool() {
  return createDashboardTools().find((t) => t.name === "open_dashboard")!;
}

test("open_dashboard delegates consent to the same-origin browser, without using API credentials", async t => {
  const fetch = t.mock.method(globalThis, "fetch", async () => { throw Error("unexpected API call"); });
  const res: any = await tool().execute("call", {});
  assert.equal(res.details.url, apiBaseUrl + "/dashboard/share-request?page=tasks");
  assert.equal(fetch.mock.callCount(), 0);
  assert.match(res.content[0].text, /登录并确认/);
  assert.equal(res.details.expires_in_seconds, undefined);
});

test("dashboard page names cannot inject redirects or grant parameters", () => {
  for (const name of ["p2p", "enrollments", "enrollment-keys", "tasks"]) {
    assert.equal(dashboardRequestURL("https://example.test/", name), "https://example.test/dashboard/share-request?page=" + name);
  }
  assert.equal(dashboardRequestURL(apiBaseUrl, "p2p&grant=abc"), apiBaseUrl + "/dashboard/share-request?page=tasks");
});

test("headless returns a public request URL without a share nonce", async () => {
  const res: any = await tool().execute("call", {page:" P2P "});
  assert.equal(res.details.opened, false);
  assert.match(res.content[0].text, /请手动打开/);
  assert.equal(res.details.url, apiBaseUrl + "/dashboard/share-request?page=p2p");
});

test("global bandwidth still requires explicit login", async () => {
  const res: any = await tool().execute("call", {page:"bandwidth"});
  assert.equal(res.details.ok, false);
  assert.equal(res.details.url, undefined);
});

test("refuse malformed or credential-bearing base URLs", () => {
  for (const url of ["file:///tmp", "bad", "https://u:p@example.test", "https://example.test/?token=X", "https://example.test/#fragment"])
    assert.throws(() => dashboardRequestURL(url, "tasks"));
});

test("SYSTEM_PROMPT 含实时/大屏→open_dashboard 分流且与 render_report 边界清晰", () => {
  assert.ok(SYSTEM_PROMPT.includes("open_dashboard"), "提示词应提及 open_dashboard 工具");
  assert.ok(/实时|大屏|监控大盘|挂着看|盯着/.test(SYSTEM_PROMPT), "提示词应含实时/大屏触发语");
  // 静 vs 动边界:同段须同时点名 render_report 与 open_dashboard 区分
  assert.ok(
    SYSTEM_PROMPT.includes("render_report") && /区别|静态快照|实时自刷新|持续/.test(SYSTEM_PROMPT),
    "提示词应说清 render_report(静态)与 open_dashboard(实时)边界"
  );
  assert.ok(
    SYSTEM_PROMPT.includes("enrollments") && /viewer 只读|operator\+ 登录态/.test(SYSTEM_PROMPT),
    "提示词应说明注册审批深链与 operator 登录边界"
  );
});

test("open_dashboard 描述包含注册审批页和 operator 登录边界", () => {
  const desc = String(tool().description);
  assert.ok(desc.includes("enrollments") && desc.includes("enrollment-keys"), "工具描述应列出注册审批/装机密钥页");
  assert.ok(/operator\+ 登录态|短时 viewer 只读|RBAC/.test(desc), "工具描述应说明深链只读、审批需 operator 登录");
});
