// ============================================================
// render_report.test.ts — S2 统计网页化守卫(ADR-20260613-03)
// ============================================================
// 守卫 render_report 工具:
//   - 预置模板(pie/bar/trend)产出含内联 <svg> 且零远程引用;
//   - 消毒护栏:自由吐 custom_html 含远程脚本/资源 → 产出零远程(反转 guard);
//   - headless 兜底:DEVICEOPS_NO_BROWSER=1 时不弹窗,返回文件路径不报错;
//   - 头号试水 p2p_report:端到端走通(报告数据 → 渲染 → 落临时文件);
//   - SYSTEM_PROMPT 含网页触发规则(render_report + 两步「先查后渲」)。
//
// 反转证明:若 renderReportHtml 不对 custom_html 调 sanitizeHtml,
// 「自由吐含远程资源 → 产出零远程」一条立即 FAIL。
// ============================================================

// 测试环境强制 headless,避免 npm test 真的弹出浏览器窗口。
process.env.DEVICEOPS_NO_BROWSER = "1";

import assert from "node:assert/strict";
import { test } from "node:test";
import { existsSync, readFileSync, unlinkSync } from "node:fs";
import {
  createReportTools,
  renderReportHtml,
  sanitizeHtml,
  hasRemoteReference,
  cleanupOldReports,
} from "@terminal-agent/tools";
import { SYSTEM_PROMPT } from "./prompts.js";

// ─── 预置模板:含内联 SVG 且零远程引用 ─────────────────────
test("pie/bar/trend 模板产出含内联 <svg> 且无远程引用", () => {
  const pie = renderReportHtml({
    title: "各区域设备分布",
    summary: "华东占比最高",
    chart_type: "pie",
    series: [
      { label: "华东", value: 120 },
      { label: "华北", value: 80 },
      { label: "华南", value: 50 },
    ],
  });
  const bar = renderReportHtml({
    title: "故障 TOP",
    summary: "SH-PD-001 故障最多",
    chart_type: "bar",
    series: [
      { label: "SH-PD-001", value: 12 },
      { label: "BJ-PD-002", value: 7 },
    ],
  });
  const trend = renderReportHtml({
    title: "近 7 天命中率",
    summary: "命中率稳步上升",
    chart_type: "trend",
    points: [
      { x: "周一", y: 0.5 },
      { x: "周二", y: 0.6 },
      { x: "周三", y: 0.72 },
    ],
  });

  for (const [name, html] of [["pie", pie], ["bar", bar], ["trend", trend]] as const) {
    assert.ok(html.includes("<svg"), `${name} 应内联 <svg>`);
    assert.ok(!/https?:\/\//i.test(html), `${name} 产出不应含 http(s):// 远程引用`);
    assert.ok(!/<script\b[^>]*\bsrc\b/i.test(html), `${name} 产出不应含 <script src 远程脚本`);
    assert.ok(!hasRemoteReference(html), `${name} 应判定为零远程引用`);
    assert.ok(html.includes("<!DOCTYPE html>"), `${name} 应为自包含 HTML 文档`);
  }
});

// ─── 消毒护栏 + 反转 guard ────────────────────────────────
test("自由吐 custom_html 含远程脚本/资源 → 产出强制零远程(反转 guard)", () => {
  const dirty =
    `<div><script src="https://evil.example.com/x.js"></script>` +
    `<img src="http://tracker.example.com/p.gif">` +
    `<link rel="stylesheet" href="https://cdn.example.com/a.css">` +
    `<p style="background:url(https://cdn.example.com/bg.png)">数据</p></div>`;

  // 前提自证:脏输入确实含远程引用(否则本测试无意义)。
  assert.ok(hasRemoteReference(dirty), "脏输入前提:应含远程引用");

  const html = renderReportHtml({
    title: "自由吐回退",
    summary: "无合适模板时走自由吐",
    chart_type: "custom",
    custom_html: dirty,
  });

  // 消毒后:产出零远程引用。若 renderReportHtml 不消毒 custom_html,此处必 FAIL。
  assert.ok(!/https?:\/\//i.test(html), "消毒后不应残留 http(s)://");
  assert.ok(!/<script\b[^>]*\bsrc\b/i.test(html), "消毒后不应残留 <script src");
  assert.ok(!hasRemoteReference(html), "消毒后应判定为零远程引用");
  // 文本内容「数据」应保留(消毒只去远程引用,不清空正文)。
  assert.ok(html.includes("数据"), "消毒应保留正文文本");
});

test("sanitizeHtml 删除 <script>、外链与 @import,中和远程 url()", () => {
  const out = sanitizeHtml(
    `<script>alert(1)</script><script src="https://x/y.js"></script>` +
      `<style>@import url(https://x/z.css); .a{background:url('//cdn/x.png')}</style>` +
      `<a href="https://x/page">link</a>`
  );
  assert.ok(!/<script/i.test(out), "应删除所有 <script>");
  assert.ok(!/@import/i.test(out), "应删除 @import");
  assert.ok(!hasRemoteReference(out), "应无远程引用");
});

// ─── headless 兜底:不弹窗、返回路径、不报错 ───────────────
test("headless(DEVICEOPS_NO_BROWSER=1)下 render_report 返回文件路径且不报错", async () => {
  const tool = createReportTools().find((t) => t.name === "render_report")!;
  const res: any = await tool.execute("call-1", {
    title: "P2P 省流量报告",
    summary: "近 24 小时 P2P 命中率 62%,省流量约 18.4 GB",
    chart_type: "pie",
    series: [
      { label: "p2p_primary", value: 62 },
      { label: "web_seed_primary", value: 20 },
      { label: "http_fallback", value: 18 },
    ],
    source_tool: "p2p_report",
  });

  assert.equal(res.details.ok, true, "执行应成功");
  assert.equal(res.details.opened, false, "headless 下不应唤起浏览器");
  assert.ok(typeof res.details.path === "string" && res.details.path.endsWith(".html"), "应返回 .html 文件路径");
  assert.ok(existsSync(res.details.path), "HTML 文件应已落盘");

  // 头号试水 p2p_report 端到端:落盘内容应为自包含 SVG 网页、零远程引用。
  const html = readFileSync(res.details.path, "utf-8");
  assert.ok(html.includes("<svg"), "落盘 HTML 应含内联 SVG");
  assert.ok(!hasRemoteReference(html), "落盘 HTML 应零远程引用");

  // 清理本测试产生的临时文件。
  try {
    unlinkSync(res.details.path);
  } catch {
    /* ignore */
  }
});

test("cleanupOldReports 可安全调用并返回数量(不抛错)", () => {
  const n = cleanupOldReports();
  assert.ok(typeof n === "number" && n >= 0, "应返回非负清理数量");
});

// ─── SYSTEM_PROMPT 含网页触发规则 ─────────────────────────
test("SYSTEM_PROMPT 回填了 render_report 网页触发规则", () => {
  assert.ok(SYSTEM_PROMPT.includes("render_report"), "提示词应提及 render_report 工具");
  assert.ok(/可视化|生成网页|打开浏览器/.test(SYSTEM_PROMPT), "提示词应含可视化/网页触发语");
  assert.ok(/先调|两步|拿到结构化数据/.test(SYSTEM_PROMPT), "提示词应说明先查后渲两步");
});
