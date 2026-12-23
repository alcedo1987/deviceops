// ============================================================
// render-report.ts - chat 统计结果静态快照网页化（ADR-20260613-03 S2）
// ============================================================
// 统一渲染工具 render_report：接收上一步统计工具的结构化数据 + 图表类型,
// 渲染**自包含 HTML（内联 SVG,零外部依赖）**→ 写系统临时目录 → 跨平台唤起浏览器。
//
// 设计依据 ADR-20260613-03:
//   D2 预置 SVG 模板(饼/柱/趋势)优先,未命中回退 LLM 自由吐 HTML;
//   D3 统一工具(不给 p2p_report 等加 as_webpage 参数,21 工具语义不污染);
//   D5 内联 SVG,零外部依赖(不引 CDN/图表库);
//   D6 跨平台 open/xdg-open/start + headless 兜底(无浏览器不弹窗,回退文字+路径);
//   D7 临时文件:系统临时目录、固定前缀、会话启动清理、open 仅开本地自生成文件、
//      HTML 不内联外部脚本/远程资源(模板与自由吐共用同一套消毒)。
//
// 安全核心:任何进入 HTML 的内容(尤其自由吐路径)都过 sanitizeHtml —— 删脚本/外链、
// 中和远程引用,最终产出零 http(s):// / <script src>。这是 D2/D7 的焊死护栏。
// ============================================================

import { Type } from "@sinclair/typebox";
import type { AgentTool } from "@mariozechner/pi-agent-core";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { writeFileSync, readdirSync, unlinkSync } from "node:fs";
import { spawn } from "node:child_process";

// 临时文件固定前缀(D7):会话启动清理、open 仅开此前缀文件,路径自控。
export const REPORT_PREFIX = "deviceops-chat-report-";

// ─── HTML 转义 ────────────────────────────────────────────
function esc(s: unknown): string {
  return String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c] as string)
  );
}

// ─── 消毒(D2/D7 焊死护栏)─────────────────────────────────
// 删除脚本/外链资源、中和一切远程引用,确保产出零远程依赖。
// 模板路径(本就内联)过此函数是 no-op;自由吐路径必经此函数,不得绕过。
export function sanitizeHtml(raw: string): string {
  let html = String(raw ?? "");
  // 1. 删除所有 <script>(静态快照无需 JS;远程或内联脚本一律去除)
  html = html.replace(/<script\b[\s\S]*?<\/script>/gi, "");
  html = html.replace(/<script\b[^>]*\/?>/gi, "");
  // 2. 删除外链/可加载远程资源的标签
  html = html.replace(/<link\b[^>]*>/gi, "");
  html = html.replace(/<iframe\b[\s\S]*?<\/iframe>/gi, "");
  html = html.replace(/<iframe\b[^>]*\/?>/gi, "");
  html = html.replace(/<(object|embed|base|applet)\b[^>]*>/gi, "");
  // 3. 去掉 SVG/XML 命名空间声明(xmlns 看似远程 URL,实为命名空间;内联 SVG 无需它)
  html = html.replace(/\s+xmlns(:\w+)?\s*=\s*(["'])https?:\/\/[^"']*\2/gi, "");
  // 4. 中和 src/href 指向远程(http(s) 或协议相对 //host)的引用
  html = html.replace(/\b(src|href)\s*=\s*(["'])(?:https?:)?\/\/[^"']*\2/gi, '$1=$2#blocked$2');
  // 5. 中和 CSS 里的远程 url() 与 @import
  html = html.replace(/url\(\s*(["']?)(?:https?:)?\/\/[^)"']*\1\s*\)/gi, "url($1#blocked$1)");
  html = html.replace(/@import\b[^;]*;/gi, "");
  // 6. 纵深防御兜底:任何残留的 http(s):// 字面量一律中和,保证零远程引用不变量
  html = html.replace(/https?:\/\//gi, "blocked:");
  return html;
}

// 远程引用探测(测试反转 guard 用):有 http(s):// 或带 src 的 <script> 即判为含远程。
export function hasRemoteReference(html: string): boolean {
  return /https?:\/\//i.test(html) || /<script\b[^>]*\bsrc\b/i.test(html);
}

// ─── 内联 SVG 图表模板(D5)─────────────────────────────────
const PALETTE = [
  "#4e79a7", "#f28e2b", "#59a14f", "#e15759", "#76b7b2",
  "#edc948", "#b07aa1", "#ff9da7", "#9c755f", "#bab0ac",
];
const color = (i: number) => PALETTE[i % PALETTE.length];

type Slice = { label: string; value: number };
type Point = { x: string; y: number };

// 饼图:占比/分布(如各区域设备占比、P2P 各路径占比)
function pieSvg(series: Slice[]): string {
  const W = 440, H = 260, cx = 130, cy = 130, r = 100;
  const total = series.reduce((s, d) => s + Math.max(0, Number(d.value) || 0), 0) || 1;
  let angle = -Math.PI / 2;
  const arcs = series
    .map((d, i) => {
      const frac = Math.max(0, Number(d.value) || 0) / total;
      const a2 = angle + frac * 2 * Math.PI;
      const large = frac > 0.5 ? 1 : 0;
      const x1 = cx + r * Math.cos(angle), y1 = cy + r * Math.sin(angle);
      const x2 = cx + r * Math.cos(a2), y2 = cy + r * Math.sin(a2);
      const seg =
        frac >= 0.999
          ? `<circle cx="${cx}" cy="${cy}" r="${r}" fill="${color(i)}"/>`
          : `<path d="M${cx},${cy} L${x1.toFixed(2)},${y1.toFixed(2)} A${r},${r} 0 ${large} 1 ${x2.toFixed(2)},${y2.toFixed(2)} Z" fill="${color(i)}"/>`;
      angle = a2;
      return seg;
    })
    .join("");
  const legend = series
    .map((d, i) => {
      const pct = ((Math.max(0, Number(d.value) || 0) / total) * 100).toFixed(1);
      return `<g transform="translate(280,${28 + i * 22})"><rect width="14" height="14" fill="${color(i)}"/><text x="20" y="12" font-size="13">${esc(d.label)} · ${esc(d.value)} (${pct}%)</text></g>`;
    })
    .join("");
  return `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="饼图">${arcs}${legend}</svg>`;
}

// 柱状图:排行/对比(如各区域设备数、故障 TOP）
function barSvg(series: Slice[]): string {
  const W = 520, H = 300, pad = 44;
  const plotW = W - pad * 2, plotH = H - pad * 2;
  const max = Math.max(1, ...series.map((d) => Number(d.value) || 0));
  const n = Math.max(1, series.length);
  const gap = plotW / n;
  const bars = series
    .map((d, i) => {
      const v = Math.max(0, Number(d.value) || 0);
      const h = (v / max) * plotH;
      const x = pad + i * gap + gap * 0.15;
      const w = gap * 0.7;
      const y = pad + plotH - h;
      return (
        `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${w.toFixed(1)}" height="${h.toFixed(1)}" fill="${color(i)}"/>` +
        `<text x="${(x + w / 2).toFixed(1)}" y="${(y - 5).toFixed(1)}" font-size="12" text-anchor="middle">${esc(d.value)}</text>` +
        `<text x="${(x + w / 2).toFixed(1)}" y="${pad + plotH + 18}" font-size="12" text-anchor="middle">${esc(d.label)}</text>`
      );
    })
    .join("");
  const axis =
    `<line x1="${pad}" y1="${pad + plotH}" x2="${pad + plotW}" y2="${pad + plotH}" stroke="#888"/>` +
    `<line x1="${pad}" y1="${pad}" x2="${pad}" y2="${pad + plotH}" stroke="#888"/>`;
  return `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="柱状图">${axis}${bars}</svg>`;
}

// 趋势图:时间序列(如近 7 天命中率/流量趋势)
function trendSvg(points: Point[]): string {
  const W = 560, H = 300, pad = 44;
  const plotW = W - pad * 2, plotH = H - pad * 2;
  const ys = points.map((p) => Number(p.y) || 0);
  const max = Math.max(1, ...ys);
  const min = Math.min(0, ...ys);
  const span = max - min || 1;
  const n = points.length;
  const xAt = (i: number) => pad + (n <= 1 ? plotW / 2 : (i / (n - 1)) * plotW);
  const yAt = (v: number) => pad + plotH - ((v - min) / span) * plotH;
  const poly = points.map((p, i) => `${xAt(i).toFixed(1)},${yAt(Number(p.y) || 0).toFixed(1)}`).join(" ");
  const dots = points
    .map((p, i) => {
      const px = xAt(i), py = yAt(Number(p.y) || 0);
      return (
        `<circle cx="${px.toFixed(1)}" cy="${py.toFixed(1)}" r="3" fill="${color(0)}"/>` +
        `<text x="${px.toFixed(1)}" y="${(py - 8).toFixed(1)}" font-size="11" text-anchor="middle">${esc(p.y)}</text>` +
        `<text x="${px.toFixed(1)}" y="${pad + plotH + 18}" font-size="11" text-anchor="middle">${esc(p.x)}</text>`
      );
    })
    .join("");
  const axis =
    `<line x1="${pad}" y1="${pad + plotH}" x2="${pad + plotW}" y2="${pad + plotH}" stroke="#888"/>` +
    `<line x1="${pad}" y1="${pad}" x2="${pad}" y2="${pad + plotH}" stroke="#888"/>`;
  return `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="趋势图"><polyline points="${poly}" fill="none" stroke="${color(0)}" stroke-width="2"/>${axis}${dots}</svg>`;
}

// 表格兜底:无图表类型/数据但仍想内嵌结构化数据时,渲染 HTML 表。
function tableHtml(input: any): string {
  const rows: { k: string; v: unknown }[] = [];
  if (Array.isArray(input.series)) {
    for (const d of input.series) rows.push({ k: d.label, v: d.value });
  } else if (Array.isArray(input.points)) {
    for (const p of input.points) rows.push({ k: p.x, v: p.y });
  }
  if (rows.length === 0) return `<p class="empty">（无结构化数据,详见上方摘要）</p>`;
  const trs = rows.map((r) => `<tr><td>${esc(r.k)}</td><td>${esc(r.v)}</td></tr>`).join("");
  return `<table><thead><tr><th>项</th><th>值</th></tr></thead><tbody>${trs}</tbody></table>`;
}

// ─── 渲染完整自包含 HTML 文档 ─────────────────────────────
export function renderReportHtml(input: any): string {
  const title = esc(input?.title || "统计报告");
  const summary = esc(input?.summary || "");
  const ct = String(input?.chart_type || "").toLowerCase();

  let body = "";
  if (ct === "pie" && Array.isArray(input.series) && input.series.length) {
    body = pieSvg(input.series);
  } else if (ct === "bar" && Array.isArray(input.series) && input.series.length) {
    body = barSvg(input.series);
  } else if (ct === "trend" && Array.isArray(input.points) && input.points.length) {
    body = trendSvg(input.points);
  } else if (typeof input?.custom_html === "string" && input.custom_html.trim()) {
    // 未命中预置模板 → LLM 自由吐路径,强制消毒(D2/D7)。
    body = sanitizeHtml(input.custom_html);
  } else {
    body = tableHtml(input);
  }

  const src = input?.source_tool ? `来源工具：${esc(input.source_tool)} · ` : "";
  const doc = `<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif; margin: 0; padding: 28px; color: #222; background: #fafafa; }
  h1 { font-size: 20px; margin: 0 0 8px; }
  .summary { font-size: 14px; line-height: 1.6; color: #444; max-width: 640px; white-space: pre-wrap; }
  .chart { margin: 20px 0; }
  table { border-collapse: collapse; margin: 12px 0; }
  th, td { border: 1px solid #ddd; padding: 6px 14px; font-size: 13px; text-align: left; }
  th { background: #f0f0f0; }
  .empty { color: #888; }
  footer { margin-top: 24px; font-size: 12px; color: #999; }
</style>
</head>
<body>
<h1>${title}</h1>
<p class="summary">${summary}</p>
<div class="chart">${body}</div>
<footer>${src}本页由 chat render_report 本地生成,数据已内嵌,离线可看。</footer>
</body>
</html>`;

  // 全文再过一遍消毒:模板路径为 no-op,确保不变量「零远程引用」对所有路径成立。
  return sanitizeHtml(doc);
}

// ─── 临时文件写入与清理(D7）──────────────────────────────
function reportFilePath(): string {
  const rand = Math.random().toString(36).slice(2, 8);
  return join(tmpdir(), `${REPORT_PREFIX}${Date.now()}-${rand}.html`);
}

export function writeReportFile(html: string): string {
  const path = reportFilePath();
  writeFileSync(path, html, "utf-8");
  return path;
}

// 会话启动时调用:清理系统临时目录里本前缀的旧快照文件,返回清理数量。
export function cleanupOldReports(): number {
  let n = 0;
  try {
    const dir = tmpdir();
    for (const f of readdirSync(dir)) {
      if (f.startsWith(REPORT_PREFIX) && f.endsWith(".html")) {
        try {
          unlinkSync(join(dir, f));
          n++;
        } catch {
          /* 单个删除失败忽略 */
        }
      }
    }
  } catch {
    /* 临时目录不可读则跳过 */
  }
  return n;
}

// ─── 跨平台唤起浏览器 + headless 兜底(D6）─────────────────
// 返回选用的命令;headless（无显示环境或显式禁用）返回 null → 调用方走文字兜底。
function detectOpener(): string | null {
  if (process.env.DEVICEOPS_NO_BROWSER === "1") return null; // 测试/CI/显式禁用
  const platform = process.platform;
  if (platform === "darwin") return "open";
  if (platform === "win32") return "start";
  // Linux/其它:无 DISPLAY/WAYLAND 视为 headless(SSH/服务器),不弹窗。
  if (!process.env.DISPLAY && !process.env.WAYLAND_DISPLAY) return null;
  return "xdg-open";
}

// open 仅打开本地自生成文件(路径来自 writeReportFile,前缀自控)。返回是否已尝试唤起。
export function openInBrowser(filePath: string): boolean {
  const opener = detectOpener();
  if (!opener) return false;
  try {
    const child =
      opener === "start"
        ? spawn("cmd", ["/c", "start", "", filePath], { detached: true, stdio: "ignore" })
        : spawn(opener, [filePath], { detached: true, stdio: "ignore" });
    // 浏览器缺失等异步错误不抛、不崩主进程(soft-fail)。
    child.on("error", () => {});
    child.unref();
    return true;
  } catch {
    return false;
  }
}

// ─── 工具结果包装 ─────────────────────────────────────────
function result(text: string, details: Record<string, unknown>) {
  return { content: [{ type: "text" as const, text }], details };
}

// ─── render_report 统一工具(D3）─────────────────────────────
export function createRenderReportTool(): AgentTool {
  return {
    name: "render_report",
    label: "统计网页渲染",
    description:
      "把上一步统计工具的结构化数据渲染成自包含 HTML 网页(内联 SVG,离线可看)并在浏览器打开。" +
      "用于多维/趋势/分布类统计(监控概览 monitor_status、运行统计 device_stats、P2P 报告 p2p_report、固件分布 firmware_check)" +
      "或用户明确要可视化时。**先调对应统计工具拿数据,再调本工具渲染**。" +
      "chart_type 选 pie(占比/分布)/bar(排行/对比)/trend(时间趋势);" +
      "pie、bar 用 series=[{label,value}],trend 用 points=[{x,y}];无合适模板可用 custom_html 传自包含 HTML 片段(会强制消毒,禁远程资源)。" +
      "summary 必填(文字摘要,无浏览器的环境会回退为纯文字)。本工具不查询、不改任何设备数据。",
    parameters: Type.Object({
      title: Type.String({ description: "网页标题,如「近 7 天 P2P 省流量报告」" }),
      summary: Type.String({ description: "关键结论的文字摘要;headless 无浏览器时回退展示它(必填)" }),
      chart_type: Type.String({ description: "图表类型:pie/bar/trend/table(无图仅表格)" }),
      series: Type.Optional(
        Type.Array(Type.Object({ label: Type.String(), value: Type.Number() }), {
          description: "pie/bar 数据:[{label,value}]",
        })
      ),
      points: Type.Optional(
        Type.Array(Type.Object({ x: Type.String(), y: Type.Number() }), {
          description: "trend 数据:[{x,y}],x 为时间/类目标签",
        })
      ),
      custom_html: Type.Optional(
        Type.String({ description: "未命中预置模板时的自包含 HTML 片段(会强制消毒,禁远程脚本/资源)" })
      ),
      source_tool: Type.Optional(Type.String({ description: "数据来源的统计工具名,如 p2p_report(仅用于页脚标注)" })),
    }),
    async execute(_id: string, input: any) {
      try {
        const html = renderReportHtml(input);
        const filePath = writeReportFile(html);
        const opened = openInBrowser(filePath);
        if (opened) {
          return result(
            `已生成统计网页并在浏览器打开：${filePath}\n\n摘要：${input.summary || "（无）"}`,
            { ok: true, path: filePath, opened: true }
          );
        }
        // headless 兜底(D6):不弹窗,回退文字摘要 + 打印 HTML 路径。
        return result(
          `当前环境无法自动打开浏览器(可能是 headless/SSH)。已生成网页文件,可手动打开：\n${filePath}\n\n摘要：${input.summary || "（无）"}`,
          { ok: true, path: filePath, opened: false }
        );
      } catch (e: any) {
        return result(`生成统计网页失败：${e?.message || e}`, { ok: false });
      }
    },
  };
}

// 统计网页渲染工具集(ADR-20260613-03 S2),目前仅 render_report 一个统一工具。
export function createReportTools(): AgentTool[] {
  return [createRenderReportTool()];
}
