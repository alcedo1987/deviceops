import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { RefreshCw } from "lucide-react";
import { candidatePacket, diagnosticGroups, previousCardLabels, readJarvisStats, statsWindows } from "../../jarvis-stats-client.mjs";
import { Overlay } from "../../shared/OverlayHost.jsx";
import "./agent-stats.css";

const integer = new Intl.NumberFormat("zh-CN");
const percent = new Intl.NumberFormat("zh-CN", { style: "percent", minimumFractionDigits: 1, maximumFractionDigits: 1 });
const isoDate = time => new Date(time).toISOString().slice(0, 10);
const initialWindow = { kind: "day", offset: 0 };
const messages = {
  loading: "正在读取所选窗口的统计。",
  success: "已获取所选窗口的统计。",
  empty: "所选窗口没有观测样本。",
  withheld: "所选窗口没有可公布的观测总数。空窗与小样本在严格隐私模式下无法区分。",
  budget: "统计超过扫描或时间预算。可刷新重试，或切换到较短的完整窗口。",
  forbidden: "当前账号无权读取统计，正在重新核验权限。",
  unauthenticated: "登录会话已失效，请重新登录。",
  network: "网络异常，暂时无法读取统计。",
  unavailable: "统计服务暂不可用，请刷新重试。",
  "invalid-window": "统计窗口已超出可用范围，请重新选择或刷新当前选项。",
};

function windowRange(start, end, timeZone) {
  const options = {
    year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
    timeZoneName: "longOffset", hourCycle: "h23",
  };
  let format;
  try {
    format = new Intl.DateTimeFormat("zh-CN", { ...options, timeZone });
  } catch (error) {
    if (!(error instanceof RangeError) || timeZone === "UTC") throw error;
    timeZone = "UTC";
    format = new Intl.DateTimeFormat("zh-CN", { ...options, timeZone });
  }
  return { timeZone, text: format.format(start) + " → " + format.format(end) };
}

function WindowControls({ selection, windows, report, busy, accessFailed, onSelect, onRefresh }) {
  const current = report ?? windows[selection.offset];
  const local = current && windowRange(current.start, current.end, new Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC");
  return <section className="agent-stats-window" aria-label="统计时间窗口">
    <div className="agent-stats-toolbar">
      <div className="agent-stats-modes" role="group" aria-label="统计窗口周期">
        {[["day", "按日"], ["week", "按周"]].map(([kind, label]) =>
          <button type="button" key={kind} className="agent-stats-button" data-stats-window={kind} disabled={accessFailed}
            aria-pressed={selection.kind === kind} onClick={() => { if (kind !== selection.kind) onSelect({ kind, offset: 0 }); }}>{label}</button>)}
      </div>
      <label className="agent-stats-window-select"><span>选择窗口</span>
        <select data-stats-offset disabled={accessFailed} value={selection.offset}
          onChange={event => onSelect({ kind: selection.kind, offset: Number(event.currentTarget.value) })}>
          {windows.map(({ offset, start, end }) => <option key={offset} value={offset}>
            {selection.kind === "day" ? isoDate(start) : isoDate(start) + " 至 " + isoDate(end)}{offset === 0 ? " · 最近" : ""}
          </option>)}
        </select>
      </label>
      <button className="agent-stats-button agent-stats-refresh" type="button" data-stats-refresh aria-disabled={busy || accessFailed}
        onClick={onRefresh}><RefreshCw size={16} aria-hidden="true"/>刷新</button>
    </div>
    {current && <dl className="agent-stats-times">
      <div><dt>UTC</dt><dd>{windowRange(current.start, current.end, "UTC").text}</dd></div>
      <div><dt>本地 · {local.timeZone}</dt><dd>{local.text}</dd></div>
    </dl>}
    <p className="agent-stats-note">{selection.kind === "day" ? "完整 UTC 日" : "完整 UTC ISO 周（周一起算）"}，含开始、不含结束。
      {report ? "" : "以上为所请求的范围。"} 统计保留近 30 天。</p>
    <p className="agent-stats-note">刷新会重新请求。服务器在同一权限版本下可能复用 30 秒内的缓存。</p>
  </section>;
}

function Metric({ id, display, missing, hint }) {
  return <>
    <strong className={display === null ? "agent-stats-unpublished" : undefined} data-stats-metric={id}>{display ?? missing}</strong>
    {hint && <span className="agent-stats-metric-hint">{hint}</span>}
  </>;
}

function MetricCard({ label, description, children }) {
  return <article className="agent-stats-card">
    <h3>{label}</h3>{children}
    <p>{description}</p>
  </article>;
}

function Summary({ report }) {
  const missingCount = report.strict ? "未公布" : "无该项";
  const missingRate = report.strict ? "未公布" : "无分母";
  const number = field => <Metric id={field} display={report.counts[field] === null ? null : integer.format(report.counts[field])} missing={missingCount}/>;
  function rate(field) {
    const value = report.rates[field];
    return <Metric id={field} display={value ? percent.format(value.numerator / value.denominator) : null} missing={missingRate}
      hint={value ? integer.format(value.numerator) + " / " + integer.format(value.denominator) : null}/>;
  }
  function feedback(field) {
    const vote = report.dimensions.feedback.find(row => row.code === field);
    return <Metric id={field} display={vote ? integer.format(vote.count) : null} missing={missingCount}/>;
  }
  return <section className="agent-stats-section" aria-labelledby="agent-stats-kpis">
    <h2 id="agent-stats-kpis">窗口概览</h2>
    <div className="agent-stats-kpis">
      <MetricCard label="观测总轮次" description="包含有效观测的已结束轮次">{number("total")}</MetricCard>
      <MetricCard label="模板命中率" description="路线 A 送达 / 解释轮次">{rate("template_hit")}</MetricCard>
      <MetricCard label="路线 B 占比" description="B 决策 / A 与 B 决策">{rate("b_share")}</MetricCard>
      <MetricCard label="B 硬安检拦截率" description="B 四类硬拦截 / B 决策">{rate("guard_rate")}</MetricCard>
      <MetricCard label="路线 B 送达" description="按 B 决策统计最终交付">
        <dl className="agent-stats-paired">
          <div><dt>直接送达</dt><dd>{number("b_delivered")}</dd></div>
          <div><dt>安全降级</dt><dd>{number("b_safe_fallback")}</dd></div>
        </dl>
      </MetricCard>
      <MetricCard label="零调模兜底" description="首次未调模且交付安全兜底">{number("zero_model_fallback")}</MetricCard>
      <MetricCard label="反馈率" description="有效投票 / 可反馈轮次">{rate("feedback_rate")}</MetricCard>
      <MetricCard label="反馈分布" description="未投票轮次不计入反馈分布">
        <dl className="agent-stats-paired">
          <div><dt>有帮助</dt><dd>{feedback("helpful")}</dd></div>
          <div><dt>没解决</dt><dd>{feedback("not_helpful")}</dd></div>
        </dl>
      </MetricCard>
    </div>
  </section>;
}

function DiagnosticField({ heading, rows, strict }) {
  return <div className="agent-stats-field">
    <h4>{heading}</h4>
    {rows.length > 0 ? <ul>
      {rows.map(({ code, label, count }) => <li key={code}>
        <div className="agent-stats-diag-label"><span>{label}</span><code>{code}</code></div>
        <svg viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">
          <rect width="100" height="6" rx="2" className="agent-stats-track"/>
          <rect width={rows[0].count ? count * 100 / rows[0].count : 0} height="6" rx="2" className="agent-stats-fill"/>
        </svg>
        <strong>{integer.format(count)}</strong>
      </li>)}
    </ul> : <p className="agent-stats-note">{strict ? "无可公布条目" : "无条目"}</p>}
  </div>;
}

function Diagnostics({ report }) {
  return <section className="agent-stats-section" aria-labelledby="agent-stats-diagnostics">
    <div className="agent-stats-section-title">
      <h2 id="agent-stats-diagnostics">M2 四段诊断</h2>
      <p className="agent-stats-note">条形按同一字段的可见最大值缩放。</p>
    </div>
    <div className="agent-stats-diagnostics">
      {diagnosticGroups.map(([title, ...fields]) => <article key={title} className="agent-stats-card" data-stats-diagnostic>
        <h3>{title}</h3>
        {fields.map(([field, label]) => <DiagnosticField key={field} heading={label} rows={report.dimensions[field]} strict={report.strict}/>)}
      </article>)}
    </div>
  </section>;
}

const coverageLabels = {
  covered: "已覆盖 · 须满足模板条件",
  candidate: "待沉淀",
  review_scope: "条件待复核",
  excluded: "超出能力边界",
  ignored: "已标记忽略",
  unknown: "覆盖未知",
};
const signalLabels = {
  safe_fallback_high: "安全降级偏高",
  not_helpful_high: "负反馈偏高",
  b_delivery_high: "路线 B 送达偏高",
};

function ContextDistribution({ counts, strict }) {
  if (!counts) return <p className="agent-stats-note">{strict ? "未知或未公布" : "未知"}</p>;
  return <ul className="agent-stats-context" aria-label="前序卡片分布">
    {Object.entries(previousCardLabels).filter(([kind]) => Object.hasOwn(counts, kind)).map(([kind, label]) =>
      <li key={kind} data-card-context={kind}>{label} <strong>{integer.format(counts[kind])}</strong></li>)}
  </ul>;
}

function PhraseBoard({ report }) {
  const [open, setOpen] = useState(false);
  const exportText = useRef(null);
  const packet = candidatePacket(report);
  return <section className="agent-stats-section" aria-labelledby="agent-stats-phrases">
    <div className="agent-stats-section-title">
      <h2 id="agent-stats-phrases">高频脱敏长尾问法 · Top 20</h2>
      <button type="button" className="agent-stats-button" data-stats-export disabled={packet.candidates.length === 0}
        onClick={() => setOpen(true)}>预览候选 JSON</button>
    </div>
    <div className="agent-stats-card agent-stats-rank">
      <p>单账号同桶在每个 UTC 日最多计 3 次。
        {report.strict ? "同桶至少有 5 个账号和 10 个线程才公布。" : "同桶至少有 1 个账号和 1 个线程才公布。"}</p>
      {report.coverageRevision !== null && <p>本次模板覆盖目录版本 {integer.format(report.coverageRevision)}。</p>}
      {report.strict && <p>分桶信号：原因未判。</p>}
      <div className="agent-stats-capture" data-stats-context-summary>
        <div><p>未归类问法</p><strong data-stats-unclassified>{report.unclassified === null ?
          (report.strict ? "未公布" : "未提供") : integer.format(report.unclassified)}</strong></div>
        <div><p>前序卡片分布</p><ContextDistribution counts={report.previousCardContext} strict={report.strict}/></div>
      </div>
      {report.phrases.length > 0 ? <table>
        <thead><tr><th scope="col">排名</th><th scope="col">脱敏问法</th><th scope="col">计数</th><th scope="col">模板覆盖与信号</th></tr></thead>
        <tbody>{report.phrases.map(({ key, version, phrase, count, coverage, previousCardContext, signal }, index) =>
          <tr key={version + "/" + key} data-stats-phrase>
          <td>{index + 1}</td><th scope="row">{phrase}<code>v{version} · {key}</code>
            <ContextDistribution counts={previousCardContext} strict={report.strict}/></th><td>{integer.format(count)}</td>
          <td><span data-coverage={coverage}>{coverageLabels[coverage]}</span>
            <span data-stats-signal={signal ?? "unknown"}>{signalLabels[signal] ?? "原因未判"}</span></td>
        </tr>)}</tbody>
      </table> : <p className="agent-stats-note">没有达到公布门槛的脱敏短语。</p>}
    </div>
    <Overlay open={open} onClose={() => setOpen(false)} title="脱敏候选 JSON 预览" className="agent-stats-export-dialog">
      <div data-stats-export-dialog className="agent-stats-export-body">
        <p>复制时间窗口、固定候选键、词表版本、已公布的计数和前序卡片分布，交给离线校验工具。</p>
        <textarea ref={exportText} readOnly spellCheck={false} data-stats-export-json aria-label="脱敏候选 JSON"
          value={JSON.stringify(packet, null, 2)}/>
        <button type="button" className="agent-stats-button" onClick={() => {
          exportText.current?.focus();
          exportText.current?.select();
        }}>选中 JSON</button>
      </div>
    </Overlay>
  </section>;
}

export function AgentStatsPage({ scopeSignal, reportAccessFailure }) {
  const [selection, setSelection] = useState(initialWindow);
  const [clockOffset, setClockOffset] = useState(0);
  const [view, setView] = useState({ state: "loading", report: null });
  const active = useRef(null);
  const handleAccessFailure = useRef(reportAccessFailure);
  useLayoutEffect(() => { handleAccessFailure.current = reportAccessFailure; }, [reportAccessFailure]);

  const loadWindow = useCallback(async next => {
    active.current?.abort();
    const controller = new AbortController();
    const signal = scopeSignal ? AbortSignal.any([scopeSignal, controller.signal]) : controller.signal;
    active.current = controller;
    const stillCurrent = () => active.current === controller && !signal.aborted;
    setSelection(next);
    setView({ state: "loading", report: null });
    try {
      const { report, serverTime } = await readJarvisStats(next.kind, next.offset, signal);
      if (!stillCurrent()) return;
      if (serverTime !== null) setClockOffset(serverTime - Date.now());
      const state = report.counts.total === null ? "withheld" : report.counts.total === 0 ? "empty" : "success";
      setView({ state, report });
    } catch (failure) {
      if (!stillCurrent()) return;
      const state = Object.hasOwn(messages, failure?.state) ? failure.state : "unavailable";
      if (failure?.serverTime != null) {
        setClockOffset(failure.serverTime - Date.now());
        if (state === "invalid-window" && !statsWindows(next.kind, failure.serverTime)[next.offset]) {
          setSelection({ kind: next.kind, offset: 0 });
        }
      }
      setView({ state, report: null });
      if (state === "forbidden" || state === "unauthenticated") handleAccessFailure.current(state === "forbidden" ? 403 : 401);
    } finally {
      if (active.current === controller) active.current = null;
    }
  }, [scopeSignal]);

  useEffect(() => {
    void loadWindow(initialWindow);
    return () => {
      active.current?.abort();
      active.current = null;
    };
  }, [loadWindow]);

  const accessFailed = view.state === "forbidden" || view.state === "unauthenticated";
  return <section className="agent-stats" data-agent-stats aria-labelledby="agent-stats-title">
    <h1 id="agent-stats-title">可观测性看板</h1>
    <WindowControls selection={selection} windows={statsWindows(selection.kind, Date.now() + clockOffset)}
      report={view.report} busy={view.state === "loading"} accessFailed={accessFailed}
      onSelect={loadWindow} onRefresh={() => { if (!active.current && !accessFailed) void loadWindow(selection); }}/>
    <p className="agent-stats-status" data-stats-status={view.state} role="status" aria-live="polite">{messages[view.state]}</p>
    {view.report && <>
      <Summary report={view.report}/>
      <Diagnostics report={view.report}/>
      <PhraseBoard report={view.report}/>
    </>}
  </section>;
}
