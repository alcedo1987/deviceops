import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import {
  Activity, ArrowDownRight, BellRing, ChevronRight, CircleAlert, Clock3,
  Database, Eye, Fingerprint, GitMerge, HeartPulse, ListFilter, Radio, ScanLine, ShieldCheck,
} from "lucide-react";
import { Badge } from "@astryxdesign/core/Badge";
import { bindShadowSurface, makeShadowSurface, sameShadowEpisode } from "./shadow-catalog.mjs";
import { getShadowBoards, getShadowDetail, isAuthorityLoss } from "./shadow-client.mjs";
import "./shadow-style.css";

const sourceLabels = {heartbeat:"心跳",telemetry:"遥测快照",events:"设备事件",diagnostic:"只读诊断"};
const ageLabels = {fresh:"新鲜",stale:"过期",missing:"缺测",conflict:"冲突"};
const stateLabels = {actionable:"待值守研判",evidence:"待补证",unknown:"未知",resolved:"已解除"};
const reasons = {heartbeat_gap:"心跳连续缺测",telemetry_stale:"遥测快照已过期",collector_gap:"采集侧尚未追平",
  conflict:"两路观察存在冲突",needs_confirmation:"外设错误待补证",confirmed_event_burst:"外设错误持续出现",
  event_window_closed:"事件窗口已过期",fresh_samples:"观测源已恢复"};
const evidenceLabels = {arrived:"心跳最近到达",snapshot:"遥测最近到达",missing:"尚无有效样本",collector_gap:"来源水位未追平",
  conflict:"证据冲突，暂停判定",peripheral_error:"白名单外设事件",independent_failure:"独立只读来源记录失败",
  projection_read:"已读取授权的诊断摘要"};
const stateMap = {ACTIONABLE:"actionable",NEEDS_EVIDENCE:"evidence",UNKNOWN:"unknown",RESOLVED:"resolved"};
const boardFeedback = {
  loading: ["正在读取观察范围", "正在读取影子值守…"],
  switching: ["正在切换观察范围", "正在重核所选范围。上一个范围的告警与证据已清空。"],
  scope: ["当前观察范围不可用", "当前观察范围已失效，已清空当前数据。刷新后可选择仍获准的范围。"],
  denied: ["当前会话无法读取观察", "会话或观察范围已失效，已清空当前数据。请核对登录状态与范围授权。"],
  unavailable: ["观察读取失败", "影子值守暂不可用，已清空当前数据。可重试读取观察范围。"],
  "detail-denied": ["当前证据不可用", "当前证据版本或权限已变化，已清空数据。请重新核对观察范围。"],
  "detail-unavailable": ["证据读取失败", "影子值守证据读取失败，已清空数据。可重试读取观察范围。"],
};

function clock(tick) {
  if(tick===null||tick<0)return "—";
  const seconds=tick*30;
  const pad=n=>String(n).padStart(2,"0");
  return "T+"+pad(Math.floor(seconds/3600))+":"+pad(Math.floor(seconds%3600/60))+":"+pad(seconds%60);
}
function displayEpisode(row) {
  const state=stateMap[row.state];
  return {...row,state,priority:state==="actionable"?"P1":state==="evidence"||state==="unknown"?"P2":"P3",
    first:clock(row.firstTick),updated:clock(row.updatedTick),repeats:row.hits,
    evidence:(row.evidence??[]).map(e=>({source:e.source,at:clock(e.tick),received:e.receivedTick===null?null:clock(e.receivedTick),
      age:e.freshness,claim:e.claim}))};
}
const tabs = [
  ["all", "全部"], ["actionable", "待研判"], ["evidence", "待补证"], ["unknown", "未知"], ["resolved", "已解除"],
];
const stateColors = { actionable: "warning", evidence: "blue", unknown: "neutral", resolved: "success" };
const priorityColors = { P1: "error", P2: "warning", P3: "neutral" };
const readiness = {
  complete: ["只读补证已完成", "两路新鲜来源支持研判。值守可先核对触发规则和时间线。"],
  waiting: ["等待有效观测", "当前缺测或过期。保留未知状态，等待授权来源出现新鲜观测。"],
  held: ["补证暂停", "来源发生冲突。需人工核对证据版本，保留当前候选与原始时间线。"],
  idle: ["观测已恢复", "连续新鲜样本满足解除规则。历史告警和观察记录保留。"],
};
const ruleText = {
  heartbeat_gap: "预计心跳连续两个周期未到。缺测保持未知。",
  telemetry_stale: "遥测观测时效已过，历史快照仍用于追溯。",
  collector_gap: "采集水位不可用。当前判断降为未知。",
  conflict: "同一来源版本产生冲突，需核对证据。",
  needs_confirmation: "三个采样周期内出现至少两个不同物理观测，等待独立只读确认。",
  confirmed_event_burst: "三个采样周期内两个白名单事件，且有当前代际的新鲜独立证据。",
  event_window_closed: "缺少当前窗口的证据，状态降为未知。",
  fresh_samples: "连续两次收到同代际的新鲜观测，缺口解除。",
};

function Icon({ glyph: Glyph, size = 18 }) {
  return <Glyph size={size} strokeWidth={1.75} aria-hidden="true"/>;
}

function Stat({ icon, label, value, hint, tone = "neutral" }) {
  return <section className={"stat stat-" + tone}>
    <span className="stat-icon"><Icon glyph={icon}/></span>
    <div><p>{label}</p><strong>{value}</strong><span className="stat-hint">{hint}</span></div>
  </section>;
}

function Evidence({ incident, mode, setMode, loading, message }) {
  return <section className="panel detail" id="evidence" tabIndex={-1} aria-labelledby="detail-heading" aria-live="polite">
    {incident ? <>
      <div className="detail-head">
        <div className="section-label"><Icon glyph={ScanLine} size={16}/> 告警详情 <code>{incident.id}</code></div>
        <h2 id="detail-heading">{reasons[incident.reason]}</h2>
        <div className="detail-meta">
          <Badge label={incident.priority} variant={priorityColors[incident.priority]}/>
          <Badge label={stateLabels[incident.state]} variant={stateColors[incident.state]}/>
          <code className="target-ref">{incident.target}</code>
          <span className="time"><Icon glyph={Clock3} size={14}/> 首次发现 {incident.first}</span>
        </div>
      </div>
      <div className={"inspect inspect-" + incident.inspect}>
        <span className="inspect-icon"><Icon glyph={incident.inspect === "complete" ? ShieldCheck : CircleAlert}/></span>
        <div><h3>{readiness[incident.inspect][0]}</h3><p>{readiness[incident.inspect][1]}</p></div>
      </div>
      <div className="detail-tabs" role="group" aria-label="告警详情内容">
        {[["timeline", "证据时间线"], ["rule", "触发规则与去重"]].map(([id, label]) =>
          <button key={id} type="button" aria-pressed={mode === id} onClick={() => setMode(id)}>{label}</button>)}
      </div>
      {loading ? <div className="empty">正在读取当前证据版本。</div> : mode === "timeline" ? <ol className="timeline" aria-label="最近证据">
        {incident.evidence.map((item, i) => <li key={item.source + i}>
          <span className={"dot dot-" + item.age} aria-hidden="true"/>
          <div className="timeline-body">
            <div className="timeline-top"><strong>{sourceLabels[item.source]}</strong><time>{item.age === "missing" ? "预计" : "发生"} {item.at}</time><time>接收 {item.received ?? "—"}</time></div>
            <p>{evidenceLabels[item.claim]}</p>
          </div>
          <span className={"age age-" + item.age}>{ageLabels[item.age]}</span>
        </li>)}
      </ol> : <div className="rule">
        <h3>触发条件</h3><p>{ruleText[incident.reason]}</p>
        <h3>告警聚合</h3><p>同范围、同终端、同代际、同规则的命中沿用 <code>{incident.id}</code>。当前 {incident.repeats} 次状态或证据更新归入 1 条告警。</p>
        <div className="rule-foot"><Icon glyph={Fingerprint} size={16}/> 保留首次发现、最近命中与每项证据时间。</div>
      </div>}
      <div className="detail-foot"><Icon glyph={Eye} size={16}/> 研判与补证仅从授权观测数据读取</div>
    </> : <div className="empty"><Icon glyph={ScanLine} size={26}/>
      <h2 id="detail-heading">没有选中的告警</h2><p>{message}</p></div>}
  </section>;
}

export function ShadowReviewPage({ reportAccessFailure }) {
  const [snapshot, setSnapshot] = useState(null);
  const [selected, setSelected] = useState("");
  const [filter, setFilter] = useState("all");
  const [mode, setMode] = useState("timeline");
  const [detail, setDetail] = useState(null);
  const [feedback, setFeedback] = useState("loading");
  const [reload, setReload] = useState(0);
  const requestedScope = useRef("");
  const lastList = useRef(null);
  const lastDetail = useRef(null);

  const board = snapshot?.board;
  const scope = board?.scope;
  const hasBoard = !!board;
  const counts = Object.fromEntries(tabs.map(([id]) =>
    [id, board?.episodes.filter(episode => id === "all" || stateMap[episode.state] === id).length ?? 0]));
  const visible = board?.episodes.filter(episode => filter === "all" || stateMap[episode.state] === filter) ?? [];
  const active = visible.find(episode => episode.id === selected) ?? visible[0];

  function clear(nextFeedback, nextScope = "") {
    lastList.current?.abort();
    lastDetail.current?.abort();
    requestedScope.current = nextScope;
    setSnapshot(null);
    setSelected("");
    setFilter("all");
    setMode("timeline");
    setDetail(null);
    setFeedback(nextFeedback);
  }

  useEffect(() => {
    let suspended = false;

    async function refresh() {
      if (suspended) return;
      lastList.current?.abort();
      const controller = new AbortController();
      lastList.current = controller;
      try {
        const boards = await getShadowBoards(controller.signal);
        if (controller.signal.aborted) return;
        const chosen = requestedScope.current ? boards.find(row => row.scope === requestedScope.current) : boards[0];
        if (!chosen) {
          clear("scope");
          return;
        }
        requestedScope.current = chosen.scope;
        setSnapshot({ board: chosen, scopes: boards.map(row => row.scope) });
        setFeedback("");
      } catch (error) {
        if (!controller.signal.aborted) {
          reportAccessFailure(error.status);
          clear(isAuthorityLoss(error) ? "denied" : "unavailable");
        }
      }
    }

    function focus() {
      if (requestedScope.current) refresh();
    }

    function leavePage() {
      suspended = true;
      flushSync(() => clear("loading"));
    }

    function restorePage(event) {
      if (!event.persisted) return;
      suspended = false;
      refresh();
    }

    refresh();
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") focus();
    }, 10000);
    addEventListener("focus", focus);
    addEventListener("pagehide", leavePage);
    addEventListener("pageshow", restorePage);
    return () => {
      clearInterval(timer);
      removeEventListener("focus", focus);
      removeEventListener("pagehide", leavePage);
      removeEventListener("pageshow", restorePage);
      lastList.current?.abort();
    };
  }, [reload]);

  useEffect(() => {
    setDetail(previous => previous?.scope === scope && sameShadowEpisode(previous?.episode, active) ? previous : null);
    if (!scope || !active) return;
    const controller = new AbortController();
    lastDetail.current = controller;
    getShadowDetail(scope, active, controller.signal).then(episode => {
      if (!controller.signal.aborted) setDetail({ scope, episode });
    }).catch(error => {
      if (!controller.signal.aborted) {
        reportAccessFailure(error.status);
        clear(isAuthorityLoss(error) ? "detail-denied" : "detail-unavailable");
      }
    });
    return () => controller.abort();
  }, [scope, active]);

  useLayoutEffect(() => {
    const section = document.activeElement;
    // Loading a board adds content above the focused panel on narrow screens.
    if (hasBoard && (section?.id === "alerts" || section?.id === "evidence")) {
      section.scrollIntoView({ block: "start" });
    }
  }, [hasBoard]);

  const proof = detail?.scope === scope && sameShadowEpisode(detail?.episode, active) ? detail.episode : null;
  const surface = board ? bindShadowSurface(makeShadowSurface(board, proof), scope) : null;
  const renderIncident = active ? displayEpisode(surface.detail ?? active) : null;
  const [feedbackTitle, feedbackMessage] = boardFeedback[feedback] ?? [];
  const pending = feedback === "loading" || feedback === "switching";
  const emptyMessage = board?.episodes.length ? "该范围暂无此状态的告警。可切换筛选查看其他告警。" :
    "当前观察范围暂无告警。观测覆盖仍可在上方核对。";
  const evidenceMessage = feedbackMessage ?? (board?.episodes.length ?
    "切换筛选后可查看其他告警的证据。" : "当前范围没有告警可供核对证据。");

  function onScope(value) {
    clear("switching", value);
    setReload(n => n + 1);
  }

  function retry() {
    clear("loading");
    setReload(n => n + 1);
  }

  function chooseEpisode(id) {
    setSelected(id);
    setMode("timeline");
    if (matchMedia("(max-width: 780px)").matches) {
      const panel = document.getElementById("evidence");
      panel?.focus({ preventScroll: true });
      panel?.scrollIntoView({ block: "start" });
    }
  }

  return <div className="shadow-page">
    <div className="content">
      <section className="intro">
        <div className="intro-copy">
          <div className="eyebrow"><Icon glyph={Radio} size={15}/> 主动感知</div>
          <h1>影子值守</h1><p>聚合同一事件的观察，分辨待研判、待补证与缺测。</p>
        </div>
        {board && <div className="intro-actions">
          <label className="scope"><span>观察范围</span><select aria-label="观察范围" value={scope} onChange={e => onScope(e.target.value)}>
            {snapshot.scopes.map(name => <option value={name} key={name}>{name}</option>)}
          </select></label>
          <div className="stream">
            <div className="signal-icon"><Icon glyph={Activity} size={21}/></div>
            <div><span>回放位点</span><strong>{clock(board.tick)}</strong></div><span className="stream-divider"/>
            <div><span>采样周期</span><strong>{board.periodSeconds} 秒</strong></div>
          </div>
        </div>}
      </section>
      {board && <div className="stats" role="group" aria-label="当前范围摘要">
        <Stat icon={BellRing} label="待值守研判" value={counts.actionable} hint="已达到规则阈值" tone="amber"/>
        <Stat icon={CircleAlert} label="过期 / 缺测" value={counts.unknown} hint="保持未知" tone="violet"/>
        <Stat icon={HeartPulse} label="观测覆盖" value={<>{board.observed}<small> / {board.expected}</small></>} hint="当前窗口 · 授权目标" tone="teal"/>
        <Stat icon={ShieldCheck} label="自动设备写入" value={board.deviceWrites} hint="只读观察" tone="slate"/>
      </div>}
      <div className="workspace">
        <section className="panel inbox" id="alerts" tabIndex={-1} aria-labelledby="alerts-heading" aria-busy={pending}>
          <header className="inbox-head"><div className="inbox-icon"><Icon glyph={ListFilter}/></div>
            <div><h2 id="alerts-heading">告警队列</h2><p>按状态筛选 · 同事件聚合</p></div>
            {board && <span className="inbox-count">{visible.length} 条</span>}
          </header>
          {board ? <>
            <div className="filters" role="group" aria-label="告警状态筛选">
              {tabs.map(([id, label]) => <button type="button" key={id} aria-pressed={filter === id}
                onClick={() => { setFilter(id); setMode("timeline"); }}>{label}<span>{counts[id]}</span></button>)}
            </div>
            <ul className="alerts-list">
              {visible.map(displayEpisode).map(episode => <li key={episode.id}>
                <button type="button" className="alert-row" aria-pressed={active?.id === episode.id}
                  onClick={() => chooseEpisode(episode.id)}>
                  <span className="alert-priority"><Badge label={episode.priority} variant={priorityColors[episode.priority]}/></span>
                  <span className="row-content"><strong>{reasons[episode.reason]}</strong>
                    <small><code>{episode.id}</code><code className="target-ref">{episode.target}</code>
                      <span className="repeat"><Icon glyph={GitMerge} size={12}/>{episode.repeats} 次</span></small>
                  </span>
                  <span className="row-meta"><span className={"status status-" + episode.state}>{stateLabels[episode.state]}</span>
                    <time>{episode.updated}</time></span>
                  <ChevronRight className="row-chevron" size={16} aria-hidden="true"/>
                </button>
              </li>)}
              {!visible.length && <li className="no-alerts">{emptyMessage}</li>}
            </ul>
            <footer className="queue-foot"><Icon glyph={Database} size={15}/> 仅显示当前观察范围的数据</footer>
          </> : <div className="empty">
            <p role="status">{feedbackTitle}</p>
            {!pending && <button className="shadow-retry" type="button" onClick={retry}>重试读取</button>}
          </div>}
        </section>
        <Evidence incident={renderIncident} mode={mode} setMode={setMode}
          loading={!!active && !proof} message={evidenceMessage}/>
      </div>
      <footer className="footer"><span>DeviceOps Jarvis · P2-01</span><span><Icon glyph={ArrowDownRight} size={15}/> 离线影子投影</span></footer>
    </div>
  </div>;
}
