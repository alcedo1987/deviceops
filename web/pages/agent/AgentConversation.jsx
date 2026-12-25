import React, { useId, useLayoutEffect, useRef, useState } from "react";
import { ArrowRight, Bot, Clock } from "lucide-react";
import { parseConsoleRoute } from "../../shell/route.mjs";
import { agentToolName, updateConversationScroll } from "./agent-conversation-layout.mjs";
import { AgentOperationCard } from "./AgentOperationCard.jsx";
import { AgentDataTurn } from "./DeviceQueryCards.jsx";
import "./agent-conversation.css";

const shortcuts = [
  ["异常和离线设备", "查看异常和离线设备"],
  ["连接 WIN-POS-01", "帮我连接 WIN-POS-01 的远程桌面"],
  ["待审批的恢复提案", "打开待审批的恢复提案"],
  ["生成装机安全码", "生成一个新的快速装机安全码"],
  ["汇总今天待办", "看看今天的待办汇总"],
  ["拉取崩溃日志", "拉取 WIN-REG-03 崩溃日志"],
  ["升级与下发", "打开升级与下发"],
  ["自动化装机密钥", "打开自动化装机密钥"],
  ["调查 WIN-REG-03 异常并起草恢复方案", "调查 WIN-REG-03 异常并起草恢复方案"],
];

const liveShortcuts = [
  ["查看离线设备", "查看离线设备"],
  ["按平台统计设备数量", "按平台统计设备数量"],
  ["按状态统计设备数量", "按状态统计设备数量"],
  ["远程连接在线设备", "帮我远程连接一台在线设备"],
];

const checkpoints = [
  ["触发 / 立案", "记录目标终端"],
  ["LangChain 自主调查", "只读状态和日志"],
  ["起草提案并等待审批", "interrupt"],
  ["Go mTLS 执行与独立核验", "等待受控派发和核验"],
  ["LangGraph 自动唤醒复盘", "resume"],
];

const stageLabels = ["已立案", "只读调查完成", "等待人工审批（interrupt 挂起）", "等待独立核验", "已完成复盘"];
const noTurns = Object.freeze([]);
const liveStates = {
  QUEUED: "排队等待调查", INVESTIGATING: "正在只读调查", INTERRUPTED: "等待人工审批（interrupt 挂起）",
  WAITING_GO: "等待 Go 执行与独立核验", RESUME_READY: "核验通过，等待复盘", HOLD: "已暂停，等待授权处理",
  REVIEWING: "正在复盘", COMPLETED: "已完成", TIMED_OUT: "已超时", CANCELLED: "已取消", FAILED: "未能完成",
};
function Investigation({ graph, live }) {
  const stage = stageLabels[graph.stage - 1] ? Number(graph.stage) : 3;
  return <section className="agent-checkpoints" aria-label="LangGraph 任务检查点"
    data-agent-state={live ? graph.state : undefined}>
    <header>
      <strong>LangGraph 任务检查点</strong>
      {(!live || graph.deviceId) && <span>{!live && "原型合成数据"}{graph.deviceId && <code>{graph.deviceId}</code>}</span>}
    </header>
    <ol>
      {checkpoints.map(([name, detail], index) => <li key={name}
        aria-current={index + 1 === stage ? "step" : undefined} data-complete={index + 1 < stage || undefined}>
        <span aria-hidden="true">{index + 1}</span>
        <div><strong>{name}</strong><small>{detail}</small></div>
      </li>)}
    </ol>
    <div className="agent-checkpoint-status">
      <h3><Clock size={15} aria-hidden="true"/>{graph.label || stageLabels[stage - 1]}</h3>
      {graph.text && <p>{graph.text}</p>}
      {(graph.eventId || graph.proposalId) && <div className="agent-checkpoint-refs">
        {graph.eventId && <span>多入口事件 <code>{graph.eventId}</code></span>}
        {graph.proposalId && <span>恢复提案 <code>{graph.proposalId}</code></span>}
      </div>}
    </div>
  </section>;
}

function AgentRunDetails({ run, events, actionFor, onOpenAction, onCancel, busy }) {
  const steps = events.filter(event => event.type === "step");
  const existing = Object.entries(run.governance ?? {}).flatMap(([key, id]) => {
    const type = { recovery_id: "recovery", incident_id: "incident", canary_id: "canary", shadow_id: "shadow" }[key];
    return type && typeof id === "string" ? [{ kind: "open_entity", entity_type: type, id }] : [];
  });
  const actions = [...new Map([...existing, ...events.filter(event => event.type === "action").map(event => event.payload)]
    .map(action => [action.entity_type + ":" + action.id, action])).values()];
  return <>
    <Investigation live graph={{ stage: run.stage ?? 1, state: run.state,
      deviceId: run.device_id, label: liveStates[run.state] ?? "正在读取状态" }}/>
    {steps.length > 0 && <section className="agent-run-steps" aria-label="工具调用与执行步骤">
      <h3>工具调用与执行步骤</h3>
      <ol>{steps.map(({ id, payload }) => <li key={id}>
        <strong>{agentToolName(payload.tool)}</strong><span>{payload.summary}</span>
      </li>)}</ol>
    </section>}
    {(actions.length > 0 || onCancel) && <div className="agent-run-actions">
      {actions.map(action => {
        const link = actionFor(action);
        return link && <button key={link.href} type="button" className="ops-quiet-button" onClick={() => onOpenAction(action)}>
          {link.label}
        </button>;
      })}
      {onCancel && <button type="button" className="ops-quiet-button" disabled={busy} onClick={onCancel}>取消调查</button>}
    </div>}
  </>;
}

function Turn({ turn }) {
  const { input, text, steps = [], entity } = turn;
  const href = typeof entity?.href === "string" && entity.href.startsWith("/") &&
    parseConsoleRoute(entity.href).kind === "route" ? entity.href : null;
  return <>
    {input && <article className="agent-conversation-message agent-conversation-message-human" aria-label="用户消息">{input}</article>}
    {(text || steps.length > 0 || entity) && <article className="agent-conversation-message" aria-label="Jarvis 消息">
      <header><span className="agent-conversation-icon"><Bot size={15} aria-hidden="true"/></span><strong>Jarvis</strong></header>
      {text && <p>{text}</p>}
      {steps.length > 0 && <details><summary>工具调用与执行步骤</summary>
        <ol>{steps.map((step, index) => <li key={index}>{step}</li>)}</ol>
      </details>}
      {entity && <div className="agent-conversation-record">
        <strong>{entity.title}</strong>
        {href && <a href={href}>打开记录<ArrowRight size={14} aria-hidden="true"/></a>}
      </div>}
    </article>}
  </>;
}

function AgentComposer({ thread, canWrite, canSend, onSend, onRestore, preview, live, focusComposer, heading, busy, isRunning,
  handoffDraft, setHandoffDraft, agentWorkerEnabled = true, showLiveShortcuts = false }) {
  const [localDraft, setLocalDraft] = useState("");
  const isHandoff = handoffDraft != null;
  const draft = isHandoff ? handoffDraft : localDraft;
  const [opsMode, setOpsMode] = useState(false);
  const [draftRecovery, setDraftRecovery] = useState(false);
  const [deviceId, setDeviceId] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const lastAttempt = useRef(null);
  const sending = useRef(false);
  const draftRevision = useRef(0);
  const input = useRef(null);
  const inputErrorId = useId();
  const enabled = Boolean((thread || live) && !thread?.archived && canWrite && canSend && !busy);
  const canCompose = isHandoff || enabled;
  const message = draft.trim();
  const maxBytes = opsMode ? 8 << 10 : 2 << 10;
  const tooLong = new TextEncoder().encode(message).length > maxBytes;
  const validMessage = message && !tooLong;
  const opsAvailable = Boolean(thread && enabled && !isRunning);

  useLayoutEffect(() => {
    if (!focusComposer && !isHandoff) return;
    (canCompose ? input : heading).current?.focus({ preventScroll: true });
  }, [focusComposer, isHandoff, canCompose, heading]);

  function changeDraft(value) {
    draftRevision.current += 1;
    if (isHandoff) setHandoffDraft(value);
    else setLocalDraft(value);
  }

  async function send(event) {
    event.preventDefault();
    const device = opsMode ? deviceId.trim() : "";
    if (!enabled || !validMessage || sending.current || opsMode && (!opsAvailable || draftRecovery && !device)) return;
    const intent = opsMode ? (draftRecovery ? "draft_recovery" : "read_only") : "query";
    const signature = JSON.stringify([message, intent, device]);
    if (lastAttempt.current?.signature !== signature) lastAttempt.current = { signature, id: crypto.randomUUID() };
    const revision = draftRevision.current;
    sending.current = true;
    setSubmitting(true);
    try {
      const id = lastAttempt.current.id;
      const accepted = await onSend(message, intent, device || undefined, id);
      if (accepted === false) return;
      lastAttempt.current = null;
      if (accepted === "failed") return;
      if (draftRevision.current === revision) {
        if (isHandoff) setHandoffDraft(null);
        else changeDraft("");
        setDraftRecovery(false);
        setOpsMode(false);
        input.current?.focus({ preventScroll: true });
      }
    } finally {
      sending.current = false;
      setSubmitting(false);
    }
  }

  return <div className="agent-conversation-composer">
    {thread?.archived ? <div className="agent-conversation-readonly">
      <span>该会话已归档，当前只读</span>
      {canWrite && (live ? thread.manageable === true : thread.manageable !== false) && <button className="ops-quiet-button" type="button"
        disabled={busy} onClick={() => onRestore(live ? thread : thread.id)}>恢复到活跃以继续对话</button>}
    </div> : !canWrite ? <p className="agent-conversation-status">当前账号仅可查看会话。</p> :
      preview ? <p className="agent-conversation-status">本地演示 · 指令仅记录在当前浏览器页面。</p> : null}
    {canWrite && !live && <div className="agent-conversation-shortcuts" role="group" aria-label="快捷指令">
      {shortcuts.map(([label, value]) => <button className="ops-quiet-button" key={label} type="button" disabled={!enabled}
        onClick={() => {
          changeDraft(value);
          input.current?.focus({ preventScroll: true });
        }}>{label}</button>)}
    </div>}
    {canWrite && live && showLiveShortcuts && !thread?.archived && <div className="agent-conversation-shortcuts" role="group" aria-label="快捷查询示例">
      {liveShortcuts.map(([label, value]) => <button className="ops-quiet-button" key={label} type="button" disabled={!enabled}
        onClick={() => {
          changeDraft(value);
          input.current?.focus({ preventScroll: true });
        }}>{label}</button>)}
    </div>}
    {(canWrite || isHandoff) && !thread?.archived && <form className="agent-conversation-send" onSubmit={send}>
      {live && canWrite && agentWorkerEnabled && <div className="agent-composer-intent">
        <button className="ops-quiet-button" type="button" aria-expanded={opsMode}
          disabled={!opsMode && !opsAvailable} onClick={() => { setOpsMode(value => !value); setDraftRecovery(false); }}>
          {opsMode ? "返回设备查询" : "发起设备恢复调查"}
        </button>
        {opsMode && <>
          <label>目标设备 ID{draftRecovery && "（必填）"}
            <input maxLength={100} value={deviceId} disabled={!opsAvailable} onChange={event => setDeviceId(event.target.value)}/>
          </label>
          <button className="ops-quiet-button" type="button" aria-pressed={draftRecovery} disabled={!opsAvailable}
            onClick={() => setDraftRecovery(value => !value)}>只起草恢复提案</button>
        </>}
      </div>}
      <textarea ref={input} name="message" aria-label="输入运维指令" placeholder={opsMode ? "描述本次调查目标" : "输入设备问题或查询条件"}
        aria-invalid={tooLong || undefined} aria-describedby={tooLong ? inputErrorId : undefined}
        rows={2} maxLength={8192} value={draft} autoComplete="off" disabled={!canCompose} onChange={event => changeDraft(event.target.value)}/>
      {canWrite && <button className="ops-quiet-button agent-conversation-send-button" type="submit"
        disabled={!enabled || !validMessage || submitting || opsMode && (!opsAvailable || draftRecovery && !deviceId.trim())}>
        {opsMode ? (draftRecovery ? "提交起草" : "开始调查") : "发送"}<ArrowRight size={15} aria-hidden="true"/>
      </button>}
      {tooLong && <p id={inputErrorId} className="agent-conversation-length-error" role="status">
        {opsMode ? "调查输入最多 8 KiB（UTF-8），请缩短后发送。" : "查询输入最多 2 KiB（UTF-8），请缩短后发送。"}
      </p>}
    </form>}
  </div>;
}

function visibleMessages(messages, events, runID) {
  if (!runID) return messages;
  const persisted = new Set(messages.filter(item => item.run_id === runID).map(item => item.ordinal));
  const stream = new Map();
  for (const event of events) {
    if (event.type !== "delta" && event.type !== "message") continue;
    const { ordinal, text, part } = event.payload;
    if (persisted.has(ordinal)) continue;
    let message = stream.get(ordinal);
    if (!message) {
      message = { run_id: runID, ordinal, sender: "assistant", body: "", part: 0, complete: false };
      stream.set(ordinal, message);
    }
    if (event.type === "message") {
      message.body = text;
      message.complete = true;
    } else if (!message.complete && part === message.part + 1) {
      message.part = part;
      message.body += text;
    }
  }
  return [...messages, ...[...stream.values()].sort((a, b) => a.ordinal - b.ordinal)];
}

export function AgentConversation({ thread, canWrite, canSend, onSend, onRestore, preview = false, focusComposer = false,
  live, run, events, busy, isRunning, onCancel, onOlder, hasOlder, actionFor, onOpenAction, liveRemoteID,
  reportAccessFailure, onRemotePreflight, onBrowseRemote, handoffDraft, setHandoffDraft,
  queryTurns = noTurns, onQueryAction, queryActionBusy, navigate, canBrowseDevices, actionDrafts, onFeedback, feedbackSessionVersion,
  agentWorkerEnabled = true }) {
  const heading = useRef(null);
  const messages = useRef(null);
  const previousScroll = useRef(null);
  const turns = thread?.turns ?? noTurns;
  const liveMessages = visibleMessages(thread?.messages ?? noTurns, events, run?.run_id);
  const sequencedRunIDs = new Set(queryTurns.flatMap(turn => turn.run_id ? [turn.run_id] : []));
  const legacyMessages = liveMessages.filter(message => !sequencedRunIDs.has(message.run_id));
  const readOnly = thread?.archived || !canWrite || !canSend;
  const latestTurn = queryTurns.at(-1);
  const visibleDeviceResults = new Set(queryTurns.filter(turn => !turn.masked && turn.status === "completed" &&
    turn.dataset_id === "devices.current" && turn.result_payload && !turn.normalized_query?.remote_selection &&
    ["list", "aggregate"].includes(turn.normalized_query?.action)).map(turn => turn.ordinal));

  useLayoutEffect(() => {
    const region = messages.current;
    // Include stable turn keys so newly completed cards and earlier pages anchor
    // the transcript in the same way as streamed messages.
    const scrollTurns = queryTurns.map(turn => ({
      run_id: turn.id, ordinal: turn.ordinal, sender: turn.turn_kind, body: turn.status,
    }));
    const turnCount = turns.length;
    if (region) previousScroll.current = updateConversationScroll(region, previousScroll.current, thread?.id, turnCount,
      [...legacyMessages, ...scrollTurns]);
  });

  const renderMessage = message => <Turn key={message.run_id + ":" + message.ordinal}
    turn={message.sender === "human" ? { input: message.body } : { text: message.body }}/>;
  const runDetails = <AgentRunDetails {...{ run, events, actionFor, onOpenAction, onCancel, busy }}/>;

  return <section className="agent-conversation panel" aria-labelledby="agent-conversation-heading">
    <header className="agent-conversation-heading">
      <h2 ref={heading} tabIndex={-1} id="agent-conversation-heading">{thread?.title || "新会话"}</h2>
      {thread?.viewLabel && <span>{thread.viewLabel}</span>}
    </header>
    {actionDrafts}
    <div className="agent-conversation-scroll" ref={messages} role="region" aria-label="会话消息" tabIndex={0}
      style={{overflowAnchor: "none"}}>
      {preview && thread?.graph && <Investigation graph={thread.graph}/>}
      {live && run && !sequencedRunIDs.has(run.run_id) && runDetails}
      {live && hasOlder && <button className="ops-quiet-button" type="button" onClick={onOlder}>更早消息</button>}
      <div className="agent-conversation-log" aria-live="polite">
        {legacyMessages.map(renderMessage)}
        {!live && turns.map((turn, index) => <Turn key={index} turn={turn}/>)}
        {queryTurns.map(turn => {
          const runMessages = turn.run_id ? liveMessages.filter(message => message.run_id === turn.run_id) : noTurns;
          return <div key={turn.id} className="agent-query-turn" data-turn-ordinal={turn.ordinal} data-turn-kind={turn.turn_kind}>
            {!turn.masked && (liveRemoteID === turn.id ||
              turn.turn_kind !== "remote_select" && !turn.normalized_query?.remote_selection) &&
              !runMessages.some(message => message.sender === "human") &&
              <Turn turn={{ input: turn.user_input }}/>}
            {turn.turn_kind === "ops_run" ? <>
              {run && run.run_id === turn.run_id && runDetails}
              {runMessages.map(renderMessage)}
              <AgentOperationCard {...{ turn }} threadID={thread?.id} archived={thread?.archived}/>
            </> : <AgentDataTurn {...{ turn, navigate, canBrowseDevices, onRemotePreflight, onBrowseRemote, reportAccessFailure }}
              liveRemote={liveRemoteID === turn.id && latestTurn?.id === turn.id}
              canWrite={!readOnly && (!turn.normalized_query?.remote_selection || liveRemoteID === turn.id)}
              isLatestTurn={latestTurn?.id === turn.id}
              explanationSourceVisible={visibleDeviceResults.has(turn.display?.explanation?.source_ordinal)}
              busy={queryActionBusy || turn.turn_kind === "clarify" && latestTurn?.id !== turn.id}
              onAction={onQueryAction} {...{ onFeedback, feedbackSessionVersion }}/>}
          </div>;
        })}
        {!legacyMessages.length && !turns.length && !queryTurns.length && <p className="agent-conversation-empty">{thread ? readOnly ? "此会话暂无消息。" :
            live ? "输入设备问题或查询条件。" : "输入指令开始会话，或选择下方示例。" :
            live && canWrite ? "发送第一条消息开始新会话。" : "请选择一个会话。"}</p>}
      </div>
    </div>
    <AgentComposer key={thread?.id ?? "empty"}
      {...{ thread, canWrite, canSend, onSend, onRestore, preview, live, focusComposer, heading, busy, isRunning,
        handoffDraft, setHandoffDraft, agentWorkerEnabled }}
      showLiveShortcuts={!legacyMessages.length && !queryTurns.length}/>
  </section>;
}
