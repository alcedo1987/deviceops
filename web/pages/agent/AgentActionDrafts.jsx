import React, { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { hasAction } from "../../shell/capabilities.mjs";
import { useConsoleSession } from "../../shell/SessionProvider.jsx";
import { OperationReceiptLink } from "../../operations/OperationAction.jsx";
import { operationDraftAction, operationModeLabel, operationModeNotice } from "../../operations/operation-intents.mjs";
import { Overlay } from "../../shared/OverlayHost.jsx";
import {
  confirmationReasonTag, createAgentActionDraftClient, createDraftRequestScope,
  draftCreateFields, draftReadbackDisposition, draftWindows, inspectDraftReason,
} from "./agent-action-draft.mjs";
import "./agent-action-drafts.css";

const emptyView = { drafts: [], capabilities: null, clock: null };
const initialForm = { target: "", description: "起草受控重启", byName: false };
const stateText = {
  PLANNING: "正在起草", DRAFTED: "待确认", REJECTED: "已拒绝", FAILED: "起草失败", EXPIRED: "已过期",
  CANCELLED: "已取消", SUPERSEDED: "已替换", AWAITING_APPROVAL: "待复核", AWAITING_CONFIRMATION: "待本人确认", CONFIRMING: "正在核对",
  DISPATCHED: "已交接", UNKNOWN_NEEDS_RECONCILE: "执行结果未知，等待权威核销", SETTLED: "已核销",
};
const dispatchText = {
  QUEUED: "已排队，等待设备", EFFECT_UNKNOWN: "执行效果未知", SCHEDULED: "已取得设备回执",
  VERIFIED: "独立签名健康验证通过", UNHEALTHY: "独立核销为不健康", FAILED: "执行失败", EXPIRED: "领域领取已过期",
};
const errorText = {
  DEVICE_NOT_READY: "设备缺少受控恢复就绪证明。", INVALID_DRAFT_REQUEST: "请明确选择单台设备并使用受限重启描述。",
  DRAFT_DISABLED: "草稿预览或确认交接当前未启用。", DRAFT_EXPIRED: "该草稿已过期，请刷新核对。",
  DRAFT_STALE: "该草稿已变更，请刷新核对。", DRAFT_USED: "该草稿已被消费，请刷新核对。",
  IDEMPOTENCY_CONFLICT: "请求键与已登记的请求不同，请刷新核对。",
  DEVICE_EFFECT_BUSY: "设备有进行中的互斥操作，请刷新核对。", DRAFT_NOT_FOUND: "草稿当前不可查看。",
  AUTHORITY_UNAVAILABLE: "当前无法核对草稿权限，请刷新核对。",
  DRAFT_FORBIDDEN: "当前会话没有对应的草稿权限。", DRAFT_SESSION_REQUIRED: "请重新登录后核对草稿。",
};

const displayTime = millis => {
  const seconds = Math.ceil(millis / 1000);
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
};
const can = (draft, action) => draft.allowed_actions.includes(action);
const visible = () => document.visibilityState !== "hidden";
const verifyPrompt = "原件、双摘要或来源无法核对，确认已锁定。请刷新后重新核验。";

function DraftRows({ drafts, archived, capabilities, tick, clock, busy, reviewAvailable, pendingFor, open, cancel }) {
  if (!drafts.length) return <p>此会话暂无动作草稿。</p>;
  return <ul className="agent-draft-list">
    {drafts.map(draft => {
      const attempt = pendingFor(draft.draft_id);
      const window = draftWindows(draft, clock, tick);
      return <li key={draft.draft_id} data-testid="draft-row" data-draft-id={draft.draft_id}>
        <div className="agent-draft-row-main">
          <strong>{draft.target?.name ?? "受控重启"}</strong>
          <span><code data-testid="draft-status">{draft.state}</code> · {stateText[draft.state]}</span>
          {draft.target && <span><code>{draft.target.device_id}</code> · {draft.target.platform}</span>}
          {draft.operation_request_id && <OperationReceiptLink receipt={{ request_id: draft.operation_request_id }}/>}
          {draft.reason_code === "DEVICE_NOT_READY" && <span>DEVICE_NOT_READY · {errorText.DEVICE_NOT_READY}</span>}
          {draft.dispatch_state && <span data-testid="draft-dispatch-status">{dispatchText[draft.dispatch_state]}</span>}
          {draft.dispatch_expires_at && <div className="agent-draft-deadline" data-testid="draft-claim-clock">
            <strong>设备领取窗</strong>{draft.dispatch_state === "QUEUED" ?
              <span> {displayTime(window.claim)} · {window.claimable ? "可预约" : "不可预约"}</span> : <span> {dispatchText[draft.dispatch_state]}</span>}
            <span>入队起最长 2 分钟，截止 {draft.dispatch_expires_at}。排队状态不承诺设备已收到。</span>
            <span>冻结原件上限（T0+7 分钟）{draft.proposal_expires_at}</span>
          </div>}
        </div>
        {!archived && <div className="agent-draft-buttons">
          {attempt ? <button type="button" className="ops-quiet-button" disabled={busy} onClick={() => open(draft, true)}>
            核对确认记录
          </button> : capabilities?.preview && can(draft, "preview") && <button type="button" className="ops-quiet-button"
            data-testid="draft-preview" disabled={busy || !window.confirm ||
              (capabilities.confirm && can(draft, "confirm") && !reviewAvailable)}
            onClick={() => open(draft, false)}>核验预览</button>}
          {!attempt && capabilities?.cancel && can(draft, "cancel") && <button type="button" className="ops-quiet-button"
            disabled={busy} onClick={() => cancel(draft)}>取消草稿</button>}
        </div>}
      </li>;
    })}
  </ul>;
}

function DraftDrawer({ draft, verified, mode, checked, setChecked, reason, setReason, clock, tick,
  busy, enabled, close, reconcile, refreshProof, confirm, notice }) {
  const firstFocus = useRef(null);
  const countID = useId();
  const { count, valid } = inspectDraftReason(reason);
  const { confirm: expiresIn } = draftWindows(draft, clock, tick);
  const proofCurrent = verified && tick < verified.readUntil;
  const operationMode = verified?.policy?.effective_mode;
  const waiting = mode === "readback" || mode === "review";
  const ready = enabled && can(draft, "confirm") && Boolean(operationMode && proofCurrent && expiresIn && checked && valid) && !waiting && !busy;
  return <Overlay open title="核验受控重启草稿" kind="right-drawer" initialFocusRef={firstFocus} onClose={close} preventOutside={busy}>
    <div className="agent-draft-drawer" data-testid="draft-drawer">
      <dl>
        <dt>目标设备</dt><dd>{draft.target?.name} <code>{draft.target?.device_id}</code> · {draft.target?.platform}</dd>
        <dt>动作</dt><dd>受控重启（force=false）</dd>
        <dt>当前状态</dt><dd>{stateText[draft.state]}</dd>
        <dt>草稿确认倒计时</dt><dd data-testid="draft-confirm-clock">{displayTime(expiresIn)}</dd>
      </dl>
      {verified && <section className="agent-draft-original" aria-label="已核验原件">
        {operationMode && <p data-testid="operation-mode" data-mode={operationMode}>
          {operationModeLabel[operationMode]} · {operationModeNotice(operationMode)}</p>}
        <p data-testid="draft-verified">原始字节双 SHA-256 核验通过</p>
        <dl>
          <dt>草稿 SHA-256</dt><dd><code>{verified.snapshotSHA}</code></dd>
          <dt>恢复原件 SHA-256</dt><dd><code>{verified.proposalSHA}</code></dd>
          <dt>影响</dt><dd>{verified.impact}</dd>
          <dt>停止条件</dt><dd><ul>{verified.stopConditions.map((item, index) => <li key={index}>{item}</li>)}</ul></dd>
          <dt>核销方式</dt><dd>{verified.reconciliation}</dd>
          <dt>冻结原件上限（T0+7 分钟）</dt><dd>{verified.proposalExpiresAt}</dd>
        </dl>
      </section>}
      {!enabled && <p>当前会话无法交接受控重启。请核对权限、紧急只读状态和实时连接。</p>}
      {notice && <p role="status" data-testid="draft-drawer-message">{notice.code && <code>{notice.code} · </code>}{notice.text}</p>}
      {mode === "readback" ? <p role="status">请先读取当前权威状态，再决定是否沿原请求键重试。</p> :
        mode === "review" && <p role="status">请回到草稿面板刷新核对。</p>}
      {!waiting && <fieldset disabled={busy || !enabled || !expiresIn || !proofCurrent}>
        <label><input type="checkbox" data-testid="draft-confirm-check" checked={checked} onChange={event => setChecked(event.target.checked)}/>
          我已核对目标设备、动作、影响及两个完整摘要。
        </label>
        <label>确认理由
          <textarea data-testid="draft-confirm-reason" value={reason} aria-describedby={countID}
            autoComplete="off" spellCheck={false} maxLength={960} onChange={event => setReason(event.target.value)}/>
        </label>
        <small id={countID}>已输入 {count} 个字符。须为 1–240 个 Unicode 字符，不含控制字符。</small>
      </fieldset>}
      <footer className="agent-draft-buttons">
        <button type="button" className="ops-quiet-button" ref={firstFocus} data-testid="draft-close" disabled={busy} onClick={close}>关闭</button>
        {mode === "readback" && <button type="button" className="ops-quiet-button" data-testid="draft-reconcile"
          disabled={busy} onClick={reconcile}>回读权威状态</button>}
        {!waiting && !proofCurrent && expiresIn > 0 && <button type="button" className="ops-quiet-button"
          disabled={busy} onClick={refreshProof}>重新核验原件</button>}
        {!waiting && <button type="button" className="agent-draft-submit" data-testid={mode === "retry" ? "draft-confirm-retry" : "draft-confirm"}
          disabled={!ready} onClick={confirm}>{mode === "retry" ? "沿用原请求键重试" : operationModeLabel[operationMode] ?? "确认受控重启"}</button>}
      </footer>
    </div>
  </Overlay>;
}

export function AgentActionDrafts({ archived, client, attempts, threadID, reportAccessFailure, refreshSession, sessionSignal }) {
  const session = useConsoleSession();
  const canInitiateOperation = hasAction(session.identity, operationDraftAction("reboot"));
  const reviewAvailable = session.operationsReady && canInitiateOperation;
  const [view, setView] = useState(emptyView);
  const [tick, setTick] = useState(() => performance.now());
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState(null);
  const [form, setForm] = useState(null);
  const [drawer, setDrawer] = useState(null);
  const [checked, setChecked] = useState(false);
  const [reason, setReason] = useState("");
  const [scope] = useState(createDraftRequestScope);
  const viewRef = useRef(emptyView);
  const drawerRef = useRef(null);
  const hadAccess = useRef(false);
  const attemptKey = draftID => threadID + "/" + draftID;
  const attemptFor = draftID => attempts.get(attemptKey(draftID));

  function publishView(value) {
    viewRef.current = value;
    setView(value);
    setTick(performance.now());
  }

  function showDrawer(value) {
    drawerRef.current = value;
    setDrawer(value);
  }

  function closeDrawer() {
    scope.setProof(undefined);
    showDrawer(null);
    setChecked(false);
    setReason("");
  }

  function wipe() {
    scope.reset();
    closeDrawer();
    publishView(emptyView);
    setBusy(false);
    setForm(null);
    setNotice(null);
  }

  useLayoutEffect(() => {
    function visibilityChanged() {
      if (!visible()) wipe();
    }
    document.addEventListener("visibilitychange", visibilityChanged);
    function sessionLost() {
      attempts.clear();
      wipe();
    }
    sessionSignal?.addEventListener("abort", sessionLost, { once: true });
    return () => {
      scope.reset();
      document.removeEventListener("visibilitychange", visibilityChanged);
      sessionSignal?.removeEventListener("abort", sessionLost);
    };
  }, [scope, sessionSignal, attempts]);

  function failure(error, context) {
    const lostAccess = [401, 403].includes(error.status);
    if (lostAccess) {
      const shouldRefresh = error.status === 401 || hadAccess.current || context !== "list";
      hadAccess.current = false;
      for (const key of attempts.keys()) if (key.startsWith(threadID + "/")) attempts.delete(key);
      wipe();
      if (shouldRefresh) {
        reportAccessFailure?.(error.status);
        refreshSession?.();
      }
    }
    if (!lostAccess && context === "list") {
      closeDrawer();
      publishView(emptyView);
      setForm(null);
      if (!hadAccess.current && error.code === "DRAFT_DISABLED") return;
    } else if (error.status === 404) {
      closeDrawer();
    }
    setNotice({
      code: error.code,
      text: errorText[error.code] ??
        (context === "preview" ? verifyPrompt : "草稿状态暂不可核验，请刷新并查看权威记录。"),
    });
  }

  async function run(work, context = "list", quiet = false) {
    if (!visible() || sessionSignal?.aborted) return;
    const ticket = scope.begin();
    if (!ticket) return;
    setBusy(true);
    if (!quiet) setNotice(null);
    try {
      await work(ticket);
    } catch (error) {
      if (!scope.has(ticket)) return;
      if (error.status === 404 && context !== "list") {
        // A single-draft read/write masks object access loss as 404. Re-read
        // collection authority before showing any remaining draft controls.
        closeDrawer();
        publishView(emptyView);
        setForm(null);
        try {
          await readList(ticket);
        } catch (accessError) {
          if (scope.has(ticket)) failure(accessError, "list");
          return;
        }
      }
      if (scope.has(ticket)) failure(error, context);
    } finally {
      if (scope.has(ticket)) {
        scope.finish(ticket);
        setBusy(false);
      }
    }
  }

  function upsert(next, nextClock = viewRef.current.clock) {
    const current = viewRef.current;
    const found = current.drafts.some(draft => draft.draft_id === next.draft_id);
    publishView({ ...current, clock: nextClock, drafts: found ?
      current.drafts.map(draft => draft.draft_id === next.draft_id ? next : draft) : [next, ...current.drafts] });
  }

  async function readList(ticket) {
    // The thread projection is current for its targets and for the domain's
    // preview/handoff switches, which can change between shell rechecks.
    const value = await client.list(ticket.signal);
    if (!scope.has(ticket)) return;
    hadAccess.current = value.capabilities.read;
    const opened = drawerRef.current;
    const latest = opened && value.drafts.find(draft => draft.draft_id === opened.draft.draft_id);
    if (opened && latest && opened.mode !== "readback") {
      const lostPreview = !value.capabilities.preview || !can(latest, "preview");
      const lostConfirm = can(opened.draft, "confirm") && (!value.capabilities.confirm || !can(latest, "confirm"));
      if (latest.revision !== opened.draft.revision || lostPreview || lostConfirm) closeDrawer();
    } else if (opened && !latest) {
      closeDrawer();
    }
    for (const draft of value.drafts) {
      if (draft.state !== "DRAFTED" || draft.operation_request_id) attempts.delete(attemptKey(draft.draft_id));
    }
    if (!value.capabilities.create) setForm(null);
    publishView(value);
  }

  const readOnMount = useRef(null);
  readOnMount.current = (quiet = false) => run(readList, "list", quiet);
  useEffect(() => {
    readOnMount.current();
    const poll = setInterval(() => {
      if (viewRef.current.capabilities?.read) readOnMount.current(true);
    }, 10000);
    return () => clearInterval(poll);
  }, [client]);

  useLayoutEffect(() => {
    closeDrawer();
    if (session.operationsReady) readOnMount.current(true);
  }, [session.operationSignal, session.operationsReady]);

  const timeSensitive = Boolean(drawer || view.drafts.some(draft => draft.state === "DRAFTED" || draft.dispatch_state === "QUEUED"));
  useEffect(() => {
    if (!timeSensitive) return;
    const timer = setInterval(() => setTick(performance.now()), 250);
    return () => clearInterval(timer);
  }, [timeSensitive]);

  function create() {
    if (archived || !viewRef.current.capabilities?.create || !form) return;
    const fields = draftCreateFields(form.target, form.description, form.byName);
    if (!fields) return;
    run(async ticket => {
      await client.create(fields, crypto.randomUUID(), ticket.signal);
      if (!scope.has(ticket)) return;
      setForm(null);
      await readList(ticket);
    }, "create");
  }

  function cancel(draft) {
    if (archived || !viewRef.current.capabilities?.cancel || !can(draft, "cancel") || attemptFor(draft.draft_id)) return;
    run(async ticket => {
      await client.cancel(draft, crypto.randomUUID(), ticket.signal);
      if (scope.has(ticket)) await readList(ticket);
    }, "cancel");
  }

  async function verify(ticket, draft, mode = "preview") {
    const started = performance.now();
    const operationSignal = session.operationSignal;
    const signal = operationSignal ? AbortSignal.any([ticket.signal, operationSignal]) : ticket.signal;
    let verified;
    try {
      verified = await client.preview(draft, signal);
    } catch (error) {
      if (signal.aborted) return;
      throw error;
    }
    if (!scope.has(ticket) || signal.aborted) return;
    scope.setProof(verified.proof);
    const policy = verified.policy?.authz_version === session.identity?.authz_version ? verified.policy : null;
    showDrawer({ draft, mode, verified: { ...verified.view, policy, readUntil: started + 44000 } });
  }

  function open(draft, readback) {
    const caps = viewRef.current.capabilities;
    if (archived || !readback && (!caps?.preview || !can(draft, "preview") ||
        caps.confirm && can(draft, "confirm") && !reviewAvailable)) return;
    run(async ticket => {
      closeDrawer();
      if (readback) {
        showDrawer({ draft, mode: "readback", verified: null });
        return;
      }
      const detail = await client.get(draft.draft_id, ticket.signal);
      if (!scope.has(ticket)) return;
      upsert(detail.draft, detail.clock);
      if (!can(detail.draft, "preview") || !draftWindows(detail.draft, detail.clock).confirm) {
        setNotice({ text: "当前草稿已不能预览，请核对最新状态。" });
        return;
      }
      await verify(ticket, detail.draft);
    }, "preview");
  }

  function reconcile() {
    const opened = drawerRef.current;
    if (!opened) return;
    run(async ticket => {
      const { draft, clock } = await client.get(opened.draft.draft_id, ticket.signal);
      if (!scope.has(ticket)) return;
      upsert(draft, clock);
      const key = attemptKey(draft.draft_id);
      const attempt = attempts.get(key);
      const disposition = draftReadbackDisposition(attempt, draft, clock, attempt?.retryable);
      if (disposition === "retry") {
        await verify(ticket, draft, "retry");
        if (scope.has(ticket)) setNotice({ text: "权威记录仍显示待确认。可沿用原请求键与原确认理由重试。" });
        return;
      }
      attempts.delete(key);
      closeDrawer();
      setNotice({ text: disposition === "review" ? "已回读权威状态。若仍需确认，请重新打开并核验草稿。" :
        "已回读权威状态，请查看草稿与领域记录。" });
    }, "readback");
  }

  function refreshProof() {
    const opened = drawerRef.current;
    if (!opened) return;
    run(async ticket => {
      scope.setProof(undefined);
      showDrawer({ ...opened, verified: null });
      const detail = await client.get(opened.draft.draft_id, ticket.signal);
      if (!scope.has(ticket)) return;
      upsert(detail.draft, detail.clock);
      if (!can(detail.draft, "preview") || !draftWindows(detail.draft, detail.clock).confirm ||
          detail.draft.revision !== opened.draft.revision || detail.draft.snapshot_sha256 !== opened.draft.snapshot_sha256) {
        closeDrawer();
        setNotice({ text: "草稿已变化，请核对最新状态。" });
        return;
      }
      await verify(ticket, detail.draft, opened.mode);
    }, "preview");
  }

  function confirm() {
    const opened = drawerRef.current;
    const input = inspectDraftReason(reason);
    const proof = scope.proof();
    const mayConfirm = () => reviewAvailable && opened?.verified?.policy && !session.operationSignal?.aborted && visible() && !sessionSignal?.aborted && !archived && viewRef.current.capabilities?.confirm &&
      viewRef.current.capabilities.preview && can(opened.draft, "confirm") &&
      draftWindows(opened.draft, viewRef.current.clock).confirm > 0 && performance.now() < opened.verified?.readUntil;
    if (!opened || !proof || !checked || !input.valid || !mayConfirm() || !["retry", "preview"].includes(opened.mode)) return;
    run(async ticket => {
      const reasonTag = await confirmationReasonTag(input.reason, ticket.signal);
      if (!scope.has(ticket) || !mayConfirm()) return;
      const draft = opened.draft;
      const key = attemptKey(draft.draft_id);
      const current = attempts.get(key);
      if (current && (opened.mode !== "retry" || draftReadbackDisposition(current, draft, viewRef.current.clock, current.retryable) !== "retry" ||
          current.reasonTag !== reasonTag)) {
        setNotice({ text: "同键重试须使用原确认理由。请回读权威状态。" });
        return;
      }
      const attempt = current ?? {
        key: crypto.randomUUID(), revision: draft.revision, draftID: draft.draft_id, reasonTag,
        snapshotSHA: draft.snapshot_sha256, proposalSHA: draft.proposal_sha256, policy: opened.verified.policy, retryable: true,
      };
      attempts.set(key, attempt);
      let receipt;
      try {
        receipt = await client.confirm(draft, proof, input.reason, attempt.key, ticket.signal, attempt.policy);
      } catch (error) {
        if (!scope.has(ticket)) return;
        if ([401, 403, 404].includes(error.status)) {
          attempts.delete(key);
          throw error;
        }
        attempt.retryable = error.kind === "transport";
        scope.setProof(undefined);
        showDrawer({ draft, mode: "readback", verified: null });
        setNotice({ code: error.code, text: errorText[error.code] ??
          "未能确认提交结果。请先回读权威状态，勿重复提交。" });
        return;
      }
      if (!scope.has(ticket)) return;
      attempts.delete(key);
      closeDrawer();
      const dispatched = receipt.state === "DISPATCHED";
      upsert({ ...draft, ...receipt, operation_request_id: receipt.request_id, allowed_actions: [],
        dispatch_state: dispatched ? "QUEUED" : undefined, snapshot_sha256: undefined, proposal_sha256: undefined });
      const detail = await client.get(draft.draft_id, ticket.signal);
      if (scope.has(ticket)) upsert(detail.draft, detail.clock);
    }, "confirm");
  }

  if (!view.capabilities && !notice) return null;
  const formValid = form && Boolean(draftCreateFields(form.target, form.description, form.byName));
  return <section className="agent-draft-panel" data-testid="draft-panel" aria-label="动作草稿">
    <header>
      <h3>动作草稿</h3>
      <div className="agent-draft-buttons">
        {!archived && canInitiateOperation && view.capabilities?.create && !form && <button className="ops-quiet-button" type="button"
          data-testid="draft-open-create" disabled={busy} onClick={() => setForm(initialForm)}>起草受控重启</button>}
        <button className="ops-quiet-button" type="button" data-testid="draft-refresh" disabled={busy}
          onClick={() => run(readList)}>刷新草稿</button>
      </div>
    </header>
    {archived && <p>已归档会话仅可读取草稿状态。</p>}
    {!archived && view.capabilities?.preview && !view.capabilities?.confirm && <p>当前环境仅支持预览，交接未开启</p>}
    {!archived && view.capabilities?.read && !view.capabilities?.preview && <p>当前环境未开启草稿预览。</p>}
    {notice && !drawer && <p role="status" data-testid="draft-message">{notice.code && <code>{notice.code} · </code>}{notice.text}</p>}
    {form && !archived && canInitiateOperation && view.capabilities?.create && <fieldset className="agent-draft-form" disabled={busy}>
      <legend>选择一台设备</legend>
      <label>查找方式
        <select value={form.byName ? "name" : "id"} onChange={event => setForm({ ...form, byName: event.target.value === "name", target: "" })}>
          <option value="id">设备 ID</option><option value="name">唯一设备名称</option>
        </select>
      </label>
      <label>{form.byName ? "唯一设备名称" : "设备 ID"}
        <input data-testid="draft-target" value={form.target} autoComplete="off" spellCheck={false} maxLength={200}
          onChange={event => setForm({ ...form, target: event.target.value })}/>
      </label>
      <label>受限描述
        <input data-testid="draft-description" value={form.description} autoComplete="off" maxLength={512}
          onChange={event => setForm({ ...form, description: event.target.value })}/>
      </label>
      <div className="agent-draft-buttons">
        <button type="button" className="ops-quiet-button" onClick={() => setForm(null)}>收起</button>
        <button type="button" className="agent-draft-submit" data-testid="draft-create" disabled={!formValid} onClick={create}>生成草稿</button>
      </div>
    </fieldset>}
    {view.capabilities?.read && <DraftRows {...{ archived, busy, tick, open, cancel, reviewAvailable }}
      capabilities={view.capabilities} clock={view.clock} drafts={view.drafts} pendingFor={attemptFor}/>}
    {drawer && !archived && <DraftDrawer {...drawer} {...{ checked, setChecked, reason, setReason, tick,
      busy, reconcile, refreshProof, confirm, notice }} clock={view.clock} enabled={Boolean(reviewAvailable && view.capabilities?.confirm)}
      close={() => { if (!busy) closeDrawer(); }}/>}
  </section>;
}
