import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { Overlay } from "../shared/OverlayHost.jsx";
import { useConsoleSession } from "../shell/SessionProvider.jsx";
import {
  approveOperation, confirmOperation, listOperations, operationDetail, operationTargets,
  rejectOperation, withdrawOperation,
} from "../shell/operation-client.mjs";
import {
  KIND_LABELS, MODE_LABELS, VERB_LABELS, STATE_LABELS, approvalActions, mustClearApproval,
  operationErrorText, operationReason, operationTargetChanges, operationViewUsable, reviewWindow,
} from "./review-model.mjs";
import "./operations.css";

const ASSIGNED = "assigned_to_me";
const INITIATED = "initiated_by_me";
const ACTIONS = {
  confirm: ["确认", confirmOperation], approve: ["批准", approveOperation],
  reject: ["拒绝", rejectOperation], withdraw: ["撤回", withdrawOperation],
};

function combinedSignal(...signals) {
  return AbortSignal.any(signals.filter(Boolean));
}

function reviewedAt(value) {
  return value ? <time dateTime={value}>{value}</time> : "—";
}

function ApprovalSummary({ detail, targets, loadMore }) {
  const summary = detail.frozen ?? {};
  const outcome = detail.domain_receipt;
  return <>
    {detail.effective_mode === "dual_review" && <p>由另一位有权限的同事审批。</p>}
    {["ota.apply", "ota.reboot", "ota.recover"].includes(detail.verb) &&
      <p>批准这张工单时，同一步同时完成 OTA 领域阶段审批。</p>}
    {["release.start", "release.resume"].includes(detail.verb) &&
      <p>一次批准覆盖当前冻结的全计划，后续批次按计划逐批推进。</p>}
    {detail.verb === "release.attend_install" && <p>单台值守安装独立审批，通过后仍需当面会话领取。</p>}
    <dl className="operation-fields">
      <dt>状态</dt><dd>{STATE_LABELS[detail.state] ?? detail.state}</dd>
      <dt>政策 / 领域下限 / 有效级别</dt>
      <dd>{[detail.policy_mode, detail.domain_minimum, detail.effective_mode].map(mode => MODE_LABELS[mode]).join(" / ")}</dd>
      <dt>冻结期限</dt><dd>标准 {reviewWindow(detail.kind, detail.effective_mode)}。实际截止 {reviewedAt(detail.review_expires_at)}</dd>
      <dt>派发截止</dt><dd>{reviewedAt(detail.dispatch_expires_at)}</dd>
      {summary.maintenance_end && <><dt>维护窗口截止</dt><dd>{reviewedAt(summary.maintenance_end)}</dd></>}
      {summary.artifact_expires_at && <><dt>制品有效期</dt><dd>{reviewedAt(summary.artifact_expires_at)}</dd></>}
      {summary.artifact_id && <><dt>制品</dt><dd>{summary.artifact_name || summary.artifact_id}</dd></>}
      {summary.artifact_sha256 && <><dt>制品 SHA-256</dt><dd><code>{summary.artifact_sha256}</code></dd></>}
      {summary.object_id && <><dt>领域对象</dt><dd>{summary.object_id}</dd></>}
      {summary.batch_count != null && <><dt>本工单覆盖的执行批次</dt><dd>{summary.batch_count}</dd></>}
      {summary.baseline_sha256 && <><dt>冻结基线摘要</dt><dd><code>{summary.baseline_sha256}</code></dd></>}
      {summary.object_sha256 && <><dt>领域快照摘要</dt><dd><code>{summary.object_sha256}</code></dd></>}
      {summary.force != null && <><dt>强制重启</dt><dd>{summary.force ? "是" : "否"}</dd></>}
      {summary.skip_canary != null && <><dt>跳过金丝雀</dt><dd>{summary.skip_canary ? "是" : "否"}</dd></>}
      {summary.config_path && <><dt>配置变更</dt><dd>{summary.config_path} · {summary.config_activation}</dd></>}
      <dt>冻结摘要</dt><dd><code>{detail.snapshot_sha256}</code></dd>
      {detail.reason_code && <><dt>收口原因</dt><dd>{detail.reason_code}</dd></>}
      {detail.decision_reason && <><dt>决策说明</dt><dd>{detail.decision_reason}</dd></>}
    </dl>
    {summary.rule_hits?.length > 0 && <section>
      <h3>组织节点与保护集命中</h3>
      <ul>{summary.rule_hits.map((hit, index) => <li key={index}>
        {hit.scope_label || "部分策略选择器受限"}{hit.target_count != null && ` · ${hit.target_count} 个已授权目标`}
      </li>)}</ul>
    </section>}
    <section>
      <h3>冻结目标（{detail.target_count}）</h3>
      {targets?.items.length > 0 && <ul className={detail.kind === "config_file_deploy" ? "operation-config-targets" : "operation-targets"}>
        {targets.items.map(id => {
          const change = targets.changes.get(id);
          return <li key={id} data-testid={change ? `operation-target-change-${id}` : undefined}>
            <code>{id}</code>
            {change && <div>
              <span>{change.state}{change.reason && ` · ${change.reason}`}</span>
              {change.baseline && <p className="operation-muted">
                <span>原基线 <code>{change.baseline}</code></span>
                <span>目标 <code>{change.target}</code></span>
              </p>}
            </div>}
          </li>;
        })}
      </ul>}
      {!targets && <p role="status">正在读取冻结目标…</p>}
      {targets?.cursor && <button className="operation-secondary" type="button" onClick={loadMore}>更多目标</button>}
    </section>
    <section className="operation-receipt">
      <h3>回执</h3>
      <p>{outcome ? `待领取 ${outcome.available} · 已预约 ${outcome.reserved} · 已收口 ${outcome.closed} · 待核销 ${outcome.unknown}` :
        "工单状态已记录，执行结果以对应领域回执为准。"}</p>
    </section>
  </>;
}

export function OperationApprovalsPage({ initialRequestId = "", onRequestIdChange }) {
  const session = useConsoleSession();
  const [view, setView] = useState(initialRequestId ? INITIATED : ASSIGNED);
  const [kind, setKind] = useState("");
  const [state, setState] = useState("");
  const [requestId, setRequestId] = useState(initialRequestId);
  const [rows, setRows] = useState(null);
  const [detail, setDetail] = useState(null);
  const [targets, setTargets] = useState(null);
  const [reason, setReason] = useState("");
  const [message, setMessage] = useState("");
  const [working, setWorking] = useState(false);
  const [retry, setRetry] = useState(0);
  const detailRef = useRef(null);
  const access = useRef(null);
  const onChange = useRef(onRequestIdChange);
  const lastAuthority = useRef(session.identity?.authz_version);
  const pending = useRef(null);
  const listAbort = useRef(null);
  const targetAbort = useRef(null);
  const mutation = useRef(null);
  const lastMutation = useRef(null);
  const latest = useRef(null);
  access.current = { requestId, session };
  onChange.current = onRequestIdChange;
  latest.current = { requestId, view, kind, state };

  const closeDrawer = useCallback((notice = "") => {
    targetAbort.current?.abort();
    mutation.current?.abort();
    pending.current?.abort();
    detailRef.current = null;
    lastMutation.current = null;
    setDetail(null);
    setTargets(null);
    setReason("");
    setWorking(false);
    setRequestId("");
    setMessage(notice);
    onChange.current?.("", true);
  }, []);

  useLayoutEffect(() => {
    if (initialRequestId !== requestId) {
      setRequestId(initialRequestId);
      setDetail(null);
      setTargets(null);
      detailRef.current = null;
    }
    // React only receives a new external selection when the route changes.
  }, [initialRequestId]);

  useLayoutEffect(() => {
    const currentAuthz = session.identity?.authz_version;
    if (requestId && (session.identity?.emergency_read_only ||
        lastAuthority.current && lastAuthority.current !== currentAuthz)) {
      closeDrawer("操作权限或设备范围已变化，已关闭详情。");
    }
    lastAuthority.current = currentAuthz;
  }, [session.identity?.authz_version, session.identity?.emergency_read_only, requestId, closeDrawer]);

  const readList = useCallback((cursor, previous = []) => {
    listAbort.current?.abort();
    const controller = listAbort.current = new AbortController();
    const signal = combinedSignal(controller.signal, session.operationSignal, session.scopeSignal);
    const epoch = { view, kind, state, operationVersion: session.operationEventVersion, authzVersion: session.identity?.authz_version };
    const stillCurrent = () => !signal.aborted && latest.current.view === view && latest.current.kind === kind && latest.current.state === state;
    listOperations({ view, kind, state, cursor, limit: 25 }, signal).then(page => {
      if (stillCurrent()) {
        const combined = new Map([...previous, ...(page.items ?? [])].map(item => [item.request_id, item]));
        setRows({ ...epoch, signal, items: [...combined.values()], next: page.next_cursor });
      }
    }, error => {
      if (!stillCurrent()) return;
      setRows({ ...epoch, signal, items: [], error: operationErrorText(error) });
      if (error.status === 401) session.reportAccessFailure(401);
    });
  }, [view, kind, state, session.operationEventVersion, session.identity?.authz_version,
    session.operationSignal, session.scopeSignal, session.reportAccessFailure]);
  useEffect(() => {
    readList(undefined);
    return () => listAbort.current?.abort();
  }, [readList, retry]);

  const readTargets = useCallback((id, cursor, previous) => {
    targetAbort.current?.abort();
    const controller = targetAbort.current = new AbortController();
    const signal = combinedSignal(controller.signal, session.operationSignal, session.scopeSignal);
    operationTargets(id, { cursor, limit: 40 }, signal).then(page => {
      if (!signal.aborted && latest.current.requestId === id) {
        setTargets({ signal, items: [...(previous?.items ?? []), ...(page.device_ids ?? [])], cursor: page.next_cursor,
          changes: new Map([...(previous?.changes ?? []), ...operationTargetChanges(page)]) });
      }
    }, error => {
      if (signal.aborted || latest.current.requestId !== id) return;
      if (error.status === 401) session.reportAccessFailure(401);
      closeDrawer(operationErrorText(error, "目标范围已无法核验，已关闭详情。"));
    });
  }, [session.operationSignal, session.scopeSignal, session.reportAccessFailure, closeDrawer]);

  useEffect(() => {
    if (!requestId || session.operationPending || session.identity?.emergency_read_only) return;
    const controller = pending.current = new AbortController();
    const signal = combinedSignal(controller.signal, session.operationSignal, session.scopeSignal);
    const stillCurrent = () => !signal.aborted && latest.current.requestId === requestId;
    operationDetail(requestId, signal).then(value => {
      if (!stillCurrent()) return;
      if (mustClearApproval(detailRef.current, value, session.identity?.emergency_read_only)) {
        closeDrawer("冻结详情已失效或当前范围不可见，已关闭详情。");
        return;
      }
      detailRef.current = value;
      setDetail({ requestId, signal, value, operationVersion: session.operationEventVersion,
        authzVersion: session.identity?.authz_version });
      readTargets(requestId, undefined);
    }, error => {
      if (!stillCurrent()) return;
      if (error.status === 401) session.reportAccessFailure(401);
      closeDrawer(operationErrorText(error));
    });
    return () => controller.abort();
  }, [requestId, retry, session.operationPending, session.operationSignal, session.scopeSignal, session.operationEventVersion,
    session.identity?.authz_version, session.identity?.emergency_read_only, session.reportAccessFailure, readTargets, closeDrawer]);

  const shownDetail = operationViewUsable(detail, session, requestId) ? detail.value : null;
  const shownTargets = targets && !targets.signal.aborted ? targets : null;
  const shownRows = !session.operationPending && rows && !rows.signal.aborted && rows.view === view && rows.kind === kind && rows.state === state &&
    rows.operationVersion === session.operationEventVersion && rows.authzVersion === session.identity?.authz_version ? rows : null;
  const actions = approvalActions(session, shownDetail);
  function open(id) {
    setMessage("");
    setReason("");
    setDetail(null);
    setTargets(null);
    detailRef.current = null;
    setRequestId(id);
    onRequestIdChange?.(id);
  }

  async function decide(action) {
    const active = access.current;
    const text = operationReason(reason);
    if (!text || !operationViewUsable(detail, active.session, active.requestId) ||
        !approvalActions(active.session, shownDetail).includes(action) || mutation.current) return;
    const body = { expected_revision: shownDetail.revision, snapshot_sha256: shownDetail.snapshot_sha256, reason: text };
    const fingerprint = JSON.stringify([action, shownDetail.request_id, body]);
    if (lastMutation.current?.fingerprint !== fingerprint) lastMutation.current = { fingerprint, key: crypto.randomUUID() };
    const controller = mutation.current = new AbortController();
    const signal = combinedSignal(controller.signal, active.session.operationSignal, active.session.scopeSignal);
    setWorking(true);
    setMessage("");
    try {
      const receipt = await ACTIONS[action][1](shownDetail.request_id, body, signal, lastMutation.current.key);
      if (signal.aborted) return;
      closeDrawer(`已受理。工单状态：${STATE_LABELS[receipt.state] ?? receipt.state}。`);
      setRetry(n => n + 1);
    } catch (error) {
      if (signal.aborted) return;
      if (error.status === 401) session.reportAccessFailure(401);
      if (error.status === 409 || error.status === 404 || error.status === 403) {
        closeDrawer(operationErrorText(error));
        setRetry(n => n + 1);
        return;
      }
      setMessage(operationErrorText(error, "操作暂未取得回执，请重试。"));
    } finally {
      if (mutation.current === controller) {
        mutation.current = null;
        setWorking(false);
      }
    }
  }

  return <section className="operation-page" data-testid="operation-approvals">
    <header className="operation-page-heading"><h1>审批中心</h1></header>
    {session.identity?.emergency_read_only && <p role="status" className="operation-note">紧急只读已启用，复核操作暂停。</p>}
    {!session.operationsReady && !session.identity?.emergency_read_only &&
      <p role="status" className="operation-note">实时连接正在恢复，待办操作暂停。</p>}
    {!requestId && message && <p role="status" className="operation-note">{message}</p>}
    <div className="operation-controls">
      {[[ASSIGNED, "待我审批", "assigned"], [INITIATED, "我发起", "initiated"]].map(([id, label, marker]) =>
        <button key={id} type="button" aria-pressed={view === id} data-testid={`operation-approvals-${marker}`}
          className="operation-secondary" onClick={() => {
            setView(id);
            setState("");
            if (requestId) closeDrawer();
            else setMessage("");
          }}>{label}</button>)}
      <label>类型<select value={kind} onChange={event => setKind(event.target.value)}>
        <option value="">全部</option>
        {Object.entries(KIND_LABELS).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
      </select></label>
      <label>状态<select value={state} onChange={event => setState(event.target.value)}>
        <option value="">全部</option>
        {Object.entries(STATE_LABELS).filter(([key]) => view === INITIATED || key === "awaiting_review")
          .map(([key, label]) => <option key={key} value={key}>{label}</option>)}
      </select></label>
    </div>
    {shownRows?.error ? <p role="alert">{shownRows.error} <button type="button" className="operation-secondary" onClick={() => setRetry(n => n + 1)}>重试</button></p> :
      shownRows ? <table className="operation-table">
        <thead><tr><th scope="col">工单</th><th scope="col">类型</th><th scope="col">状态</th><th scope="col">实际截止</th></tr></thead>
        <tbody>{shownRows.items.length === 0 && <tr><td colSpan="4">当前没有符合条件的工单。</td></tr>}
          {shownRows.items.map(item => <tr key={item.request_id}>
            <td>{item.redacted ? <code>{item.request_id}</code> :
              <button type="button" className="operation-link" data-testid={`operation-request-${item.request_id}`}
                onClick={() => open(item.request_id)}>{VERB_LABELS[item.verb] ?? item.request_id}</button>}</td>
            <td>{item.redacted ? "范围不可见" : KIND_LABELS[item.kind]}</td>
            <td>{STATE_LABELS[item.state] ?? item.state}</td>
            <td>{reviewedAt(item.review_expires_at)}</td>
          </tr>)}
        </tbody>
      </table> : <p role="status">正在读取工单…</p>}
    {shownRows?.next && <button type="button" className="operation-secondary" onClick={() => readList(shownRows.next, shownRows.items)}>下一页</button>}
    {requestId && <Overlay open kind="right-drawer" title="操作复核详情" onClose={() => closeDrawer()} className="operation-drawer">
      <div data-testid="operation-approval-drawer" className="operation-approval-content">
        {shownDetail ? <ApprovalSummary detail={shownDetail} targets={shownTargets} loadMore={() =>
          readTargets(requestId, shownTargets.cursor, shownTargets)}/> : <p role="status">正在重新核验详情…</p>}
        {message && <p role="alert" className="operation-note">{message}</p>}
        {actions.length > 0 && <label>操作理由（必填）<textarea data-testid="operation-approval-reason"
          value={reason} onChange={event => setReason(event.target.value)} rows={3}/></label>}
        <footer className="operation-controls">
          {actions.map(action => <button type="button" key={action} data-testid={`operation-approval-${action}`}
            className={action === "approve" || action === "confirm" ? "operation-primary" : "operation-secondary"}
            disabled={working || !operationReason(reason)} onClick={() => decide(action)}>{ACTIONS[action][0]}</button>)}
          <button type="button" className="operation-secondary" data-testid="operation-approval-close" onClick={() => closeDrawer()}>关闭</button>
        </footer>
      </div>
    </Overlay>}
  </section>;
}
