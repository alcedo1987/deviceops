import React, { useEffect, useRef, useState } from "react";
import { useConsoleSession } from "../shell/SessionProvider.jsx";
import { hasAction } from "../shell/capabilities.mjs";
import {
  confirmOperation, operationDetail, operationErrorMessage, operationRequestHref, previewOperation, submitOperation,
} from "../shell/operation-client.mjs";
import { AtomicText } from "../shared/AtomicText.jsx";
import { Overlay } from "../shared/OverlayHost.jsx";
import { operationDraftAction, operationModeLabel, operationModeNotice, operationStateLabel } from "./operation-intents.mjs";
import "./operation-action.css";

const reasonBytes = new TextEncoder();

function withScope(own, scope) {
  return scope ? AbortSignal.any([own, scope]) : own;
}

export function OperationPreview({ preview }) {
  if (!preview) return null;
  const mode = preview.effective_mode;
  const targets = preview.device_ids ?? [];
  return <section className="rp-operation-preview" aria-label="操作复核预览" data-testid="operation-preview">
    <dl>
      <div><dt>有效级别</dt><dd data-testid="operation-mode" data-mode={mode}>{operationModeLabel[mode]}</dd></div>
      {preview.policy_mode && <div><dt>策略级别</dt><dd>{operationModeLabel[preview.policy_mode]}</dd></div>}
      {preview.domain_minimum && preview.domain_minimum !== preview.policy_mode &&
        <div><dt>领域最低级别</dt><dd>{operationModeLabel[preview.domain_minimum]}</dd></div>}
      {preview.expires_at && <div><dt>预览截止</dt><dd><time dateTime={preview.expires_at}>{preview.expires_at}</time></dd></div>}
      {preview.preview_sha256 && <div><dt>预览摘要</dt><dd><AtomicText value={preview.preview_sha256}/></dd></div>}
    </dl>
    <p>{operationModeNotice(mode)}</p>
    {targets.length > 0 && <details open={targets.length < 6}>
      <summary>冻结目标（{targets.length} 台）</summary>
      <ul>{targets.map(id => <li key={id}><AtomicText value={id} copyable={false}/></li>)}</ul>
    </details>}
    {preview.matches?.length > 0 && <details>
      <summary>命中的复核规则（{preview.matches.length} 条）</summary>
      <ul>{preview.matches.map(match => <li key={match.RuleID}>
        规则 <AtomicText value={match.RuleID} copyable={false}/> · {match.DeviceIDs?.length ?? 0} 台</li>)}</ul>
    </details>}
    {preview.excluded_targets?.length > 0 && <details>
      <summary>领域检查排除的目标</summary>
      <ul>{preview.excluded_targets.map(item => <li key={item.device_id}>{item.device_id} · {item.reason_code}</li>)}</ul>
    </details>}
  </section>;
}

export function OperationReceiptLink({ receipt, live = true }) {
  const session = useConsoleSession();
  const [read, setRead] = useState(null);
  const id = receipt?.request_id;
  const epoch = session.operationSignal;
  useEffect(() => {
    if (!id || !live || !session.operationsReady) return;
    const controller = new AbortController();
    const signal = withScope(controller.signal, epoch);
    operationDetail(id, signal).then(value => {
      if (!signal.aborted) setRead({ id, epoch, value });
    }, () => {
      if (!signal.aborted) setRead({ id, epoch, value: null });
    });
    return () => controller.abort();
  }, [id, epoch, live, session.operationsReady, session.operationEventVersion]);

  if (!id) return null;
  const current = live && session.operationsReady && read?.id === id && read.epoch === epoch ? read.value : null;
  const state = live ? current?.state : receipt.state;
  const effect = current?.domain_receipt;
  return <div className="rp-operation-receipt" role="status" data-testid="operation-status" data-state={state ?? undefined}>
    {operationStateLabel[state] ?? (state || "已受理，状态待刷新")} ·{" "}
    <a data-testid="operation-request-link" href={operationRequestHref(id)}>查看操作工单</a>
    {effect && <p>领域回执：可领取 {effect.available} · 已预约 {effect.reserved} · 已关闭 {effect.closed} · 待核对 {effect.unknown}</p>}
  </div>;
}

export function OperationAction({ candidate, enabled = true, ready = true, onAccepted, onSettled, onClose, idempotencyKey, initialConfirmReason = "", children }) {
  const session = useConsoleSession();
  const scope = session.operationSignal;
  const allowed = enabled && hasAction(session.identity, operationDraftAction(candidate?.kind));
  const available = allowed && session.operationsReady;
  const [proof, setProof] = useState(null);
  const [failure, setFailure] = useState("");
  const [busy, setBusy] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const [receipt, setReceipt] = useState(null);
  const [reason, setReason] = useState(initialConfirmReason);
  const pending = useRef(null);
  const currentIdentity = useRef(session.identity?.user_id);
  currentIdentity.current = session.identity?.user_id;
  const raw = candidate ? JSON.stringify(candidate) : "";
  const preview = available && proof && proof.scope === scope && proof.raw === raw ? proof.value : null;
  const receiptID = receipt?.value?.request_id;
  const [detail, setDetail] = useState(null);
  const currentDetail = detail?.scope === scope && detail?.id === receiptID && available ? detail?.value : null;
  const selfPending = currentDetail?.state === "awaiting_confirmation" &&
    currentDetail.allowed_actions?.includes("confirm") === true;
  const [key] = useState(() => idempotencyKey ?? crypto.randomUUID());
  const [confirmKey] = useState(() => crypto.randomUUID());
  const reasonValid = reason.trim().length > 0 && reasonBytes.encode(reason.trim()).length <= 280 && !/\p{Cc}/u.test(reason);
  const expiry = preview ? Date.parse(preview.expires_at) : NaN;
  const mode = preview?.effective_mode;
  const candidateRef = useRef(candidate);
  candidateRef.current = candidate;

  useEffect(() => () => pending.current?.abort(), []);
  useEffect(() => setReason(initialConfirmReason), [scope, initialConfirmReason]);
  useEffect(() => {
    if (!available || !raw || receiptID) return;
    const own = new AbortController();
    const signal = withScope(own.signal, scope);
    setFailure("");
    previewOperation(candidateRef.current, signal).then(value => {
      if (signal.aborted) return;
      if (value.operation_request?.request_id) {
        setReceipt({ value: value.operation_request });
      } else if (value.authz_version === session.identity?.authz_version) {
        setProof({ raw, scope, value });
      } else {
        setFailure("授权版本已变化，请刷新并重新核对。");
        session.reportAccessFailure?.(403);
      }
    }, error => {
      if (signal.aborted) return;
      if (error.status === 401) session.reportAccessFailure?.(401);
      setFailure(operationErrorMessage(error));
    });
    return () => own.abort();
  }, [available, raw, receiptID, scope, refresh, session.identity?.authz_version, session.reportAccessFailure]);

  useEffect(() => {
    if (!available || !receiptID) return;
    const own = new AbortController();
    const signal = withScope(own.signal, scope);
    operationDetail(receiptID, signal).then(value => {
      if (!signal.aborted) setDetail({ value, scope, id: receiptID });
    }, error => {
      if (!signal.aborted && error.status === 401) session.reportAccessFailure?.(401);
    });
    return () => own.abort();
  }, [available, receiptID, scope, refresh, session.operationEventVersion, session.reportAccessFailure]);

  useEffect(() => {
    if (!Number.isFinite(expiry)) return;
    const timer = setTimeout(() => setProof(null), Math.max(0, expiry - Date.now()));
    return () => clearTimeout(timer);
  }, [expiry]);

  async function change(confirm) {
    if (!available || !ready || pending.current || scope?.aborted ||
        (confirm ? !selfPending || !reasonValid : !preview || !operationModeLabel[mode] || !(expiry > Date.now()))) return;
    const own = new AbortController();
    const identity = session.identity?.user_id;
    const signal = withScope(own.signal, session.scopeSignal);
    pending.current = own;
    setBusy(true);
    setFailure("");
    try {
      const value = confirm ? await confirmOperation(receiptID, {
        expected_revision: currentDetail.revision, snapshot_sha256: currentDetail.snapshot_sha256, reason: reason.trim(),
      }, signal, confirmKey) : await submitOperation(candidate, preview, signal, key);
      if (!signal.aborted && identity === currentIdentity.current) {
        setProof(null);
        setDetail(null);
        setReceipt({ value });
        setRefresh(n => n + 1);
        onAccepted?.(value);
        if (value.state !== "awaiting_confirmation") onSettled?.(value);
      }
    } catch (error) {
      if (signal.aborted) return;
      if (error.status === 401) session.reportAccessFailure?.(401);
      if (error.status === 403 || error.status === 404 || error.status === 409) {
        setProof(null);
        setDetail(null);
      }
      setFailure(operationErrorMessage(error));
    } finally {
      if (pending.current === own) pending.current = null;
      if (!own.signal.aborted) setBusy(false);
    }
  }

  if (!allowed) return null;
  const readOnly = session.identity?.emergency_readonly === true || session.identity?.emergency_read_only === true;
  return <div className="rp-operation-action">
    {!available && <p role="status">{readOnly ? "紧急只读期间操作暂停。" : "实时状态暂不可用，已暂停操作。"}</p>}
    {available && !receiptID && <>
      {children}
      <OperationPreview preview={preview}/>
      {!preview && <p role="status">{failure ? "请重新读取策略预览。" : "正在读取当前策略与冻结范围…"}</p>}
    </>}
    {receiptID && <OperationReceiptLink receipt={receipt.value}/>}
    {selfPending && <label className="rp-operation-reason">确认说明
      <input required maxLength={280} value={reason} onChange={event => setReason(event.target.value)}/>
    </label>}
    {failure && <p role="alert" className="rp-alert">{failure}</p>}
    <div className="rp-actions">
      {onClose && <button type="button" onClick={onClose}>{receiptID ? "关闭" : "取消"}</button>}
      {available && !receiptID && !preview && <button type="button" onClick={() => setRefresh(n => n + 1)}>刷新预览</button>}
      {preview && operationModeLabel[mode] && <button type="button" className="rp-primary" data-testid="operation-submit"
        disabled={busy || !ready || !(expiry > Date.now())} onClick={() => change(false)}>
        {busy ? "等待工单回执…" : operationModeLabel[mode]}</button>}
      {selfPending && <button type="button" className="rp-primary" data-testid="operation-confirm"
        disabled={busy || !ready || !reasonValid} onClick={() => change(true)}>
        {busy ? "等待确认回执…" : "确认执行"}</button>}
      {receiptID && failure && available && <button type="button" onClick={() => setRefresh(n => n + 1)}>刷新工单</button>}
    </div>
  </div>;
}

export function OperationActionDialog({ title, candidate, close, ...props }) {
  return <Overlay open preventOutside title={title} onClose={close}>
    <OperationAction {...props} {...{ candidate }} onClose={close}/>
  </Overlay>;
}
