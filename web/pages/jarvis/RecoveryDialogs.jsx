import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { ShieldCheck, TriangleAlert } from "lucide-react";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { DevicePicker } from "../../shared/DevicePicker.jsx";
import { OperationActionDialog } from "../../operations/OperationAction.jsx";
import { operationDraftCandidate } from "../../operations/operation-intents.mjs";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { RoundSelect, selectOptions } from "../../shared/RoundSelect.jsx";
import { SignedMaterial, VerifiedOriginal } from "../../shared/SignedMaterial.jsx";
import {
  approveRecoveryProposal, checkRecoveryHealth, checkRecoveryProposal, createRecoveryProposal,
  recoveryPath, recoveryWriteFailure, submitRecoveryHealth,
} from "./recovery-data.mjs";
import "./recovery-dialogs.css";

const proposalDurations = selectOptions({ 600: "10 分钟", 1200: "20 分钟", 3600: "60 分钟" });
const healthInputs = [
  ["job_id", "提案 ID"], ["device_id", "设备 ID"], ["command_id", "指令 ID"],
  ["proposal_sha256", "提案 SHA-256"], ["key_id", "独立观察者密钥"],
  ["verdict", "观察结论"], ["observed_at", "观察时间（Unix 秒）"], ["evidence_sha256", "证据 SHA-256"],
];

function WriteDialog({
  title, subtitle, submitLabel, wide = false, danger = false, ready = true, work, onDone, onClose,
  reconcile, reportAccessFailure, children,
}) {
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState(null);
  const pending = useRef(null);
  const cancel = useRef(null);

  useLayoutEffect(() => () => pending.current?.abort(), []);

  async function submit(event) {
    event.preventDefault();
    if (!ready || pending.current || failure?.reconcile) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setFailure(null);
    try {
      const result = await work(controller.signal);
      if (!controller.signal.aborted) onDone(result);
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error.status === 401 || error.status === 403) reportAccessFailure?.(error.status);
      setFailure(recoveryWriteFailure(error));
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  function close() {
    if (!pending.current) onClose();
  }

  return <Overlay open onClose={close} title={title} subtitle={subtitle} preventOutside={busy} initialFocusRef={cancel}
    className={`recovery-dialog${wide ? " recovery-dialog--wide" : ""}`}>
    <form className="recovery-dialog-form" onSubmit={submit}>
      <div className="recovery-dialog-body">
        <fieldset className="recovery-dialog-fields" disabled={busy || !!failure?.reconcile}>{children}</fieldset>
        {failure && <div className="shared-notice shared-notice--error recovery-dialog-error" role="alert">
          <span>{failure.message}</span>
          {failure.reconcile && <button className="recovery-dialog-button" type="button" onClick={() => { onClose(); reconcile(); }}>
            刷新并核对
          </button>}
        </div>}
      </div>
      <footer className="recovery-dialog-footer">
        <button ref={cancel} type="button" className="recovery-dialog-button" onClick={close} disabled={busy}>取消</button>
        <button type="submit" className={`recovery-dialog-button ${danger ? "recovery-dialog-danger" : "recovery-dialog-primary"}`}
          disabled={!ready || busy || !!failure?.reconcile}>
          {busy ? "正在提交…" : submitLabel}
        </button>
      </footer>
    </form>
  </Overlay>;
}

export function CreateProposal({ session, reportAccessFailure, canSubmit = true, initialDevice = null, ...dialog }) {
  const [device, setDevice] = useState(initialDevice);
  const [title, setTitle] = useState("");
  const [reason, setReason] = useState("");
  const [ttl, setTTL] = useState("1200");
  const proposalReason = `提案标题：${title.trim()}\n\n处置依据：${reason.trim()}`;
  const tooLong = new TextEncoder().encode(proposalReason).length > 4096;

  return <WriteDialog title="创建恢复提案" subtitle={initialDevice?.id} submitLabel="创建恢复提案" wide
    ready={canSubmit && !!device && !!title.trim() && !!reason.trim() && !tooLong}
    work={signal => createRecoveryProposal(device?.id, proposalReason, Number(ttl), signal)}
    reportAccessFailure={reportAccessFailure} {...dialog}>
    <DevicePicker compact presentation="recovery" compactOrganizationTree value={device} onChange={setDevice}
      scopeGeneration={session.version} reportAccessFailure={reportAccessFailure}/>
    <label className="recovery-dialog-field">提案标题
      <input value={title} maxLength={128} required onChange={event => setTitle(event.target.value)}/>
    </label>
    <label className="recovery-dialog-field">处置依据
      <textarea rows={3} value={reason} maxLength={4096} required onChange={event => setReason(event.target.value)}/>
    </label>
    <label className="recovery-dialog-field">提案有效期
      <RoundSelect label="提案有效期" value={ttl} onChange={setTTL} options={proposalDurations}/>
    </label>
    <p className="recovery-dialog-notice">创建需审批的故障恢复提案，提交至「恢复事件中心」。具名审批后另行派发。<br/>
      恢复动作 · 单设备受控重启</p>
    {!canSubmit && <p className="shared-notice" role="status">{session.capabilities?.recovery ?
      "当前会话无权提交故障恢复提案。" : "当前环境尚未启用故障恢复提案。"}</p>}
    {tooLong && <p className="shared-notice shared-notice--error" role="alert">标题与处置依据合计最多 4096 字节。</p>}
  </WriteDialog>;
}

function ProposalOriginal({ record, session, reportAccessFailure, onVerified, rawLabel }) {
  return <VerifiedOriginal source={"/api/v1/ops/jarvis" + recoveryPath(record.id) + "/proposal"}
    expectedSHA256={record.proposal_sha256} rawLabel={rawLabel} initialView="formatted" scopeGeneration={session.version}
    onAccessError={reportAccessFailure} onVerified={onVerified} validateJSON={json => checkRecoveryProposal(json, record)}/>;
}

export function ProposalOriginalDialog({ record, session, reportAccessFailure, onClose }) {
  return <Overlay open onClose={onClose} title="恢复提案原件" subtitle={record.id} className="recovery-dialog recovery-dialog--wide">
    <div className="recovery-dialog-body">
      <ProposalOriginal {...{ record, session, reportAccessFailure }}/>
    </div>
    <footer className="recovery-dialog-footer">
      <button type="button" className="recovery-dialog-button" onClick={onClose}>关闭原件</button>
    </footer>
  </Overlay>;
}

function useRemainingSeconds(expiresAt) {
  const [now, setNow] = useState(Date.now);
  const expires = Date.parse(expiresAt);

  useEffect(() => {
    if (!Number.isFinite(expires) || expires <= Date.now()) return;
    const interval = setInterval(() => {
      const current = Date.now();
      setNow(current);
      if (current >= expires) clearInterval(interval);
    }, 1000);
    return () => clearInterval(interval);
  }, [expires]);

  return Number.isFinite(expires) ? Math.max(0, Math.ceil((expires - now) / 1000)) : null;
}

function RemainingTime({ expiresAt, seconds }) {
  if (seconds === null) return "—";
  const minutes = Math.floor(seconds / 60);
  return <time dateTime={expiresAt} title={new Date(expiresAt).toLocaleString("zh-CN", { hour12: false })}>
    {seconds ? `${minutes} 分 ${String(seconds % 60).padStart(2, "0")} 秒` : "已到期"}
  </time>;
}

export function ApprovalDialog({ record, session, reportAccessFailure, ...dialog }) {
  const [material, setMaterial] = useState(null);
  const [confirmed, setConfirmed] = useState(false);
  const seconds = useRemainingSeconds(record.expires_at);
  return <WriteDialog title="校验摘要并审批" subtitle={`${record.id} · ${record.device_id}`} submitLabel="确认审批" wide
    ready={!!material && confirmed && seconds > 0} work={signal => {
      if (!confirmed) throw new Error("请显式勾选核对确认。");
      if (!(Date.parse(record.expires_at) > Date.now())) throw new Error("提案已到期，请刷新并核对。");
      return approveRecoveryProposal(record, material, session.identity.user_id, signal);
    }} reportAccessFailure={reportAccessFailure} {...dialog}>
    <dl className="recovery-dialog-review-meta">
      <div><dt>目标设备</dt><dd><AtomicText value={record.device_id} copyable={false}/></dd></div>
      <div><dt>有效期剩余</dt><dd><RemainingTime expiresAt={record.expires_at} seconds={seconds}/></dd></div>
      <div><dt>具名审批人</dt><dd><strong>{session.identity.username}</strong></dd></div>
    </dl>
    <ProposalOriginal {...{ record, session, reportAccessFailure }} rawLabel="审批提案原件"
      onVerified={verified => { setMaterial(verified); setConfirmed(false); }}/>
    <label className="recovery-dialog-confirm">
      <input type="checkbox" checked={confirmed} disabled={!material || !(seconds > 0)} onChange={event => setConfirmed(event.target.checked)}/>
      我已核对原文、完整 SHA-256、目标与有效期
    </label>
  </WriteDialog>;
}

export function DispatchDialog({ record, onClose, onAccepted }) {
  return <OperationActionDialog title="派发受控重启" close={onClose} onAccepted={onAccepted}
    candidate={operationDraftCandidate("reboot.recovery", {
      objectID: record.id, input: { proposal_sha256: record.proposal_sha256 },
    })}>
    <div className="recovery-dialog-notice recovery-dialog-warning">
      <TriangleAlert size={16} aria-hidden="true"/>
      <p>目标 {record.device_id}。请先与现场确认当前业务允许重启。</p>
    </div>
    <p>提案 SHA-256 <AtomicText value={record.proposal_sha256}/></p>
  </OperationActionDialog>;
}

export function HealthDialog({ record, execution, ...dialog }) {
  const [material, setMaterial] = useState(null);
  return <WriteDialog title="提交独立健康核验" subtitle={`${record.id} · ${record.device_id}`} submitLabel="提交健康核验" wide ready={!!material}
    work={signal => submitRecoveryHealth(record, execution, material, signal)} {...dialog}>
    <div className="recovery-dialog-notice recovery-dialog-health">
      <ShieldCheck size={16} aria-hidden="true"/><p>提交独立观察者签名原件，供服务端核验设备、指令和观察结论。</p>
    </div>
    <SignedMaterial originalLabel="健康核验原件" signatureLabel="签名" previewFields={healthInputs}
      validateJSON={json => checkRecoveryHealth(json, record, execution)} onChange={setMaterial}/>
  </WriteDialog>;
}
