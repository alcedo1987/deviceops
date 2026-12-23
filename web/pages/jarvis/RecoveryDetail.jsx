import React, { useState } from "react";
import { Check, CircleX, Clock, FileText, Monitor, Send, ShieldCheck, TriangleAlert } from "lucide-react";
import { hasAction } from "../../shell/capabilities.mjs";
import { OperationReceiptLink } from "../../operations/OperationAction.jsx";
import { operationDraftAction } from "../../operations/operation-intents.mjs";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { canAccessConsoleRoute, consoleHref, parseConsoleRoute } from "../../shell/route.mjs";
import { ApprovalDialog, DispatchDialog, HealthDialog, ProposalOriginalDialog } from "./RecoveryDialogs.jsx";
import "./recovery-detail.css";

const executionNotes = {
  QUEUED: { title: "受控重启已排队", message: "命令已加入独立 mTLS 队列，正在等待设备领取。", icon: Clock },
  EFFECT_UNKNOWN: { title: "效果未知 · 待对账", message: "设备已领取命令。请核对现场状态、设备回执与独立健康证据。", icon: TriangleAlert, tone: "warning" },
  SCHEDULED: { title: "设备仅已安排重启", message: "调度回执确认终端已接受安排，完成状态等待独立健康核验。", icon: Clock },
  VERIFIED: { title: "独立 Ed25519 观测验证通过", message: "已记录独立观察者签名的健康证据。", icon: ShieldCheck, tone: "success" },
  FAILED: { title: "设备回执失败", message: "终端回执报告执行失败。", icon: CircleX, tone: "error" },
  EXPIRED: { title: "派发已过期", message: "派发有效期已结束。", icon: Clock, tone: "warning" },
  UNHEALTHY: { title: "独立核验为不健康", message: "已记录独立观察者签名的不健康结论。", icon: TriangleAlert, tone: "error" },
};

function Time({ value }) {
  if (typeof value !== "string" || value.startsWith("0001-") || !Number.isFinite(Date.parse(value))) return "—";
  return <time dateTime={value}>{new Date(value).toLocaleString("zh-CN", { hour12: false })}</time>;
}

function DeviceLink({ id }) {
  return <AtomicText value={id} href={consoleHref("devices", "running", { device_id: id })} copyable={false}/>;
}

function Facts({ fields }) {
  return <dl className="recovery-detail-facts">{fields.map(([label, value]) =>
    <div key={label}><dt>{label}</dt><dd>{value ?? "—"}</dd></div>)}</dl>;
}

function Lifecycle({ record, execution, executionError }) {
  const approved = !!record.approved_by && !!record.approved_at;
  const health = execution?.state === "VERIFIED" ? "done" : execution?.state === "UNHEALTHY" ? "failed" : "pending";
  const receipt = ["FAILED", "EXPIRED"].includes(execution?.state) || execution?.receipt_status === "failed" ? "failed" :
    execution?.receipt_at ? "done" : "pending";
  const receiptDescription = execution?.receipt_status === "scheduled" ? "已安排重启" : execution?.state === "EXPIRED" ? "派发已过期" :
    receipt === "failed" ? "设备回执失败" : execution?.state === "EFFECT_UNKNOWN" ? "设备已领取，待对账" :
    executionError ? "暂无法核对" : "尚无回执";
  const steps = [
    ["提案创建", "提案已登记", "done"],
    ["原件验签审批", approved ? "已具名审批" : record.state === "EXPIRED" ? "提案已过期" : "等待具名审批",
      approved ? "done" : record.state === "EXPIRED" ? "failed" : "pending"],
    ["mTLS 派发排队", execution ? "已建立派发记录" : executionError ? "暂无法核对" : "尚未派发",
      execution ? "done" : "pending"],
    ["设备调度回执", receiptDescription, receipt],
    ["独立健康核验", health === "done" ? "已独立核验" : health === "failed" ? "已核验为不健康" :
      executionError ? "暂无法核对" : "等待独立证据", health],
  ];
  const current = steps.findIndex(([, , tone]) => tone !== "done");
  return <ol className="recovery-detail-steps" aria-label="恢复五步生命周期">{steps.map(([label, description, tone], index) =>
    <li data-tone={tone} key={label} aria-current={current === index ? "step" : undefined}>
      <span className="recovery-step-marker" aria-hidden="true">{tone === "done" ? <Check size={15}/> : index + 1}</span>
      <strong title={description}>{label}</strong><span className="shared-sr-only">{description}</span>
    </li>)}</ol>;
}

function ExecutionNotice({ state }) {
  const note = executionNotes[state];
  if (!note) return null;
  const Icon = note.icon;
  return <div className="recovery-detail-notice" data-tone={note.tone} role={state === "EFFECT_UNKNOWN" ? "status" : undefined}>
    <Icon size={17} aria-hidden="true"/>
    <div><strong>{note.title}</strong><p>{note.message}</p></div>
  </div>;
}

function ExecutionCard({ execution, error, retry }) {
  return <section className="panel recovery-detail-card" aria-label="派发、回执与独立核验">
    <header className="recovery-detail-card-heading"><h3>派发与设备回执</h3>
      {execution && <StatusBadge domain="recoveryExecution" status={execution.state}/>}
    </header>
    {error ? <div className="shared-notice shared-notice--error" role="alert">
      <span>{error.status === 404 ? "当前记录不可见或已不存在。" : error.message}</span>
      <button type="button" className="ops-quiet-button" onClick={retry}>重试读取</button>
    </div> : <Facts fields={[
      ["指令 ID", execution ? <AtomicText value={execution.command_id}/> : "尚未派发"],
      ["设备回执", execution?.receipt_status === "scheduled" ? "已安排重启" : execution?.receipt_status === "failed" ? "失败" : "未登记"],
      ...(execution ? [
        ["执行状态", <AtomicText value={execution.state} copyable={false}/>],
        ["派发者", <AtomicText value={execution.dispatcher_id}/>],
        ["排队时间", <Time value={execution.queued_at}/>], ["领取时间", <Time value={execution.reserved_at}/>],
        ["回执时间", <Time value={execution.receipt_at}/>],
      ] : []),
    ]}/>}
    <h3>独立健康核验</h3>
    {execution?.health_at ? <Facts fields={[
      ["核验结果", <AtomicText value={execution.state} copyable={false}/>], ["观察时间", <Time value={execution.health_at}/>],
      ["观察者密钥", <AtomicText value={execution.health_key_id}/>], ["提交者", <AtomicText value={execution.health_actor}/>],
    ]}/> : <p className="recovery-detail-muted">{error ? "独立核验状态暂不可用。" : "尚无独立健康核验记录。"}</p>}
  </section>;
}

export function RecoveryDetail({ data, session, canWrite, refresh, reportAccessFailure, notify }) {
  const { record, execution, executionError, agentSource } = data;
  const [intent, setIntent] = useState(null);
  const [receipt, setReceipt] = useState(null);
  const canApprove = canWrite && record.state === "PROPOSED" && !executionError;
  const canDispatch = canWrite && session.capabilities?.recovery_dispatch === true && hasAction(session.identity, operationDraftAction("reboot")) && record.state === "APPROVED" &&
    !execution && !executionError;
  const canCheckHealth = canWrite && ["EFFECT_UNKNOWN", "SCHEDULED"].includes(execution?.state) && !executionError;
  const updated = execution?.health_at || execution?.receipt_at || execution?.reserved_at || execution?.queued_at ||
    record.approved_at || record.created_at;
  const onClose = () => setIntent(null);

  function complete(message) {
    onClose();
    notify(message);
    refresh();
  }

  const dialog = { onClose, reportAccessFailure, reconcile: refresh };
  return <section className="recovery-record-detail" aria-label="恢复提案详情">
    <article className="panel recovery-detail-card">
      <header className="recovery-record-heading">
        <div className="recovery-record-overline"><AtomicText value={record.id}/><span>单设备受控重启</span>
          {agentSource && <span>{agentSource.label}</span>}
          {agentSource?.href && canAccessConsoleRoute(parseConsoleRoute(agentSource.href), session) &&
            <a href={agentSource.href} className="incident-detail-link">返回 Agent 调查</a>}
        </div>
        <div className="recovery-detail-card-heading">
          <h2>{record.device_id} · 受控重启</h2>
          <StatusBadge domain={execution ? "recoveryExecution" : "recoveryProposal"} status={execution?.state ?? record.state}/>
        </div>
        <div className="recovery-record-meta"><Monitor size={15} aria-hidden="true"/><DeviceLink id={record.device_id}/>
          <span>更新于 <Time value={updated}/></span>
        </div>
      </header>
      <Lifecycle {...data}/>
      <ExecutionNotice state={execution?.state}/>
      {canWrite && <div className="recovery-record-actions">
        <button type="button" className="ops-quiet-button" onClick={() => setIntent("view")}>
          <FileText size={15} aria-hidden="true"/>查看提案原件
        </button>
        {canApprove && <button type="button" className="ops-quiet-button recovery-detail-primary" onClick={() => setIntent("approve")}>
          <ShieldCheck size={15} aria-hidden="true"/>校验摘要并审批
        </button>}
        {canDispatch && <button type="button" className="ops-quiet-button recovery-detail-primary" onClick={() => setIntent("dispatch")}>
          <Send size={15} aria-hidden="true"/>派发受控重启
        </button>}
        {canCheckHealth && <button type="button" className="ops-quiet-button recovery-detail-primary" onClick={() => setIntent("health")}>
          <ShieldCheck size={15} aria-hidden="true"/>提交健康核验
        </button>}
      </div>}
    </article>
    <section className="panel recovery-detail-card" aria-label="提案与证据">
      <h3>提案与证据</h3>
      <Facts fields={[
        ["处置依据", canWrite ? "查看经过摘要核对的提案原件。" : "提案原件仅向有处置权限的账号开放。"],
        ["目标设备", <DeviceLink id={record.device_id}/>],
        ["创建者", <AtomicText value={record.created_by}/>], ["创建时间", <Time value={record.created_at}/>],
        ["审批者", <AtomicText value={record.approved_by}/>], ["审批时间", <Time value={record.approved_at}/>],
        ["提案状态", <AtomicText value={record.state} copyable={false}/>], ["有效期至", <Time value={record.expires_at}/>],
        ["提案 SHA-256", <AtomicText value={record.proposal_sha256}/>],
        ["独立观察者", <AtomicText value={execution?.health_key_id} empty="尚无独立观测记录"/>],
      ]}/>
    </section>
    {receipt && <OperationReceiptLink receipt={receipt}/>}
    <ExecutionCard execution={execution} error={executionError} retry={refresh}/>
    {intent === "view" && canWrite && <ProposalOriginalDialog {...{ record, session, reportAccessFailure, onClose }}/>}
    {intent === "approve" && canApprove && <ApprovalDialog {...dialog} {...{ record, session }}
      onDone={() => complete("恢复提案已具名审批。")}/>}
    {intent === "dispatch" && canDispatch && <DispatchDialog {...dialog} record={record}
      onAccepted={value => { setReceipt(value); if (value.state === "queued") refresh(); }}/>}
    {intent === "health" && canCheckHealth && <HealthDialog {...dialog} {...{ record, execution }}
      onDone={() => complete("独立健康核验已记录。")}/>}
  </section>;
}
