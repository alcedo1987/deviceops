import React, { useEffect, useState } from "react";
import { Check, Clock, FileText, Layers, Play, ShieldCheck, TriangleAlert, X } from "lucide-react";
import { jarvisRequest } from "../../jarvis-business-client.mjs";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { OriginalBytes, SignedMaterial } from "../../shared/SignedMaterial.jsx";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { canAccessConsoleRoute, consoleHref, parseConsoleRoute } from "../../shell/route.mjs";
import { canaryPath, canaryPlanTitle, healthPercent, readCanary, representativeForPlan, signedBody, validDigest,
  validateHealthMaterial } from "./governance-review.mjs";
import { canGovern, Facts, ReadNotice, ReviewDate, ReviewMutation, useReviewRead } from "./GovernanceReviewUI.jsx";
import "./canary-detail.css";

const returnHash = plan => `#canary-${plan.id}`;
export const batchHref = (plan, batch) => consoleHref("release", "software", {
  task_id: plan.task_id, ...(batch && { batch_id: plan.batch_id }),
}, returnHash(plan));
const deviceHref = id => consoleHref("devices", "running", { device_id: id });
const transitions = {
  OBSERVING: { title: "开始观察", submit: "开始观察" },
  REJECTED: { title: "拒绝评审", submit: "确认拒绝" },
  PASSED: { title: "提交证据并通过评审", submit: "通过评审" },
};
const phaseIndex = { DRAFT: 0, OBSERVING: 1, PASSED: 2, REJECTED: 2 };
const healthFields = [
  ["plan_id", "评审计划"], ["revision", "修订"], ["key_id", "独立观察者"],
  ["manifest_sha256", "正向清单 SHA-256"], ["rollback_manifest_sha256", "回退清单 SHA-256"],
  ["observed_at", "观测时间（Unix 秒）"], ["healthy_device_ids", "健康设备"],
];

function observationDeadline(plan) {
  const start = Date.parse(plan?.observing_at);
  return plan?.state === "OBSERVING" && Number.isFinite(start) && Number.isSafeInteger(plan.observation_seconds) &&
    plan.observation_seconds > 0 ? start + plan.observation_seconds * 1000 : null;
}

function useRemainingSeconds(deadline) {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (deadline === null) return;
    const current = Date.now();
    setNow(current);
    if (deadline <= current) return;
    const timer = setInterval(() => {
      const next = Date.now();
      setNow(next);
      if (deadline <= next) clearInterval(timer);
    }, 1000);
    return () => clearInterval(timer);
  }, [deadline]);
  return deadline === null ? null : Math.max(0, Math.ceil((deadline - now) / 1000));
}

function observationLabel(seconds) {
  return `${Math.floor(seconds / 60).toString().padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")}`;
}

function reviewMaterial(json, plan, deadline) {
  const invalid = validateHealthMaterial(json, plan);
  if (invalid) return invalid;
  if (deadline === null || json.observed_at * 1000 < deadline) return "证据的观测时间须在观察窗口结束后。";
  if (json.healthy_device_ids.length * 100 < plan.target_ids.length * plan.min_success_percent) {
    return "证据中的健康设备比例低于本次评审门槛。";
  }
  return "";
}

function AdvancePlan({ plan, state, deadline, close, done, reload, reportAccessFailure }) {
  const [material, setMaterial] = useState(null);
  const passed = state === "PASSED";
  const rejected = state === "REJECTED";
  const { title, submit } = transitions[state];
  const invalid = passed && material ? reviewMaterial(material.json, plan, deadline) : "";
  return <ReviewMutation title={title} subtitle={`${plan.id} · Canary 评审`} confirmLabel={submit}
    className={`canary-action-dialog${passed ? " canary-action-wide" : ""}${rejected ? " canary-action-danger" : ""}`}
    {...{ close, done, reload, reportAccessFailure }} disabled={passed && (!material || !!invalid)}
    confirm={async (_form, signal) => {
      if (passed && (deadline === null || Date.now() < deadline || !material || invalid)) throw new Error("观察窗口或签名证据暂不满足通过条件。");
      const result = await jarvisRequest(canaryPath(plan.id) + "/advance", signal, {
        revision: plan.revision, state, ...(passed ? signedBody(material) : {}),
      });
      if (result.id !== plan.id || result.revision !== plan.revision + 1 || result.state !== state) throw new Error("评审回执无法核对。");
      return result;
    }}>
    {state === "OBSERVING" && <div className="canary-action-notice"><Clock size={16} aria-hidden="true"/>
      <p>将核对正向、回退签名清单及冻结批次，并启动 {plan.observation_seconds} 秒的观察窗口。</p></div>}
    {rejected && <div className="canary-action-notice"><TriangleAlert size={16} aria-hidden="true"/>
      <p>此计划将标记为已拒绝。关联批次如需回退，请在升级与下发中操作。</p></div>}
    {passed && <SignedMaterial originalLabel="健康证据原件" onChange={setMaterial} previewFields={healthFields}/>}
    {invalid && <p role="alert" className="shared-notice shared-notice--error">{invalid}</p>}
  </ReviewMutation>;
}

function EvidenceOriginal({ plan, close, reportAccessFailure }) {
  const projection = useReviewRead(plan.id, async signal => {
    const reply = await jarvisRequest(canaryPath(plan.id) + "/evidence", signal);
    if (!reply.original || !reply.signature) throw new Error("签名证据原件不完整。");
    return reply;
  }, reportAccessFailure);
  return <Overlay open title="Canary 健康证据原件" subtitle={plan.id} className="canary-action-dialog canary-action-wide" onClose={close}>
    <div className="canary-original-body">
      <ReadNotice name="健康证据原件" read={projection}/>
      {projection.data && <OriginalBytes key={plan.evidence.evidence_sha256} title="健康证据原件" initialView="raw"
        originalBase64={projection.data.original} signatureBase64={projection.data.signature}
        expectedSHA256={plan.evidence.evidence_sha256} validateJSON={value => {
          const failure = validateHealthMaterial(value, { ...plan, revision: plan.revision - 1 });
          if (failure) throw new Error(failure);
        }}/>}
    </div>
    <footer className="canary-detail-footer">
      <button type="button" className="ops-quiet-button" onClick={close}>关闭原件</button>
    </footer>
  </Overlay>;
}

function Stages({ plan, seconds }) {
  const rejected = plan.state === "REJECTED";
  const observing = plan.state === "OBSERVING";
  const phase = phaseIndex[plan.state];
  const stages = ["草稿", "观察中", rejected ? "已拒绝" : "评审通过"];
  return <section className="canary-detail-card" aria-labelledby="canary-stage-heading">
    <header className="canary-card-heading"><h3 id="canary-stage-heading">评审阶段</h3><StatusBadge domain="canary" status={plan.state}/></header>
    <ol className="canary-stages" aria-label="评审阶段进度">
      {stages.map((label, index) => {
        const complete = index === 0 && phase > 0 || index === 1 && phase === 2 && (!rejected || !!plan.observing_at) ||
          index === 2 && plan.state === "PASSED";
        const tone = index === 2 && rejected ? "rejected" : complete ? "done" : index === phase ? "current" : "pending";
        return <li key={label} data-tone={tone} aria-current={index === phase ? "step" : undefined}>
          <span className="canary-stage-marker" aria-hidden="true">{tone === "rejected" ? <X size={13}/> : complete ? <Check size={13}/> : index + 1}</span>
          <strong>{label}</strong>
        </li>;
      })}
    </ol>
    {observing && <div className="canary-observation"><Clock size={15} aria-hidden="true"/>
      {seconds === null ? <span>观察窗口暂无法核对</span> : seconds > 0 ?
        <span>观察窗剩余 <strong>{observationLabel(seconds)}</strong></span> : <span>观察窗口已结束，可提交独立签名证据</span>}
    </div>}
  </section>;
}

function Health({ plan }) {
  const evidence = plan.evidence;
  const health = healthPercent(evidence);
  const min = plan.min_success_percent;
  const meets = health !== null && health >= min;
  return <section className="canary-detail-card canary-health" aria-labelledby="canary-health-heading">
    <header className="canary-card-heading"><h3 id="canary-health-heading">健康占比</h3>
      <span className="canary-health-badge" data-tone={health === null ? "pending" : meets ? "success" : "warning"}>
        {health === null ? plan.state === "DRAFT" ? "待观察" : "待签名证据" : meets ? "达标" : "未达标"}
      </span>
    </header>
    {health === null ? <p className="canary-health-empty">签名健康证据待提交或核验。</p> :
      <div className="canary-health-score"><strong>{Math.floor(health * 10) / 10}%</strong><span>{evidence.healthy} / {evidence.targets} 台健康</span></div>}
    <div className="canary-health-bar">
      {health !== null && <div className="canary-health-progress" role="progressbar" aria-label="签名证据健康达标率"
        aria-valuemin={0} aria-valuemax={100} aria-valuenow={health}>
        <span data-meets={meets} style={{ width: `${health}%` }}/>
      </div>}
      {Number.isFinite(min) && min >= 1 && min <= 100 && <span className="canary-health-threshold" style={{ left: `${min}%` }} aria-hidden="true"/>}
    </div>
    <div className="canary-health-scale"><span>{health === null ? `冻结目标 ${plan.target_ids.length} 台` : "已观测健康设备"}</span><span>最低门槛 {min}%</span></div>
    {health !== null && <Facts entries={[["独立观察者", <AtomicText value={evidence.observer_key_id}/>]]}/>}
  </section>;
}

function EntryBinding({ title, plan, rollback, catalogAccessible }) {
  const number = rollback ? plan.rollback_sequence : plan.sequence;
  const hash = rollback ? plan.rollback_manifest_sha256 : plan.manifest_sha256;
  const label = `${plan.track} / ${number}`;
  return <section className="canary-detail-card canary-entry">
    <h3><FileText size={15} aria-hidden="true"/>{title}</h3>
    <strong>{catalogAccessible ? <a href={consoleHref("signing", "entries", { track: plan.track, sequence: number }, returnHash(plan))}>{label}</a> : label}</strong>
    <p>{rollback ? "同轨道、更低序号并绑定不同制品" : "绑定发布任务制品及轨道高水位"}</p>
    <Facts entries={[["清单 SHA-256", <AtomicText value={hash}/>]]}/>
  </section>;
}

function PlanContents({ plan, session, reference, seconds }) {
  const evidence = plan.evidence;
  const directory = consoleHref("signing", "entries");
  const catalogAccessible = canAccessConsoleRoute(parseConsoleRoute(directory), session);
  return <>
    <Stages {...{ plan, seconds }}/>
    <Health plan={plan}/>
    <div className="canary-entry-pair">
      <EntryBinding title="正向条目" {...{ plan, catalogAccessible }}/>
      <EntryBinding title="回退条目" {...{ plan, catalogAccessible }} rollback/>
    </div>
    <section className="canary-detail-card" aria-labelledby="canary-batch-heading">
      <header className="canary-card-heading">
        <h3 id="canary-batch-heading">灰度批次</h3>
        <a className="ops-quiet-button" href={batchHref(plan)}><Layers size={14} aria-hidden="true"/>查看关联升级任务</a>
      </header>
      <Facts entries={[["计划编号", <AtomicText value={plan.id}/>], ["发布任务", <AtomicText value={plan.task_id} href={batchHref(plan)} copyable={false}/>],
        ["发布批次", <AtomicText value={plan.batch_id} href={batchHref(plan, true)} copyable={false}/>], ["发布轨道", plan.track],
        ["观察窗口", `${plan.observation_seconds} 秒`], ["修订", plan.revision], ["开始观察", <ReviewDate value={plan.observing_at}/>],
        ["评审者", plan.reviewed_by || undefined], ...(reference ? [["本次核对的代表设备", <AtomicText value={reference.id}
          href={deviceHref(reference.id)} copyable={false}/>]] : [])]}/>
      <details className="canary-members"><summary>冻结目标设备 · {plan.target_ids.length} 台</summary><ul>
        {plan.target_ids.map(id => <li key={id}><a href={deviceHref(id)} aria-current={reference?.id === id ? "true" : undefined}>
          <AtomicText value={id} copyable={false}/></a>{reference?.id === id && <span> 本次核对</span>}</li>)}
      </ul></details>
    </section>
    {validDigest(evidence?.evidence_sha256) && <section className="canary-detail-card canary-evidence-digest">
      <header className="canary-card-heading"><h3>签名健康证据</h3><span className="canary-health-badge" data-tone="success">证据已关联</span></header>
      <Facts entries={[["证据 SHA-256", <AtomicText value={evidence.evidence_sha256} copyLabel="复制证据 SHA-256"/>]]}/>
    </section>}
  </>;
}

export function CanaryDetail({ id, close, reportAccessFailure, session, reference, onChanged, returnLink }) {
  const detail = useReviewRead(id, signal => readCanary(id, signal), reportAccessFailure);
  const [advance, setAdvance] = useState(null);
  const [original, setOriginal] = useState(false);
  const plan = detail.data;
  const deadline = observationDeadline(plan);
  const seconds = useRemainingSeconds(deadline);
  const canWrite = canGovern(session, "canary");
  const draft = plan?.state === "DRAFT";
  const observing = plan?.state === "OBSERVING";
  const hasOriginal = plan?.state === "PASSED" && validDigest(plan.evidence?.evidence_sha256);

  function reload() { detail.retry(); onChanged(); }

  return <>
    <Overlay open kind="right-drawer" title="评审详情" className="canary-detail-drawer" onClose={close}
      subtitle={plan && `${canaryPlanTitle(plan)} · ${plan.id}`}>
      <section role="region" aria-label="评审详情" className="canary-drawer-region">
        <div className="canary-drawer-body">
          {returnLink}
          <ReadNotice name="评审详情" read={detail}/>
          {plan && <PlanContents {...{ plan, session, seconds }} reference={representativeForPlan(plan, reference)}/>}
        </div>
        <footer className="canary-detail-footer">
          <button type="button" className="ops-quiet-button" aria-label="关闭评审详情" onClick={close}>关闭</button>
          {canWrite && (draft || observing) && <button type="button" className="ops-quiet-button canary-danger-button"
            onClick={() => setAdvance("REJECTED")}>拒绝评审</button>}
          {canWrite && draft && <button type="button" className="ops-quiet-button canary-primary-button"
            onClick={() => setAdvance("OBSERVING")}><Play size={14} aria-hidden="true"/>开始观察</button>}
          {canWrite && observing && <button type="button" className="ops-quiet-button canary-primary-button" disabled={seconds !== 0}
            onClick={() => setAdvance("PASSED")}><ShieldCheck size={14} aria-hidden="true"/>提交证据并通过</button>}
          {canWrite && hasOriginal && <button type="button" className="ops-quiet-button" onClick={() => setOriginal(true)}>
            <FileText size={14} aria-hidden="true"/>查看健康证据原件</button>}
        </footer>
      </section>
    </Overlay>
    {canWrite && plan && advance && <AdvancePlan key={`${id}:${plan.revision}:${advance}`} {...{ plan, deadline, reload, reportAccessFailure }}
      state={advance} close={() => setAdvance(null)} done={() => { setAdvance(null); reload(); }}/>}
    {canWrite && hasOriginal && original && <EvidenceOriginal {...{ plan, reportAccessFailure }} close={() => setOriginal(false)}/>}
  </>;
}
