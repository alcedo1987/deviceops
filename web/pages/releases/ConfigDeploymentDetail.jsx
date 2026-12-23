import { hasAction } from "../../shell/capabilities.mjs";
import React, { useEffect, useState } from "react";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { usePagedCollection } from "../../shared/usePagedCollection.mjs";
import { consoleHref } from "../../shell/route.mjs";
import { Digest, configFailure, useConfigAction } from "./ConfigDeploymentWizard.jsx";
import { ReleaseTable, useReleaseAccess } from "./ReleaseDetail.jsx";
import { configKinds, configReceiptGroup, readConfigAudit, readConfigTargets, readConfigTask, receiptGroups,
  rollbackConfigTarget } from "./config-deployment-client.mjs";

const phases = {
  QUEUED: "待下发", RESERVED: "已预留", SENT: "已发送", VALIDATED: "已校验", BACKED_UP: "已备份", REPLACED: "文件已替换",
  APPLIED: "参数已应用", RELOADED: "已生效", NO_CHANGE: "无需变更", APPLIED_PENDING_REBOOT: "待设备重启生效",
  RELOAD_FAILED: "重载失败", SKIPPED_UNSUPPORTED: "设备不支持或不可用", SKIPPED_SCOPE: "范围已变化", STALE_BASELINE: "设备当前值已变化",
  FAILED_BEFORE_WRITE: "写入前失败", EXPIRED: "已过期", UNKNOWN: "状态未知", ROLLBACK_QUEUED: "回滚待下发",
  ROLLBACK_VALIDATED: "回滚已校验", RESTORED: "文件已恢复", ROLLED_BACK: "已回滚", ROLLBACK_CONFLICT: "回滚冲突",
  RESTORED_RELOAD_FAILED: "已恢复，重载失败", ROLLBACK_UNKNOWN: "回滚状态未知",
};
const pendingPhases = new Set(["QUEUED", "RESERVED", "SENT", "VALIDATED", "BACKED_UP", "REPLACED",
  "ROLLBACK_QUEUED", "ROLLBACK_VALIDATED", "RESTORED"]);
const when = value => Number.isFinite(Date.parse(value)) ? <time dateTime={value}>{new Date(value).toLocaleString("zh-CN", { hour12: false })}</time> : "—";
const taskSource = async ({ targetId }, signal) => ({ task: await readConfigTask(targetId, signal), items: [], total: 0 });

function Phase({ row }) {
  const code = (row.phase || row.state).toUpperCase();
  const group = configReceiptGroup(code);
  return <div className="rp-config-phase" data-group={group}>
    <strong>{phases[code] || phases[row.state.toUpperCase()] || "状态未知"}</strong>
    <small>{receiptGroups[group]}</small>
    {row.error_code && row.error_code !== "UNSPECIFIED" && <code>{row.error_code}</code>}
  </div>;
}

function TargetDigests({ row }) {
  return <details className="rp-config-target-summary">
    <summary>展开摘要</summary>
    <dl className="rp-config-summary">
      <div><dt>基线 SHA-256</dt><dd><Digest value={row.baseline_sha256}/></dd></div>
      <div><dt>目标 SHA-256</dt><dd><Digest value={row.target_sha256}/></dd></div>
      <div><dt>观测 SHA-256</dt><dd><Digest value={row.observed_sha256}/></dd></div>
      <div><dt>备份 SHA-256</dt><dd><Digest value={row.backup_sha256}/></dd></div>
      <div><dt>可回滚至</dt><dd>{when(row.rollback_until)}</dd></div>
    </dl>
  </details>;
}

function RollbackDialog({ row, task, close, refresh, finished, reportAccessFailure }) {
  const action = useConfigAction(reportAccessFailure);
  const [reason, setReason] = useState("");
  const [checked, setChecked] = useState(false);
  const [key] = useState(() => globalThis.crypto?.randomUUID?.());
  return <Overlay open title="确认回滚设备配置" onClose={close} preventOutside className="rp-config-overlay">
    <form className="rp-form rp-config-form" onSubmit={event => {
      event.preventDefault();
      if (checked && key && action.error?.status !== 409) action.run(
        signal => rollbackConfigTarget({ task, row, key, reason }, signal), finished);
    }}>
      <dl className="rp-config-summary">
        <div><dt>目标设备</dt><dd><AtomicText value={row.device_id} copyable={false}/></dd></div>
        <div><dt>原下发指令</dt><dd><AtomicText value={row.original_command_id} copyable={false}/></dd></div>
        <div><dt>备份 SHA-256</dt><dd><Digest value={row.backup_sha256}/></dd></div>
        <div><dt>可回滚至</dt><dd>{when(row.rollback_until)}</dd></div>
      </dl>
      <p>回滚是独立的止损操作，不提交新的复核工单。仍需原下发指令、备份摘要及有效的回滚凭证。</p>
      <label>回滚原因<input required maxLength={280} value={reason} onChange={event => setReason(event.target.value)} disabled={action.busy}/></label>
      <label className="rp-config-check"><input type="checkbox" checked={checked} onChange={event => setChecked(event.target.checked)} disabled={action.busy}/>
        <span>已核对目标设备和备份摘要</span></label>
      {action.error && <p role="alert" className="rp-alert">{configFailure(action.error)}</p>}
      <div className="rp-actions rp-config-actions">
        <button type="button" onClick={close}>取消</button>
        {action.error?.status === 409 ? <button type="button" onClick={refresh}>刷新回执</button> :
          <button type="submit" className="rp-primary" disabled={action.busy || !checked || !reason.trim() || !key}>确认回滚</button>}
      </div>
    </form>
  </Overlay>;
}

const auditColumns = [
  { key: "occurred_at", header: "时间", renderCell: row => when(row.occurred_at) },
  { key: "device_id", header: "设备", renderCell: row => <AtomicText value={row.device_id} copyable={false}/> },
  { key: "action", header: "动作" },
  { key: "actor_id", header: "操作者", renderCell: row => row.actor_id || row.actor_kind || "—" },
  { key: "attempt_id", header: "关联尝试", renderCell: row => <AtomicText value={row.attempt_id} copyable={false}/> },
  { key: "reason", header: "摘要原因" },
];

export function ConfigDeploymentDetail({ params, session, reportAccessFailure }) {
  const id = params.config_task_id;
  const options = { scopeGeneration: session.version, targetId: id };
  const taskRead = usePagedCollection({ ...options, listKey: "config-task", source: taskSource });
  const task = taskRead.data?.task;
  const targets = usePagedCollection({ ...options, listKey: "config-targets", source: readConfigTargets, enabled: !!task });
  const audit = usePagedCollection({ ...options, listKey: "config-audit", source: readConfigAudit, enabled: !!task });
  const [rollback, setRollback] = useState(null);
  const [message, setMessage] = useState("");
  useReleaseAccess(taskRead.error, reportAccessFailure);
  useReleaseAccess(targets.error, reportAccessFailure);
  useReleaseAccess(audit.error, reportAccessFailure);
  const canWrite = !session.identity?.emergency_read_only && !!task?.canWrite && hasAction(session.identity, "config.rollback");
  const active = !!task && (Object.entries(task.counts).some(([state, count]) => count > 0 && pendingPhases.has(state)) ||
    targets.items.some(row => pendingPhases.has(row.state)));
  const { refreshSilent: refreshTask } = taskRead;
  const { refreshSilent: refreshTargets } = targets;
  const { refreshSilent: refreshAudit } = audit;
  useEffect(() => {
    if (!active || rollback) return;
    const timer = setInterval(() => {
      if (document.visibilityState !== "visible") return;
      refreshTask();
      refreshTargets();
      refreshAudit();
    }, 5000);
    return () => clearInterval(timer);
  }, [active, rollback, refreshTask, refreshTargets, refreshAudit]);

  function refresh() {
    setRollback(null);
    taskRead.retry();
    targets.retry();
    audit.retry();
  }
  const columns = [
    { key: "device_id", header: "设备", renderCell: row => <AtomicText value={row.device_id} copyable={false}/> },
    { key: "state", header: "回执状态", renderCell: row => <Phase row={row}/> },
    { key: "digests", header: "核验摘要", renderCell: row => <TargetDigests row={row}/> },
  ];
  if (canWrite) columns.push({ key: "actions", header: "操作", renderCell: row => row.can_rollback === true && <button type="button"
    className="rp-config-button" onClick={() => setRollback(row)}>回滚</button> });
  const byGroup = Object.fromEntries(Object.keys(receiptGroups).map(key => [key, 0]));
  for (const [code, value] of Object.entries(task?.counts ?? {})) byGroup[configReceiptGroup(code)] += value;
  const back = consoleHref("release", "config", params.config_kind ? { config_kind: params.config_kind } : {});
  return <section className="rp-config-workspace" aria-labelledby="rp-config-detail-title">
    <div className="rp-config-detail-heading">
      <div><a href={back}>返回配置任务列表</a><h2 id="rp-config-detail-title">配置下发详情</h2></div>
      {task && <button type="button" className="rp-config-button" onClick={refresh}>刷新回执</button>}
    </div>
    {!task ? <section className="panel rp-release-list"><ReleaseTable name="配置下发详情" collection={taskRead} columns={[]}/></section> : <>
      <section className="panel rp-release-list">
        <dl className="rp-config-summary">
          <div><dt>任务编号</dt><dd><Digest value={task.task_id}/></dd></div>
          <div><dt>配置类型</dt><dd>{configKinds[task.kind]}</dd></div>
          <div><dt>创建时间</dt><dd>{when(task.created_at)}</dd></div>
          <div><dt>下发原因</dt><dd>{task.reason}</dd></div>
        </dl>
      </section>
      <section className="panel rp-release-list rp-config-table" aria-labelledby="rp-config-targets-title">
        <h3 id="rp-config-targets-title">设备回执</h3>
        <dl className="rp-config-summary" aria-label="可见设备回执分组">
          {Object.entries(receiptGroups).map(([group, label]) => <div key={group} data-group={group}><dt>{label}</dt><dd>{byGroup[group]}</dd></div>)}
        </dl>
        {message && <p role="status">{message}</p>}
        <ReleaseTable name="设备回执" collection={targets} idKey="device_id" columns={columns} empty="当前范围暂无设备回执。"/>
      </section>
      <section className="panel rp-release-list rp-config-table rp-config-audit" aria-labelledby="rp-config-audit-title">
        <h3 id="rp-config-audit-title">配置审计</h3>
        <ReleaseTable name="配置审计" collection={audit} idKey="audit_id" columns={auditColumns} empty="当前范围暂无配置审计记录。"/>
      </section>
    </>}
    {rollback && canWrite && <RollbackDialog row={rollback} task={id} close={() => setRollback(null)} {...{ refresh, reportAccessFailure }}
      finished={() => { setMessage("已受理回滚请求，执行结果以设备回执为准。"); refresh(); }}/>}
  </section>;
}
