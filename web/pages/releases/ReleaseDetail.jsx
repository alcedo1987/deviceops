import { hasAction, operationStartAction } from "../../shell/capabilities.mjs";
import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { ArrowLeft, RefreshCw } from "lucide-react";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { DataTable } from "../../shared/DataTable.jsx";
import { Overlay, useOverlayActive } from "../../shared/OverlayHost.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { usePagedCollection } from "../../shared/usePagedCollection.mjs";
import { canAccessConsoleRoute, consoleHref, parseConsoleRoute } from "../../shell/route.mjs";
import { operationDraftCandidate } from "../../operations/operation-intents.mjs";
import { OperationActionDialog, OperationReceiptLink } from "../../operations/OperationAction.jsx";
import { pauseOperationRelease, pushOperationReleaseBatch } from "../../shell/operation-client.mjs";
import { TaskDeviceProgress } from "./TaskDeviceProgress.jsx";
import { attendanceFilters, canAttendRelease, isActiveAttendance, performReleaseAction, readReleaseAttendance,
  readReleaseBatch, readReleaseTask, releaseActionError, releaseKinds } from "./release-client.mjs";
import { canPushReleaseBatch, needsFirstBatchPush, pollVisibleReleaseProgress, shouldPollReleaseProgress } from "./release-progress.mjs";
import "./release-detail.css";

const actionLabels = { start: "启动", pause: "暂停", resume: "恢复", push: "推进批次", "complete-batch": "完成批次" };
const batchHref = (task, batch, attendance) => consoleHref("release", "software", {
  task_id: task, ...(batch && { batch_id: batch }), ...(attendance && { attendance }),
});
const deviceHref = id => consoleHref("devices", "running", { device_id: id });
const formatDate = value => typeof value === "string" && !value.startsWith("0001-") && Number.isFinite(Date.parse(value))
  ? <time className="rp-time" dateTime={value}>{new Date(value).toLocaleString("zh-CN", { hour12: false })}</time> : "—";

async function taskSource({ targetId, page, pageSize }, signal) {
  const result = await readReleaseTask(targetId, signal);
  return { ...result, items: result.batches.slice((page - 1) * pageSize, page * pageSize), total: result.batches.length };
}
const batchSource = ({ filters, page, pageSize }, signal) => readReleaseBatch({ ...filters, page, pageSize }, signal);
const auditSource = ({ filters, page, pageSize }, signal) => readReleaseAttendance({ ...filters, page, pageSize }, signal);

export function useReleaseAccess(error, reportAccessFailure) {
  useEffect(() => {
    if (error?.status === 401 || error?.status === 403) reportAccessFailure?.(error.status);
  }, [error, reportAccessFailure]);
}

export function ReleaseTable({ name, collection, columns, idKey, empty }) {
  const hidden = collection.error?.status === 401 || collection.error?.status === 403;
  const message = collection.error?.status === 404 ? "当前对象不可见或已不存在。" : `${name}暂不可读取。`;
  return <>
    <DataTable name={name} rows={hidden ? [] : collection.items} loading={collection.loading}
      error={collection.error ? { message } : null} onRetry={collection.retry} {...{ columns, idKey, empty }}/>
    {!collection.loading && !collection.error && (collection.items.length > 0 || collection.page > 1 || collection.capped) &&
      <Pagination listKey={name} page={collection.page} pageSize={collection.pageSize} total={collection.total}
        onChange={collection.changePage} capped={collection.capped}/>}
  </>;
}

function ActionDialog({ action, task, batch, close, finished, setNotice, refresh, canaryHref, onFailure, step5, requiresPlanName = true, allowed = true }) {
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setLocalNotice] = useState(null);
  const submitting = useRef(null);
  useEffect(() => () => submitting.current?.abort(), []);
  const label = actionLabels[action];
  const requiresName = action === "push" && requiresPlanName;

  function dismiss() {
    if (submitting.current) return;
    if (notice) setNotice(notice);
    close();
  }

  async function submit(event) {
    event.preventDefault();
    if (!allowed || submitting.current || notice || requiresName && name !== task.name) return;
    const controller = new AbortController();
    submitting.current = controller;
    setBusy(true);
    try {
      const result = step5 && action === "push" ? await pushOperationReleaseBatch(task.task_id, batch.batch_id, name, controller.signal) :
        step5 && action === "pause" ? await pauseOperationRelease(task.task_id, controller.signal) :
        await performReleaseAction({ action, task: task.task_id, batch: batch?.batch_id, confirmTaskName: name }, controller.signal);
      if (!controller.signal.aborted) finished(result);
    } catch (error) {
      if (!controller.signal.aborted) {
        onFailure(error);
        setLocalNotice(releaseActionError(error));
      }
    } finally {
      if (submitting.current === controller) submitting.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return <Overlay open title={`确认${label}`} onClose={dismiss}>
    <form className="rp-form" onSubmit={submit}>
      <dl className="rp-summary">
        <div><dt>任务名称</dt><dd>{task.name}</dd></div>
        {batch && <div><dt>批次</dt><dd>第 {batch.batch_number} 批</dd></div>}
      </dl>
      {requiresName && <label>输入任务名称<input value={name} required autoComplete="off" disabled={busy || !!notice}
        onChange={event => setName(event.target.value)}/></label>}
      {action === "pause" && <p>止损无需复核。暂停将作废旧计划许可并关闭未领取的派发；恢复时按全任务重审。已领取效果仍需核销。</p>}
      {action === "push" && <p>推进批次会向该批次待下发设备发送制品分发指令。</p>}
      {notice && <div className="rp-alert" role="alert">
        <span>{notice.text}</span>{notice.kind === "canary" && canaryHref && <a href={canaryHref}>前往 Canary 评审</a>}
      </div>}
      <div className="rp-actions">
        <button type="button" disabled={busy} onClick={dismiss}>取消</button>
        {notice ? <button type="button" onClick={refresh}>刷新并核对</button> :
          <button type="submit" className="rp-primary" disabled={!allowed || busy || requiresName && name !== task.name}>
            {busy ? "等待操作回执…" : `确认${label}`}
          </button>}
      </div>
    </form>
  </Overlay>;
}

const batchColumns = [
  { key: "batch_number", header: "批次", renderCell: row => <a className="rp-release-details-link"
    href={batchHref(row.task_id, row.batch_id)}>第 {row.batch_number} 批</a> },
  { key: "status", header: "状态", renderCell: row => <StatusBadge domain="releaseBatch" status={row.status}/> },
  { key: "total_devices", header: "设备数" },
  { key: "succeeded_devices", header: "成功" },
  { key: "failed_devices", header: "失败或重试" },
];

function AttendanceState({ row, primary = false }) {
  if (!row.attendance) return primary ? <StatusBadge domain="releaseBatchDevice" status={row.status}/> : "—";
  const live = isActiveAttendance(row);
  return <span className="rp-badges">
    <StatusBadge domain="releaseAttendance" status={primary && live ? "attending" : row.attendance.state}/>
    {row.attendance.needs_reconciliation === true && <StatusBadge domain="releaseAttendance" status="needs_reconciliation"/>}
  </span>;
}

function ReleaseDetailHelp({ label, children }) {
  return <details className="rp-detail-help">
    <summary aria-label={label}>?</summary>
    <p>{children}</p>
  </details>;
}

const auditColumns = [
  { key: "device_id", header: "设备", atomic: true, renderCell: row => <a href={deviceHref(row.device_id)}><AtomicText value={row.device_id} copyable={false}/></a> },
  { key: "actor_name", header: "接管人" },
  { key: "state", header: "状态", renderCell: row => <AttendanceState row={{ attendance: row }}/> },
  { key: "started_at", header: "开始时间", renderCell: row => formatDate(row.started_at) },
  { key: "finished_at", header: "完成时间", renderCell: row => formatDate(row.finished_at) },
  { key: "result_code", header: "结果", atomic: true, renderCell: row => <AtomicText value={row.result_code} copyable={false}/> },
];

function BatchDeviceTable({ collection, canWrite, canStartOperation, openAttend, openDesktop }) {
  const columns = [
    { key: "device_id", header: "设备", atomic: true, renderCell: row => <a href={deviceHref(row.device_id)}><AtomicText value={row.device_id} copyable={false}/></a> },
    { key: "status", header: "设备状态", renderCell: row => isActiveAttendance(row) ? <AttendanceState row={row} primary/> :
      <StatusBadge domain="releaseBatchDevice" status={row.status}/> },
    { key: "attendance", header: "安装值守", renderCell: row => isActiveAttendance(row) ? formatDate(row.attendance.started_at) : <AttendanceState row={row}/> },
    { key: "error_code", header: "错误码", atomic: true, renderCell: row => <AtomicText value={row.error_code} copyable={false}/> },
    { key: "updated_at", header: "更新时间", renderCell: row => formatDate(row.updated_at) },
  ];
  if (canWrite) columns.push({ key: "actions", header: "操作", renderCell: row => <div className="rp-actions">
    {canStartOperation && row.allowed_actions?.includes("attend_install") && canAttendRelease(row) && <button type="button" onClick={() => openAttend(row)}>接管安装</button>}
    {isActiveAttendance(row) && openDesktop && <button type="button" onClick={() => openDesktop({ id: row.device_id })}>远程桌面</button>}
  </div> });
  return <ReleaseTable name="批次设备" collection={collection} idKey="device_id" columns={columns} empty="当前筛选暂无批次设备。"/>;
}

export function ReleaseDetail({ params, session, reportAccessFailure, onRemoteDesktop, tabs }) {
  const taskId = params.task_id, batchId = params.batch_id;
  const taskRead = usePagedCollection({ listKey: "release-task-batches", source: taskSource, scopeGeneration: session.version, targetId: taskId });
  const batchRead = usePagedCollection({ listKey: "release-batch-devices", source: batchSource, scopeGeneration: session.version,
    filters: { task: taskId, batch: batchId, attendance: params.attendance }, enabled: !!batchId && !!taskRead.data });
  const knownBatch = !!taskRead.data?.batches.some(batch => batch.batch_id === batchId);
  const showAudit = knownBatch || !!batchRead.data;
  const audit = usePagedCollection({ listKey: "release-batch-attendance", source: auditSource, scopeGeneration: session.version,
    filters: { task: taskId, batch: batchId }, enabled: showAudit && !batchRead.error });
  useReleaseAccess(taskRead.error, reportAccessFailure);
  useReleaseAccess(batchRead.error, reportAccessFailure);
  useReleaseAccess(audit.error, reportAccessFailure);
  const [action, setAction] = useState(null);
  const [attend, setAttend] = useState(null);
  const [notice, setNotice] = useState(null);
  const [operationReceipt, setOperationReceipt] = useState(null);
  const overlayActive = useOverlayActive();
  const task = taskRead.data?.task;
  const batch = batchRead.data?.batch;
  const counts = batchRead.data?.status_counts;
  const taskWrite = !!taskRead.data?.canWrite && hasAction(session.identity, "release.lifecycle");
  const batchWrite = taskWrite && !!batchRead.data?.canWrite;
  const step5 = Boolean(session.operationEventVersion);
  const initiate = hasAction(session.identity, operationStartAction("software_release"));
  const forward = taskWrite && initiate && taskRead.data?.allowed_actions?.includes("review_plan");
  const mayPause = !session.identity?.emergency_read_only && (taskRead.data?.allowed_actions?.includes("pause") || !step5 && taskWrite);
  const ready = session.operationsReady === true;
  const canPush = !step5 || ready;
  const mayWrite = notice?.kind !== "reconcile" && notice?.kind !== "canary";
  const canaryLink = consoleHref("canary");
  const canaryHref = canAccessConsoleRoute(parseConsoleRoute(canaryLink), session) ? canaryLink : null;
  const currentAttendance = attend && batchRead.items.some(row => row.device_id === attend.device_id && row.updated_at === attend.updated_at && row.allowed_actions?.includes("attend_install") && canAttendRelease(row));
  const poll = shouldPollReleaseProgress(task, batch, counts, overlayActive || !!action || !!currentAttendance);
  const { refreshSilent: refreshTask } = taskRead;
  const { refreshSilent: refreshBatch } = batchRead;
  const { refreshSilent: refreshAudit } = audit;
  useLayoutEffect(() => {
    if (!poll) return;
    return pollVisibleReleaseProgress(signal => {
      refreshTask(signal);
      refreshBatch(signal);
      refreshAudit(signal);
    });
  }, [poll, refreshTask, refreshBatch, refreshAudit]);

  function onFailure(error) {
    if (error.status === 401 || error.status === 403) reportAccessFailure?.(error.status);
  }

  function refresh(clear = false) {
    setAction(null); setAttend(null);
    if (clear) { setNotice(null); setOperationReceipt(null); }
    taskRead.retry(); batchRead.retry(); audit.retry();
  }

  function finishAction(result) {
    setNotice({ kind: "success", text: action.type === "push" ?
      `指令发送成功 ${result.success_count} 台，失败 ${result.fail_count} 台（含跳过 ${result.skipped_count} 台）。` :
      `服务端已确认${actionLabels[action.type]}。` });
    refresh();
  }

  const breadcrumbs = <nav className="rp-detail-breadcrumb" aria-label="发布路径">
    <a href={consoleHref("release", "software")} aria-label="返回升级任务"><ArrowLeft size={14} aria-hidden="true"/>升级与下发</a>
    {batchId && <a href={batchHref(taskId)}>返回任务详情</a>}
    {task && <AtomicText value={task.task_id} copyable={false}/>}
  </nav>;
  if (!task) return <section className="rp-detail-page">
    <header className="rp-detail-heading">{breadcrumbs}<h1>升级任务详情</h1></header>
    {tabs}
    <section className="rp-panel rp-detail-card">
      <ReleaseTable name="任务详情" collection={taskRead} columns={[]} idKey="batch_id"/>
    </section>
  </section>;
  const batches = taskRead.data.batches;
  const completedBatches = batches.filter(row => row.status === "completed").length;
  const taskBatchColumns = taskWrite && mayWrite && task.status === "running" ? [...batchColumns, {
    key: "actions", header: "操作", renderCell: row => canPushReleaseBatch(task, row) &&
      <button type="button" disabled={!canPush} onClick={() => setAction({ type: "push", batch: row })}>推进批次</button>,
  }] : batchColumns;
  const upgradeKind = Object.hasOwn(releaseKinds, task.upgrade_kind) ? task.upgrade_kind : null;
  return <section className="rp-detail-page">
    <header className="rp-detail-heading">
      {breadcrumbs}
      <div className="rp-detail-title-row">
        <div>
          <h1>{task.name}</h1>
          <p>{task.file_name || "文件名称未登记"} · {task.artifact_version || "版本未登记"}</p>
        </div>
        <div className="rp-badges">
          {upgradeKind && <span className="rp-release-kind" data-kind={upgradeKind}>
            {upgradeKind === "device_agent" ? "DeviceAgent 自升级" : releaseKinds[upgradeKind]}</span>}
          <StatusBadge domain="releaseTask" status={task.status}/>
        </div>
      </div>
    </header>
    {tabs}
    <section className="rp-panel rp-detail-card" aria-labelledby="release-status-heading">
      <h2 id="release-status-heading">发布状态</h2>
      <dl className="rp-detail-facts" aria-label="设备发布统计">
        <div><dt>发布标识</dt><dd><AtomicText value={task.task_id} copyLabel="复制发布标识"/></dd></div>
        <div><dt>批次进度</dt><dd title="已完成 / 全部批次">{completedBatches} / {batches.length}</dd></div>
        <div><dt>目标设备</dt><dd>{task.total_devices == null ? "—" : `${task.total_devices} 台`}</dd></div>
      </dl>
      <TaskDeviceProgress task={task}/>
      {task.description && <p className="rp-detail-description">{task.description}</p>}
      <div className="rp-actions rp-detail-actions">
        {taskWrite && mayWrite && !batchRead.error && <>
          {forward && task.status === "draft" && <button className="rp-detail-primary" type="button" disabled={!ready} onClick={() => setAction({ type: "start" })}>启动</button>}
          {forward && task.status === "paused" && <button type="button" disabled={!ready} onClick={() => setAction({ type: "resume" })}>恢复</button>}
        </>}
        {task.status === "running" && mayPause && <button type="button" onClick={() => setAction({ type: "pause" })}>暂停</button>}
        <button type="button" onClick={() => refresh(true)}><RefreshCw size={14} aria-hidden="true"/>刷新并核对</button>
        {taskWrite && <ReleaseDetailHelp label="推进批次说明">
          确认当前灰度批次安装正常后，再手动放行下一批设备。发现异常时可暂停分发。
        </ReleaseDetailHelp>}
      </div>
      {operationReceipt && <OperationReceiptLink receipt={operationReceipt}/>}
      {step5 && !ready && forward && <p role="status">实时状态暂不可用，已暂停前向操作。止损仍按原权限办理。</p>}
      {notice && <div className={notice.kind === "success" ? "rp-note" : "rp-alert"} role={notice.kind === "success" ? "status" : "alert"}>
        <span>{notice.text}</span>{notice.kind === "canary" && canaryHref && <a href={canaryHref}>前往 Canary 评审</a>}
      </div>}
    </section>
    {!batchId ? <section className="rp-panel rp-detail-card"><h2>发布批次</h2>
      {taskWrite && mayWrite && needsFirstBatchPush(task, batches) &&
        <p className="rp-note">任务已启动，尚未开始分发。请在首批设备所在行选择「推进批次」。</p>}
      <ReleaseTable name="发布批次" collection={taskRead} columns={taskBatchColumns} idKey="batch_id"/>
    </section> : <>
      <section className="rp-panel rp-detail-card" aria-labelledby="release-batch-heading">
        <div className="rp-detail-batch-heading">
          <h2 id="release-batch-heading">批次详情</h2>
          {batch && <div className="rp-badges"><span>第 {batch.batch_number} 批</span>
            <StatusBadge domain="releaseBatch" status={batch.status}/><AtomicText value={batch.batch_id}/></div>}
        </div>
        {batch && <>
          <div className="rp-detail-batch-toolbar">
            <nav className="rp-actions rp-filters" aria-label="安装值守筛选">
              <a href={batchHref(taskId, batchId)} aria-current={!params.attendance ? "page" : undefined}>全部设备</a>
              {Object.entries(attendanceFilters).map(([value, label]) => <a key={value} aria-current={params.attendance === value ? "page" : undefined}
                href={batchHref(taskId, batchId, value)}>{label} <strong>{counts[value]}</strong></a>)}
              <ReleaseDetailHelp label="人工接管说明">
                Windows 静默安装等待人工处理时，可接管到终端桌面，配合远程桌面完成安装。
              </ReleaseDetailHelp>
            </nav>
            <div className="rp-actions rp-detail-actions">
              {batchWrite && mayWrite && canPushReleaseBatch(task, batch, counts.pending) &&
                <button type="button" disabled={!canPush} onClick={() => setAction({ type: "push", batch })}>推进批次</button>}
              {batchWrite && mayWrite && batch.status !== "completed" && ["running", "paused"].includes(task.status) &&
                <button type="button" onClick={() => setAction({ type: "complete-batch", batch })}>完成批次</button>}
            </div>
          </div>
        </>}
        <BatchDeviceTable collection={batchRead} canWrite={batchWrite && mayWrite && task.status === "running" && batch?.status === "pushing"}
          canStartOperation={initiate && ready} openAttend={setAttend} openDesktop={onRemoteDesktop}/>
      </section>
      {showAudit && !batchRead.error && <section className="rp-panel rp-detail-card"><h2>安装值守审计</h2>
        <ReleaseTable name="安装值守审计" collection={audit} columns={auditColumns} idKey="attempt_id" empty="当前批次暂无人工接管记录。"/>
      </section>}
    </>}
    {action && forward && mayWrite && ["start", "resume"].includes(action.type) && <ReleasePlanDialog
      action={action.type} task={task} batches={batches} requiresName={taskRead.data?.requires_plan_name === true} close={() => setAction(null)}
      onSettled={receipt => { setOperationReceipt(receipt); refresh(); }}/>}
    {action && (action.type === "pause" ? mayPause : taskWrite && mayWrite && !["start", "resume"].includes(action.type)) && <ActionDialog action={action.type} task={task}
      batch={action.batch} finished={finishAction} step5={step5} requiresPlanName={!step5 || taskRead.data?.requires_plan_name === true} allowed={action.type !== "push" || canPush}
      close={() => setAction(null)} refresh={() => refresh(true)} setNotice={setNotice} {...{ canaryHref, onFailure }}/>}
    {currentAttendance && batchWrite && initiate && mayWrite && <OperationActionDialog title="确认接管安装"
      candidate={operationDraftCandidate("release.attend_install", { objectID: taskId, devices: [attend.device_id],
        input: { device_id: attend.device_id, batch_id: batchId, revision: attend.updated_at } })}
      close={() => setAttend(null)} onSettled={receipt => { setOperationReceipt(receipt); refresh(); }}>
      <p>仅对此设备独立评估。获准后需要当面指令流领取，普通轮询不会领取。安装结果以终端回执为准。</p>
    </OperationActionDialog>}
  </section>;
}

function ReleasePlanDialog({ task, batches, action, requiresName, close, onSettled }) {
  const [name, setName] = useState("");
  return <OperationActionDialog title={action === "resume" ? "重新复核发布计划" : "核对完整发布计划"}
    candidate={operationDraftCandidate("release." + action, { objectID: task.task_id, input: requiresName ? { confirm_task_name: task.name } : {} })}
    ready={!requiresName || name === task.name} {...{ close, onSettled }}>
    <dl className="rp-detail-facts">
      <div><dt>任务</dt><dd>{task.name}</dd></div>
      <div><dt>批次</dt><dd>{batches.length}</dd></div>
      <div><dt>制品</dt><dd>{task.file_name} · {task.artifact_version}</dd></div>
    </dl>
    <p>{action === "resume" ? "暂停已作废旧许可。重新核对整个计划，仅继续可以安全推进的剩余批次。" :
      "只需为完整发布计划办理一次复核（包括全部目标和预取批次）；获准后按冻结顺序推进各批次。"}</p>
    {requiresName && <label>输入任务名称<input value={name} autoComplete="off" onChange={event => setName(event.target.value)}/></label>}
  </OperationActionDialog>;
}
