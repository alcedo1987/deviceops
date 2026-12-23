import { hasAction } from "../../shell/capabilities.mjs";
import React, { useEffect, useId, useRef, useState } from "react";
import { OperationAction, OperationActionDialog, OperationReceiptLink } from "../../operations/OperationAction.jsx";
import { operationDraftAction, operationDraftCandidate } from "../../operations/operation-intents.mjs";
import { operationRequestHref } from "../../shell/operation-client.mjs";
import { DataTable } from "../../shared/DataTable.jsx";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { consoleHref } from "../../shell/route.mjs";
import { useDeviceReading } from "../devices/use-device-reading.mjs";
import {
  listOTAArtifacts, listOTAJobs, otaWindowTime, previewOTAJob,
  readOTAArtifact, readOTAJob, readOTATarget, revokeOTAArtifact, stopOTAJob, uploadOTAArtifact,
} from "./ota-client.mjs";
import "./ota-workspace.css";

const jobHref = id => consoleHref("release", "ota", id ? { ota_task_id: id } : {});
const platforms = { windows: "Windows", linux: "Linux", android: "Android", macos: "macOS" };
const trust = { verified: "已验证", revoked: "已撤销", legacy_unverified: "旧制品 · 未验证", trust_unavailable: "当前信任不可用" };
const states = {
  DRAFT: "草稿", APPROVED_FOR_STAGE: "准予暂存", ACTIVE: "执行中", STOPPED: "已停止", CANCELLED: "已取消",
  EXPIRED: "已过期", FINISHED: "已结束", STAGING: "暂存中", STAGED: "已暂存", READY: "待执行",
  APPLY_MAY_HAVE_STARTED: "可能已开始安装", APPLIED_PENDING_REBOOT: "安装后待重启",
  REBOOT_MAY_HAVE_STARTED: "可能已开始重启", VERIFYING: "独立核对中", UNKNOWN: "结果未知",
  RECOVERY_PENDING: "待受控恢复", RECOVERED: "已恢复", VERIFIED: "已独立验证", FAILED: "失败",
  PENDING: "待第二人审批", APPROVED: "已审批", REMOVED: "已移除",
};
const phases = { APPLY: "安装", REBOOT: "重启", RECOVER: "恢复" };
const recovery = { NONE: "不可原生恢复", A_B: "批准的 A/B 恢复", VENDOR_NATIVE: "批准的厂商原生恢复" };
const why = {
  TRUST_REVOKED: "制品信任撤销", OPERATOR_STOP: "人工停止后续动作",
  MAINTENANCE_CHANGE: "已核对维护安排", RECOVERY_APPROVED: "已核对原生恢复条件",
};
const scopeSignal = (own, session) => session.scopeSignal ? AbortSignal.any([own, session.scopeSignal]) : own;
const errorText = error => [400, 401, 403, 404, 409, 413, 503].includes(error?.status) ?
  error.message : "OTA 请求无法核对，请重新读取。";

function ObservationTime({ value }) {
  if (!value) return "未采集";
  const seconds = Math.floor((Date.now() - Date.parse(value)) / 1000);
  const elapsed = seconds < 0 ? "须核对时钟" : seconds < 60 ? `${seconds} 秒前` :
    seconds < 3600 ? `${Math.floor(seconds / 60)} 分钟前` : `${Math.floor(seconds / 3600)} 小时前`;
  return <><time dateTime={value}>{value}</time> · {elapsed}</>;
}

function ReadNotice({ read }) {
  if (read.loading) return <p className="rp-note" role="status">正在读取 OTA 数据…</p>;
  return read.error && <p className="rp-ota-error" role="alert">{errorText(read.error)}{" "}
    <button type="button" onClick={read.retry}>重新读取</button>
  </p>;
}

function Window({ row }) {
  let format;
  try {
    format = new Intl.DateTimeFormat("zh-CN", {
      timeZone: row.iana_zone, dateStyle: "short", timeStyle: "long", hourCycle: "h23",
    });
  } catch {
    format = null;
  }
  return <div className="rp-ota-window">
    <span><time dateTime={row.window_start}>{row.window_start}</time> 至 <time dateTime={row.window_end}>{row.window_end}</time>（UTC）</span>
    {format && <span>{format.format(new Date(row.window_start))} 至 {format.format(new Date(row.window_end))}（{row.iana_zone}）</span>}
  </div>;
}

function useAction(session, reportAccessFailure) {
  const pending = useRef(null);
  const [loading, setLoading] = useState(false);
  const [failure, setFailure] = useState("");
  useEffect(() => () => pending.current?.abort(), []);
  async function submit(task, after, conflict) {
    if (pending.current) return;
    const own = new AbortController();
    pending.current = own;
    const signal = scopeSignal(own.signal, session);
    setLoading(true);
    setFailure("");
    try {
      const response = await task(signal);
      if (!signal.aborted) after(response);
    } catch (error) {
      if (signal.aborted) return;
      if (error?.status === 401) reportAccessFailure?.(401);
      if (error?.status === 409) conflict?.();
      setFailure(errorText(error));
    } finally {
      pending.current = null;
      if (!signal.aborted) setLoading(false);
    }
  }
  return { loading, failure, submit };
}

function ActionDialog({ action, session, reportAccessFailure, close, saved, conflict }) {
  const [confirmed, setConfirmed] = useState(false);
  const [key] = useState(() => crypto.randomUUID());
  const { loading, failure, submit } = useAction(session, reportAccessFailure);
  return <Overlay open preventOutside title={action.title} subtitle={action.subject}
    className="rp-ota-dialog" onClose={() => { if (!loading) close(); }}>
    <form onSubmit={event => {
      event.preventDefault();
      if (confirmed) submit(signal => action.write(key, signal), saved, () => { setConfirmed(false); conflict(); });
    }}>
      <p>{action.note}</p>
      <p>原因 · {why[action.reason]}</p>
      <label className="rp-ota-check"><input type="checkbox" checked={confirmed} disabled={loading}
        onChange={event => setConfirmed(event.target.checked)}/>我确认此 OTA 操作</label>
      {failure && <p role="alert" className="rp-ota-error">{failure}</p>}
      <footer className="rp-ota-controls">
        <button type="button" onClick={close} disabled={loading}>取消</button>
        <button type="submit" disabled={!confirmed || loading}>{loading ? "正在提交…" : "确认提交"}</button>
      </footer>
    </form>
  </Overlay>;
}

function PublishDialog({ session, close, saved, reportAccessFailure }) {
  const [files, setFiles] = useState({});
  const [key, setKey] = useState(() => crypto.randomUUID());
  const [confirmed, setConfirmed] = useState(false);
  const action = useAction(session, reportAccessFailure);
  return <Overlay open preventOutside title="上架 OTA 制品" subtitle="上传受信清单、独立签名和对应制品"
    className="rp-ota-dialog" onClose={() => { if (!action.loading) close(); }}>
    <form onSubmit={event => {
      event.preventDefault();
      if (confirmed && files.manifest && files.signature && files.blob) {
        action.submit(signal => uploadOTAArtifact(files, key, signal), saved);
      }
    }}>
      <fieldset disabled={action.loading}>
        <legend>制品文件</legend>
        {Object.entries({ manifest: "规范清单", signature: "签名文件", blob: "合成制品文件" }).map(([name, label]) =>
          <label key={name}>{label}<input type="file" required onChange={event => {
            const file = event.target.files[0];
            setFiles(current => ({ ...current, [name]: file })); setConfirmed(false); setKey(crypto.randomUUID());
          }}/></label>)}
        <label className="rp-ota-check"><input type="checkbox" checked={confirmed} onChange={event => setConfirmed(event.target.checked)}/>
          我确认提交这些对应文件供服务端核验</label>
      </fieldset>
      {action.failure && <p role="alert" className="rp-ota-error">{action.failure}</p>}
      <footer className="rp-ota-controls">
        <button type="button" disabled={action.loading} onClick={close}>取消</button>
        <button type="submit" disabled={!confirmed || action.loading}>提交制品</button>
      </footer>
    </form>
  </Overlay>;
}

function JobWizard({ artifact, canCreate, session, saved, close, reportAccessFailure }) {
  const [draft, setDraft] = useState({ devices: "", start: "", end: "", startOffset: "", endOffset: "", zone: "", batch: "1" });
  const [preview, setPreview] = useState(null);
  const [accepted, setAccepted] = useState(false);
  const action = useAction(session, reportAccessFailure);
  const input = {
    file_id: artifact.file_id, device_ids: draft.devices.split(/\s+/).filter(Boolean),
    window_start: otaWindowTime(draft.start, draft.startOffset), window_end: otaWindowTime(draft.end, draft.endOffset),
    iana_zone: draft.zone, batch_size: Number(draft.batch),
  };
  function change(name, value) {
    setDraft(current => ({ ...current, [name]: value }));
    setPreview(null);
  }
  const field = (name, label, type = "text", props = {}) => <label>{label}<input {...props} required type={type}
    value={draft[name]} onChange={event => change(name, event.target.value)}/></label>;
  const maySubmit = canCreate && preview?.can_create && preview.targets.length > 0;
  const { device_ids: devices, ...stageFields } = input;
  const candidate = maySubmit ? operationDraftCandidate("ota.stage", {
    objectID: artifact.file_id, devices, input: { ...stageFields, preview_sha256: preview.preview_digest },
  }) : null;
  return <Overlay open preventOutside title={canCreate ? "新建 OTA 任务" : "预检 OTA 维护窗"} subtitle={artifact.target_version} className="rp-ota-dialog"
    onClose={() => { if (!action.loading) close(); }}>
    {!accepted && <form onSubmit={event => {
      event.preventDefault();
      action.submit(signal => previewOTAJob(input, signal), setPreview);
    }}>
      <fieldset disabled={action.loading}>
        <legend>制品、设备与维护窗</legend>
        <label>设备 ID（每行一台）<textarea required rows={3} maxLength={10_100} value={draft.devices}
          onChange={event => change("devices", event.target.value)}/></label>
        <div className="rp-ota-field-pair">{field("start", "开始时间", "datetime-local")}
          {field("startOffset", "开始 UTC 偏移", "text", { placeholder: "+08:00", maxLength: 6 })}</div>
        <div className="rp-ota-field-pair">{field("end", "结束时间", "datetime-local")}
          {field("endOffset", "结束 UTC 偏移", "text", { placeholder: "+08:00", maxLength: 6 })}</div>
        <div className="rp-ota-field-pair">{field("zone", "IANA 时区", "text", { placeholder: "Asia/Shanghai" })}
          {field("batch", "每批设备数", "number", { min: 1, max: 5 })}</div>
      </fieldset>
      {action.failure && <p role="alert" className="rp-ota-error">{action.failure}</p>}
      <footer className="rp-ota-controls">
        {!maySubmit && <button type="button" disabled={action.loading} onClick={close}>取消</button>}
        <button type="submit" disabled={action.loading}>预检范围</button>
      </footer>
    </form>}
    {preview && !accepted && <section className="rp-ota-preview" aria-label="冻结范围与维护窗">
      <h3>预检结果</h3>
      <Window row={preview}/>
      <p>预检纳入 {preview.targets.length} 台 · 排除 {preview.excluded.length} 台</p>
      <ul>{preview.targets.map(row => <li key={row.device_id}>{row.device_id}{row.canary && " · 金丝雀"}</li>)}
        {preview.excluded.map(row => <li key={row.device_id}>{row.device_id} · {row.reason_code}</li>)}</ul>
    </section>}
    {candidate && <OperationAction candidate={candidate} onClose={close}
      onAccepted={() => setAccepted(true)} onSettled={saved}/>}
  </Overlay>;
}

function useOTARead(key, loader, session, reportAccessFailure) {
  return useDeviceReading(key == null ? null : JSON.stringify([session.version, session.operationEventVersion, key]),
    signal => loader(scopeSignal(signal, session)), error => {
    if (error?.status === 401) reportAccessFailure?.(401);
  });
}

function CursorPanel({ name, read, page, setPage, columns, idKey }) {
  return <>
    <ReadNotice read={read}/>
    {read.data && <DataTable name={name} columns={columns} rows={read.data.items} idKey={idKey} empty="当前范围没有记录。"/>}
    {(page.length > 1 || read.data?.next_after) && <div className="rp-ota-controls">
      <button type="button" disabled={page.length === 1 || read.loading} onClick={() => setPage(page.slice(0, -1))}>上一页</button>
      <button type="button" disabled={!read.data?.next_after}
        onClick={() => setPage([...page, read.data.next_after])}>下一页</button>
    </div>}
  </>;
}

function ArtifactDetail({ fileID, close, session, reportAccessFailure }) {
  const read = useOTARead(fileID, signal => readOTAArtifact(fileID, signal), session, reportAccessFailure);
  return <Overlay open title="OTA 制品详情" subtitle={fileID} className="rp-ota-dialog" onClose={close}>
    <ReadNotice read={read}/>
    {read.data && <dl className="rp-ota-facts">
      <div><dt>信任状态</dt><dd>{trust[read.data.trust_state]}</dd></div>
      <div><dt>平台 / 型号</dt><dd>{platforms[read.data.platform] ?? "未登记"} · {read.data.model_code ?? "未登记"}</dd></div>
      <div><dt>目标版本</dt><dd>{read.data.target_version ?? "未登记"}</dd></div>
      <div><dt>清单 SHA-256</dt><dd>{read.data.manifest_sha256 ?? "未验证"}</dd></div>
      <div><dt>制品 SHA-256</dt><dd>{read.data.blob_sha256 ?? "未验证"}</dd></div>
    </dl>}
  </Overlay>;
}

function OTALists({ session, reportAccessFailure, changeURL }) {
  const [jobPage, setJobPage] = useState([null]);
  const [artifactPage, setArtifactPage] = useState([null]);
  const [intent, setIntent] = useState(null);
  const [message, setMessage] = useState("");
  const jobs = useOTARead(JSON.stringify(jobPage), signal => listOTAJobs(jobPage.at(-1), signal), session, reportAccessFailure);
  const artifacts = useOTARead(JSON.stringify(artifactPage), signal => listOTAArtifacts(artifactPage.at(-1), signal), session, reportAccessFailure);
  const close = () => setIntent(null);
  const canCreate = hasAction(session.identity, "ota.job.create") &&
    hasAction(session.identity, operationDraftAction("ota_upgrade"));
  const saved = text => { close(); setMessage(text); jobs.retry(); artifacts.retry(); };
  const jobColumns = [
    { key: "job_id", header: "任务", renderCell: row => <a href={jobHref(row.job_id)}>{row.job_id}</a> },
    { key: "window", header: "维护窗", renderCell: row => <Window row={row}/> },
    { key: "status", header: "状态", renderCell: row => states[row.status] },
  ];
  const artifactColumns = [
    { key: "target_version", header: "目标版本", renderCell: row => row.target_version ?? "未登记" },
    { key: "platform", header: "平台 / 型号", renderCell: row => `${platforms[row.platform] ?? "未登记"} · ${row.model_code ?? "未登记"}` },
    { key: "trust_state", header: "信任状态", renderCell: row => trust[row.trust_state] },
    { key: "actions", header: "操作", renderCell: row => <div className="rp-ota-controls">
      <button type="button" onClick={() => setIntent({ detail: row.file_id })}>查看制品</button>
      {hasAction(session.identity, "ota.job.preview") && row.can_use && <button type="button"
        onClick={() => setIntent({ draft: row, canCreate: canCreate && jobs.data?.can_create === true })}>
        {canCreate && jobs.data?.can_create ? "以此制品新建任务" : "预检维护窗"}
      </button>}
      {hasAction(session.identity, "ota.artifact.revoke") && row.can_revoke && <button type="button" onClick={() => setIntent({ action: {
        title: "撤销 OTA 制品", subject: row.file_id, reason: "TRUST_REVOKED", note: "撤销后该制品不能用于新的派发。",
        write: (key, signal) => revokeOTAArtifact(row.file_id, row.row_version, "TRUST_REVOKED", key, signal),
      } })}>撤销制品</button>}
    </div> },
  ];
  return <div className="rp-ota-workspace">
    <p className="rp-note">安装、重启与恢复必须由不同的人员发起和审批。</p>
    {message && <p className="rp-note" role="status">{message}</p>}
    <section className="panel rp-release-list" aria-label="OTA 升级任务">
      <h2>OTA 升级任务</h2>
      <CursorPanel name="OTA 任务" read={jobs} page={jobPage} setPage={setJobPage} columns={jobColumns} idKey="job_id"/>
    </section>
    <section className="panel rp-release-list" aria-label="OTA 制品">
      <div className="rp-ota-heading"><h2>OTA 制品</h2>
        {hasAction(session.identity, "ota.artifact.publish") && artifacts.data?.can_publish && <button type="button" onClick={() => setIntent({ publish: true })}>上架 OTA 制品</button>}</div>
      <CursorPanel name="OTA 制品" read={artifacts} page={artifactPage} setPage={setArtifactPage} columns={artifactColumns} idKey="file_id"/>
    </section>
    {intent?.detail && <ArtifactDetail fileID={intent.detail} {...{ close, session, reportAccessFailure }}/>}
    {intent?.publish && <PublishDialog {...{ close, session, reportAccessFailure }} saved={() => saved("OTA 制品已上架。")}/>}
    {intent?.draft && <JobWizard artifact={intent.draft} canCreate={canCreate && intent.canCreate}
      {...{ close, session, reportAccessFailure }} saved={() => jobs.retry()}/>}
    {intent?.action && <ActionDialog action={intent.action} {...{ close, session, reportAccessFailure }}
      saved={() => saved("OTA 制品已撤销。")} conflict={() => { close(); artifacts.retry(); }}/>}
  </div>;
}

function OTAJobDetail({ id, session, reportAccessFailure }) {
  const [targetID, setTargetID] = useState(null);
  const [intent, setIntent] = useState(null);
  const [message, setMessage] = useState("");
  const [receipt, setReceipt] = useState(null);
  const read = useOTARead(id, signal => readOTAJob(id, signal), session, reportAccessFailure);
  const targetRead = useOTARead(targetID, signal => readOTATarget(id, targetID, signal), session, reportAccessFailure);
  const row = read.data;
  const detail = targetRead.data;
  const mayStop = !session.identity?.emergency_read_only && hasAction(session.identity, "ota.stop") && row?.can_stop;
  const close = () => setIntent(null);
  function ready(text) {
    close(); setMessage(text); read.retry(); targetRead.retry();
  }
  const targetColumns = [
    { key: "device_id", header: "设备", renderCell: value => <button type="button" onClick={() => {
      targetRead.retry(); setTargetID(value.device_id);
    }}>{value.device_id}</button> },
    { key: "platform", header: "平台", renderCell: value => platforms[value.platform] },
    { key: "canary", header: "发布批次", renderCell: value => value.canary ? "金丝雀" : "后续批次" },
    { key: "status", header: "阶段", renderCell: value => states[value.status] ?? "待处理" },
  ];
  function stop() {
    if (!mayStop) return;
    setIntent({ title: "停止 OTA 后续动作", subject: id, reason: "OPERATOR_STOP",
      note: "停止会阻止后续动作。已跨过开始边界的阶段仍须独立核对。",
      write: (key, signal) => stopOTAJob(id, row.row_version, "OPERATOR_STOP", key, signal) });
  }
  function phaseAction(name, attempt) {
    const reason = name === "RECOVER" ? "RECOVERY_APPROVED" : "MAINTENANCE_CHANGE";
    setTargetID(null);
    setIntent({
      title: "申请" + phases[name],
      candidate: operationDraftCandidate("ota." + name.toLowerCase(), {
        objectID: id,
        input: { attempt_id: attempt, expected_job_version: row.row_version, reason },
      }),
    });
  }

  return <div className="rp-ota-workspace">
    <a href={jobHref()}>返回 OTA 任务</a>
    <ReadNotice read={read}/>
    {message && <p className="rp-note" role="status">{message}</p>}
    {receipt && !intent && <OperationReceiptLink receipt={receipt}/>}
    {row && <>
      <section className="panel rp-release-list" aria-label="OTA 任务详情">
        <div className="rp-ota-heading"><h2>OTA 任务详情</h2>{mayStop && <button type="button" onClick={stop}>停止后续动作</button>}</div>
        <dl className="rp-ota-facts">
          <div><dt>任务</dt><dd>{row.job_id}</dd></div><div><dt>制品</dt><dd>{row.file_id}</dd></div>
          <div><dt>状态</dt><dd>{states[row.status]}</dd></div><div><dt>任务版本</dt><dd>{row.row_version}</dd></div>
          <div><dt>维护窗 · 版本 {row.window_revision}</dt><dd><Window row={row}/></dd></div>
        </dl>
      </section>
      <section className="panel rp-release-list" aria-label="冻结设备集">
        <h2>冻结设备集</h2>
        <DataTable name="OTA 目标设备" rows={row.targets} columns={targetColumns} idKey="device_id" empty="任务没有可见目标。"/>
      </section>
      <section className="panel rp-release-list" aria-label="阶段审批">
        <h2>阶段审批</h2>
        {row.phase_requests.length ? <ul className="rp-ota-approvals">{row.phase_requests.map(item => <li key={item.phase_id}>
          <span>{phases[item.phase]} · {states[item.status] ?? item.status}</span>
          <span>有效至 <time dateTime={item.expires_at}>{item.expires_at}</time></span>
          {hasAction(session.identity, "operation.ota_upgrade.review.decide") &&
            hasAction(session.identity, "ota." + item.phase.toLowerCase() + ".approve") && item.can_approve &&
            <a href={item.operation_request_id ? operationRequestHref(item.operation_request_id) : consoleHref("operations", "approvals")}>
              审批{phases[item.phase]}</a>}
        </li>)}</ul> : <p className="rp-note">当前没有阶段审批。</p>}
      </section>
    </>}
    {targetID && <Overlay open title="OTA 设备详情" subtitle={targetID} className="rp-ota-dialog" onClose={() => setTargetID(null)}>
      <ReadNotice read={targetRead}/>
      {detail && <><dl className="rp-ota-facts">
        <div><dt>阶段</dt><dd>{states[detail.status] ?? "待处理"}</dd></div>
        <div><dt>端侧观测版本</dt><dd>{detail.observed_version ?? "未核对"}</dd></div>
        <div><dt>观测时间</dt><dd><ObservationTime value={detail.observed_at}/></dd></div>
        <div><dt>重启验证</dt><dd>{detail.reboot_verified ? "已验证" : "未验证"}</dd></div>
        <div><dt>恢复策略</dt><dd>{recovery[detail.recovery_policy]}</dd></div>
        {detail.reason_code && <div><dt>原因码</dt><dd>{detail.reason_code}</dd></div>}
      </dl>
      {detail.audit && <p className="rp-note">最近审计 · <time dateTime={detail.audit.occurred_at}>{detail.audit.occurred_at}</time>
        {" · "}{detail.audit.reason_code}</p>}
      <div className="rp-ota-controls">
        {row && detail.attempt_id && [["APPLY", detail.can_apply_request], ["REBOOT", detail.can_reboot_request],
          ["RECOVER", detail.can_recover_request]].map(([name, allowed]) => hasAction(session.identity, operationDraftAction("ota_upgrade")) &&
          hasAction(session.identity, "ota." + name.toLowerCase() + ".request") && allowed &&
          <button type="button" key={name} onClick={() => phaseAction(name, detail.attempt_id)}>申请{phases[name]}</button>)}
      </div></>}
    </Overlay>}
    {intent?.candidate && <OperationActionDialog title={intent.title} candidate={intent.candidate} close={close}
      onAccepted={value => { setReceipt(value); read.retry(); }}>
      <p>由另一位有权限的同事审批。同一步会完成 OTA 领域阶段审批。</p>
    </OperationActionDialog>}
    {intent && !intent.candidate && mayStop && <ActionDialog action={intent} {...{ session, reportAccessFailure, close }}
      saved={() => ready("OTA 操作已记录。")} conflict={() => ready("任务已变化，请按最新状态核对。")}/>}
  </div>;
}

export function OTAWorkspace({ params, session, changeURL, reportAccessFailure }) {
  const label = useId();
  return <section aria-labelledby={label} className="rp-ota-root">
    <h2 id={label} className="shared-sr-only">系统与固件升级</h2>
    {params.ota_task_id ? <OTAJobDetail id={params.ota_task_id} {...{ session, reportAccessFailure }}/> :
      <OTALists {...{ session, changeURL, reportAccessFailure }}/>}
  </section>;
}
