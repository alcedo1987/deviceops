import React, { useCallback, useState } from "react";
import { allJarvisItems, jarvisRequest } from "../../jarvis-business-client.mjs";
import { DevicePicker } from "../../shared/DevicePicker.jsx";
import { loadOrganizationDevices } from "../../shared/organization-client.mjs";
import { readReleaseTask } from "../releases/release-client.mjs";
import { canaryTitleMaxBytes, makeCanarySpec, normalizeCanaryTitle, readCanaryMembers, readCanaryTaskOptions, readRepresentativeDevices,
  representativeForPlan, validUUID } from "./governance-review.mjs";
import { ReadNotice, ReviewMutation, SelectField, useReviewRead } from "./GovernanceReviewUI.jsx";
import "./canary-create.css";

const entryKey = row => `${row.track}/${row.sequence}`;
const labelEntry = row => `${row.track} / ${row.sequence}`;
const entryOption = row => [entryKey(row), labelEntry(row)];
const liveEntry = row => !row.withdrawn_at && row.expires_at * 1000 > Date.now();
const readCatalogOptions = signal => Promise.all([
  allJarvisItems("/catalog", "entries", signal), allJarvisItems("/catalog/tracks", "tracks", signal),
]).then(([entries, tracks]) => ({ entries, tracks }));

export function CreatePlan({ session, close, done, reload, reportAccessFailure }) {
  const [title, setTitle] = useState("");
  const [task, setTask] = useState("");
  const [batch, setBatch] = useState("");
  const [forwardKey, setForward] = useState("");
  const [rollbackKey, setRollback] = useState("");
  const [representative, setRepresentative] = useState(null);
  const tasks = useReviewRead("tasks", readCanaryTaskOptions, reportAccessFailure);
  const catalog = useReviewRead("catalog", readCatalogOptions, reportAccessFailure);
  const selectedTask = useReviewRead(task, signal => readReleaseTask(task, signal), reportAccessFailure);
  const membership = useReviewRead(batch && `${task}/${batch}`, signal => readCanaryMembers(task, batch, signal), reportAccessFailure);
  const eligible = membership.data;
  const loadDevices = useCallback((query, signal) => batch ? readRepresentativeDevices(query, eligible, signal) :
    loadOrganizationDevices(query, signal), [batch, eligible]);
  const entries = catalog.data?.entries.filter(liveEntry) ?? [];
  const standardBatches = selectedTask.data?.batches ?? [];
  const forwardOptions = entries.filter(row => row.file_id === selectedTask.data?.task?.file_id &&
    catalog.data.tracks.some(track => track.track === row.track && track.high_sequence === row.sequence));
  const forward = forwardOptions.find(row => entryKey(row) === forwardKey);
  const rollbackOptions = entries.filter(row => forward && row.track === forward.track && row.sequence < forward.sequence && row.file_id !== forward.file_id);
  const rollback = rollbackOptions.find(row => entryKey(row) === rollbackKey);
  const selectedRepresentative = representative && eligible?.has(representative.id) ? representative : null;
  const normalizedTitle = normalizeCanaryTitle(title);

  function pickForward(value) {
    setForward(value);
    setRollback("");
  }

  function pickTask(value) {
    setTask(value);
    setBatch("");
    pickForward("");
  }

  async function confirm(form, signal) {
    const payload = makeCanarySpec({ task, batch, forward, rollback, title: form.get("title"),
      min: Number(form.get("min")), seconds: Number(form.get("seconds")) });
    const plan = await jarvisRequest("/canary", signal, payload);
    if (!validUUID(plan.id) || plan.title !== payload.title || plan.task_id !== task || plan.batch_id !== batch || !Array.isArray(plan.target_ids)) {
      throw new Error("创建评审的结果暂无法核对。");
    }
    return { plan, reference: representativeForPlan(plan, selectedRepresentative) };
  }

  return <ReviewMutation title="创建评审计划" confirmLabel="创建草稿" className="canary-create-dialog"
    {...{ close, done, reload, reportAccessFailure, confirm }}
    disabled={!normalizedTitle || !forward || !rollback || !eligible?.size || !standardBatches.some(row => row.batch_id === batch)}>
    <label className="canary-create-title">评审标题
      <input name="title" type="text" value={title} required maxLength={canaryTitleMaxBytes}
        aria-invalid={normalizedTitle === null || undefined} onChange={event => setTitle(event.target.value)}/>
    </label>
    {normalizedTitle === null && <p className="jv-note" role="alert">评审标题最多 {canaryTitleMaxBytes} 个 UTF-8 字节。</p>}
    <section className="canary-create-device" aria-labelledby="canary-representative-heading">
      <h3 id="canary-representative-heading">目标批次代表设备 <span>（选填）</span></h3>
      <DevicePicker compact compactOrganizationTree searchableOrganizationTree hidePlatformFilter
        value={representative} onChange={setRepresentative} eligibleIds={eligible && [...eligible]}
        loadDevices={loadDevices} scopeGeneration={session.version} {...{ reportAccessFailure }}/>
      <p>{batch ? "仅显示正式批次内的设备。评审按服务端冻结的完整批次成员计算。" :
        "可先选代表设备，选择正式批次后按批次成员核对。"}</p>
      <ReadNotice name="批次成员" read={membership}/>
    </section>
    <div className="canary-create-pair">
      <SelectField label="发布任务" required value={task} onChange={pickTask} disabled={!tasks.data}
        options={tasks.data?.map(row => [row.task_id, `${row.name} · ${row.task_id}`])}/>
      <SelectField label="正式批次" required value={batch} disabled={!standardBatches.length} onChange={setBatch}
        options={standardBatches.map(row => [row.batch_id, `批次 ${row.batch_number} · ${row.batch_id}`])}/>
    </div>
    <ReadNotice name="发布任务" read={tasks}/>
    <ReadNotice name="发布批次" read={selectedTask}/>
    <div className="canary-create-pair">
      <SelectField label="正向条目" required value={forwardKey} disabled={!catalog.data || !selectedTask.data}
        onChange={pickForward} options={forwardOptions.map(entryOption)}/>
      <SelectField label="回退条目" required value={rollbackKey} disabled={!forward}
        onChange={setRollback} options={rollbackOptions.map(entryOption)}/>
    </div>
    <ReadNotice name="签名目录" read={catalog}/>
    {catalog.data && selectedTask.data && !forwardOptions.length &&
      <p className="jv-note" role="status">此任务的制品暂无与发布轨道高水位一致的有效签名条目。</p>}
    <div className="canary-create-pair">
      <label>最低健康比例（%）<input name="min" type="number" min="1" max="100" defaultValue="100" required/></label>
      <label>观察窗口（秒）<input name="seconds" type="number" min="60" max="604800" defaultValue="60" required/></label>
    </div>
  </ReviewMutation>;
}
