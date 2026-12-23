import React, { useEffect, useId, useRef, useState } from "react";
import { request } from "./management-client.mjs";
import { allJarvisItems, jarvisQuery, jarvisRequest } from "./jarvis-business-client.mjs";
import { DevicePicker } from "./shared/DevicePicker.jsx";
import { useConsoleSession } from "./shell/SessionProvider.jsx";

const ops = "/api/v1/ops";
export const value = (form, name) => String(form.get(name) ?? "").trim();
export const number = (form, name) => Number(value(form, name));

export function useJarvisRead(key, load, revision = 0) {
  const [state, setState] = useState(null);
  useEffect(() => {
    if (!key) return;
    const controller = new AbortController();
    load(controller.signal).then(data => {
      if (!controller.signal.aborted) setState({ key, revision, data });
    }, error => {
      if (!controller.signal.aborted) setState({ key, revision, error });
    });
    return () => controller.abort();
  }, [key, revision]);
  return state && state.key === key && state.revision === revision ? state : {};
}

export function Input({ label, ...props }) {
  return <label><span>{label}</span><input aria-label={label} {...props}/></label>;
}

export function TextArea({ label, ...props }) {
  return <label className="management-wide"><span>{label}</span><textarea aria-label={label} rows={3} {...props}/></label>;
}

export function Pick({ label, name, options = [], empty = "请选择", loading, error, required = true, ...props }) {
  return <label><span>{label}</span>
    <select aria-label={label} name={name} required={required || loading || !!error} aria-disabled={loading || !!error || undefined} {...props}>
      {empty !== null && <option value="">{loading ? "正在读取…" : empty}</option>}
      {options.map(([id, display]) => <option key={id} value={id}>{display}</option>)}
    </select>
    {error && <span role="alert">{error.message}</span>}
  </label>;
}

export function DevicePick({ onChange }) {
  const [device, setDevice] = useState(null);
  const [missing, setMissing] = useState(false);
  const field = useRef(null);
  const errorID = useId();
  const session = useConsoleSession();
  return <fieldset ref={field} className="management-wide shared-device-fieldset" tabIndex={-1}
    aria-describedby={missing ? errorID : undefined}>
    <legend>目标设备</legend>
    <DevicePicker value={device} onChange={next => {
      setDevice(next);
      setMissing(false);
      onChange?.(next?.id ?? "");
    }} scopeGeneration={session?.version} reportAccessFailure={session?.reportAccessFailure}/>
    <input type="text" className="shared-sr-only" name="device_id" value={device?.id ?? ""} required
      tabIndex={-1} aria-hidden="true" onChange={() => {}}
      onInvalid={event => {
        event.preventDefault();
        setMissing(true);
        field.current?.focus();
      }}/>
    {missing && <p id={errorID} role="alert" className="shared-notice shared-notice--error">请选择目标设备。</p>}
  </fieldset>;
}

export function ProposalFields({ device = true }) {
  return <>
    {device && <DevicePick/>}
    <Pick name="action" label="恢复动作" empty={null} options={[["reboot", "单设备受控重启"]]}/>
    <Input name="ttl_seconds" label="有效期（秒）" type="number" min={60} max={86400} defaultValue={900} required/>
    <TextArea name="reason" label="恢复理由" maxLength={4096} required/>
  </>;
}

export function proposalPayload(form, device = true) {
  return { ...(device ? { device_id: value(form, "device_id") } : {}), action: value(form, "action"),
    reason: value(form, "reason"), ttl_seconds: number(form, "ttl_seconds") };
}

export function SignedFields({ label }) {
  return <>
    <p className="management-wide">使用外部签名者生成的原件和 Ed25519 签名。可上传原始文件，或粘贴 Base64。</p>
    <Input label={label + "文件"} name="original_file" type="file" accept="application/json,.json"/>
    <Input label="签名文件" name="signature_file" type="file"/>
    <TextArea label={label + " Base64"} name="original" maxLength={87384} autoComplete="off" spellCheck={false}/>
    <Input label="签名 Base64" name="signature" maxLength={88} autoComplete="off" spellCheck={false}/>
  </>;
}

async function signedBytes(form, name, max, exact = false) {
  const file = form.get(name + "_file");
  let data = value(form, name);
  if (file?.name && data) throw new Error("请为同一字段选择文件或 Base64 其中一种。");
  if (file?.name) {
    if (file.size > max) throw new Error("签名材料超出允许大小。");
    data = btoa(Array.from(new Uint8Array(await file.arrayBuffer()), byte => String.fromCharCode(byte)).join(""));
  }
  let size;
  try {
    size = atob(data).length;
  } catch {
    throw new Error("请填写有效的 Base64 签名材料。");
  }
  if (!size || size > max || exact && size !== max) throw new Error("请提供有效的原件和 64 字节 Ed25519 签名。");
  return data;
}

export async function signedPayload(form) {
  return { original: await signedBytes(form, "original", 65536), signature: await signedBytes(form, "signature", 64, true) };
}

const slug = "[a-z0-9][a-z0-9_.\\-]{0,79}";
export function SignerFields() {
  return <>
    <Input label="轨道" name="track" pattern={slug} required/>
    <Input label="签名者 Key ID" name="key_id" pattern={slug} required/>
    <Pick name="purpose" label="签名用途" empty={null} options={[["publisher", "publisher · 发布者"], ["observer", "observer · 独立观察者"]]}/>
    <Input label="Ed25519 公钥 Base64" name="public_key" maxLength={44} required/>
    <Input label="生效时间（本地）" name="valid_from" type="datetime-local" required/>
    <Input label="失效时间（本地）" name="valid_until" type="datetime-local" required/>
  </>;
}

export function signerPayload(form) {
  const from = new Date(value(form, "valid_from"));
  const until = new Date(value(form, "valid_until"));
  if (!(from < until)) throw new Error("生效时间须早于失效时间。");
  return { track: value(form, "track"), key_id: value(form, "key_id"), purpose: value(form, "purpose"),
    public_key: value(form, "public_key"), valid_from: from.toISOString(), valid_until: until.toISOString() };
}

async function readTasks(signal) {
  const items = [];
  for (let page = 1; ; page++) {
    const { result } = await request(ops + "/releases?page_size=100&page=" + page, signal);
    items.push(...(result.tasks || []));
    if (items.length >= result.total || !result.tasks?.length) return items;
  }
}

export function CanaryFields() {
  const [task, setTask] = useState("");
  const [entryIndex, setEntryIndex] = useState("");
  const [batch, setBatch] = useState("");
  const [rollback, setRollback] = useState("");
  const tasks = useJarvisRead("tasks", readTasks);
  const detail = useJarvisRead(task, signal => request(ops + "/releases/" + encodeURIComponent(task), signal).then(r => r.result));
  const catalog = useJarvisRead("catalog", signal => allJarvisItems("/catalog", "entries", signal));
  const entries = catalog.data?.filter(row => !row.withdrawn_at && row.expires_at * 1000 > Date.now()) ?? [];
  const entry = entryIndex ? entries[Number(entryIndex)] : null;
  const encode = row => JSON.stringify([row.track, row.sequence, row.manifest_sha256]);
  return <>
    <Pick name="task_id" label="发布任务" loading={!tasks.data && !tasks.error} error={tasks.error}
      options={tasks.data?.map(row => [row.task_id, row.name + " · " + row.task_id])}
      onChange={event => { setTask(event.target.value); setEntryIndex(""); setBatch(""); setRollback(""); }}/>
    <Pick value={batch} onChange={event => setBatch(event.target.value)} name="batch_id" label="正式批次" loading={!!task && !detail.data && !detail.error} error={detail.error}
      options={detail.data?.batches?.filter(row => !row.is_seed_batch)
        .map(row => [row.batch_id, "批次 " + row.batch_number + " · " + row.batch_id])}/>
    <Pick name="entry_index" label="当前目录条目" loading={!catalog.data && !catalog.error} error={catalog.error}
      value={entryIndex} onChange={event => { setEntryIndex(event.target.value); setRollback(""); }}
      options={entries.flatMap((row, index) => row.file_id === detail.data?.task?.file_id ? [[String(index), row.track + " / " + row.sequence]] : [])}/>
    <input type="hidden" name="entry" value={entry ? encode(entry) : ""}/>
    <Pick value={rollback} onChange={event => setRollback(event.target.value)} name="rollback" label="回退条目"
      options={entries.filter(row => entry && row.track === entry.track && row.sequence < entry.sequence && row.file_id !== entry.file_id)
        .map(row => [encode(row), row.track + " / " + row.sequence])}/>
    <Input name="min_success_percent" label="最低健康比例（%）" type="number" min={1} max={100} defaultValue={100} required/>
    <Input name="observation_seconds" label="观测窗口（秒）" type="number" min={60} max={604800} defaultValue={60} required/>
  </>;
}

export function canaryPayload(form) {
  const [track, sequence, sha] = JSON.parse(value(form, "entry"));
  const [, rollback, rollbackSHA] = JSON.parse(value(form, "rollback"));
  return { task_id: value(form, "task_id"), batch_id: value(form, "batch_id"), track, sequence, rollback_sequence: rollback,
    manifest_sha256: sha, rollback_manifest_sha256: rollbackSHA, min_success_percent: number(form, "min_success_percent"),
    observation_seconds: number(form, "observation_seconds") };
}

export function RuleFields() {
  const [project, setProject] = useState("");
  const [key, setKey] = useState("");
  const projects = useJarvisRead("projects", signal => request(ops + "/catalog/projects", signal).then(r => r.result.projects ?? []));
  const keys = useJarvisRead("label keys", signal => request(ops + "/catalog/label-keys", signal).then(r => r.result.keys ?? []));
  const dimensions = projects.data?.find(row => row.id === project)?.dimensions ?? [];
  const controlled = keys.data?.find(row => row.key === key)?.controlled;
  const values = useJarvisRead(controlled && key, signal => request(jarvisQuery(ops + "/catalog/label-values", { key }), signal)
    .then(r => r.result.values ?? []));
  return <>
    <Input label="规则名称" name="name" maxLength={128} required/>
    <Pick name="predicate" label="触发条件" empty={null} options={[
      ["DEVICE_ACTIVITY_STALE", "设备活动超时"], ["DEVICE_ERROR", "设备异常"], ["UNRESOLVED_ALERT", "未处置高危告警"],
    ]}/>
    <Input label="观测窗口（秒）" name="window_seconds" type="number" defaultValue={300} min={60} max={604800} required/>
    <Pick name="project_id" label="项目" required={false} empty="全部项目" loading={!projects.data && !projects.error} error={projects.error}
      options={projects.data?.map(row => [row.id, row.display_name || row.id])}
      onChange={event => { setProject(event.target.value); setKey(""); }}/>
    {project && <Pick name="label_key" label="标签维度" value={key} onChange={event => setKey(event.target.value)}
      loading={!keys.data && !keys.error} error={keys.error} options={dimensions.map(name => [name, name])}/>}
    {key && (controlled ? <Pick key={key} name="label_value" label="标签值" loading={!values.data && !values.error} error={values.error}
      options={values.data?.map(row => [row.value, row.value])}/> : <Input key={key} name="label_value" label="标签值" required/>)}
    <label className="admin-check"><input type="checkbox" name="enabled" defaultChecked/>立即启用</label>
  </>;
}

export function EvaluateFields() {
  const [device, setDevice] = useState("");
  const [rule, setRule] = useState("");
  const rules = useJarvisRead(device, signal => allJarvisItems(jarvisQuery("/shadow/device-rules", { device_id: device }), "rules", signal));
  return <>
    <DevicePick onChange={id => { setDevice(id); setRule(""); }}/>
    <Pick value={rule} onChange={event => setRule(event.target.value)} label="观测规则" name="rule_id" loading={!!device && !rules.data && !rules.error}
      error={rules.error} options={rules.data?.map(rule => [rule.id, rule.name])}/>
  </>;
}

export function IncidentLinksFields({ incident }) {
  const deviceQuery = { device_id: incident.device_id };
  const choices = useJarvisRead(incident.id, async signal => {
    const [jobs, plans, events] = await Promise.all([
      allJarvisItems(jarvisQuery("/recovery", deviceQuery), "jobs", signal),
      allJarvisItems("/canary", "plans", signal),
      allJarvisItems(jarvisQuery("/shadow/events", deviceQuery), "events", signal),
    ]);
    return { jobs, plans: plans.filter(row => row.target_ids.includes(incident.device_id)), events };
  });
  if (choices.error) return <Pick label="事件关联" error={choices.error}/>;
  if (!choices.data) return <Pick label="事件关联" loading/>;
  return <>
    <Pick name="recovery_id" label="关联恢复提案" empty="无关联" required={false} defaultValue={incident.recovery_id ?? ""}
      options={choices.data.jobs.map(row => [row.id, row.state + " · " + row.id])}/>
    <Pick name="canary_id" label="关联 Canary 计划" empty="无关联" required={false} defaultValue={incident.canary_id ?? ""}
      options={choices.data.plans.map(row => [row.id, row.state + " · " + row.id])}/>
    <Pick name="shadow_id" label="关联影子事件" empty="无关联" required={false} defaultValue={incident.shadow_id ?? ""}
      options={choices.data.events.map(row => [row.id, row.state + " · " + row.id])}/>
  </>;
}
