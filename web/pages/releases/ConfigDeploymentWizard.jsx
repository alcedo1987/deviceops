import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { OperationAction } from "../../operations/OperationAction.jsx";
import { operationDraftCandidate } from "../../operations/operation-intents.mjs";
import { operationDetail } from "../../shell/operation-client.mjs";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { configByteLength, configKinds, confirmConfigPreview, createConfigPreview, matchingConfigFiles, maxConfigBytes, maxConfigDevices,
  prepareBusinessPreview, prepareRuntimePreview, readConfigOptions, readConfigPreview, uploadConfigFile,
  verifiedConfigDiff } from "./config-deployment-client.mjs";

const platforms = { linux: "Linux", windows: "Windows", android: "Android", macos: "macOS" };
export const configFailure = error => ({ 400: "输入未通过校验，请核对后重试。", 403: "当前会话无权执行该操作。",
  404: "当前对象不可见或已不存在。", 409: "状态或摘要已变化。请刷新并重新核对。",
  413: "配置内容超过 256 KiB。", 503: "配置下发暂不可用。" })[error?.status] ||
  (error?.status ? "配置下发服务暂不可用。" : error?.message || "操作暂不可用。");

export function useConfigAction(reportAccessFailure) {
  const request = useRef(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  useLayoutEffect(() => () => request.current?.abort(), []);
  async function run(work, finished) {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setError(null);
    setBusy(true);
    try {
      const result = await work(controller.signal);
      if (!controller.signal.aborted) finished(result);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure.status === 401 || failure.status === 403) reportAccessFailure?.(failure.status);
      setError(failure);
    } finally {
      if (request.current === controller) request.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  return { busy, error, run, clear: () => setError(null) };
}

function useOptions(ids, reportAccessFailure) {
  const [result, setResult] = useState(null);
  const [devices, setDevices] = useState([]);
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    readConfigOptions(ids, controller.signal).then(data => {
      if (controller.signal.aborted) return;
      setResult({ ids, retry, data });
      if (!ids.length) setDevices(data.devices);
    }).catch(error => {
      if (controller.signal.aborted) return;
      if (error.status === 401 || error.status === 403) reportAccessFailure?.(error.status);
      setResult({ ids, retry, error });
    });
    return () => controller.abort();
  }, [ids, retry, reportAccessFailure]);
  const current = result?.ids === ids && result.retry === retry ? result : null;
  return { devices, data: current?.data, error: current?.error, loading: !current,
    refresh: () => setRetry(value => value + 1) };
}

function DeviceChoices({ kind, devices, selected, onChange }) {
  return <fieldset className="rp-config-fieldset">
    <legend>目标设备</legend>
    {!devices.length ? <p>当前范围暂无可选设备。</p> : <div className="rp-config-device-list">
      {devices.map(device => {
        const id = device.device_id;
        const checked = selected.includes(id);
        const unsupported = kind === "business_config" ? device.platform === "macos" || device.business_supported === false :
          device.runtime_supported === false;
        return <label className="rp-config-check" key={id}>
          <input type="checkbox" checked={checked} disabled={!checked && selected.length >= maxConfigDevices}
            onChange={() => onChange(checked ? selected.filter(value => value !== id) : [...selected, id])}/>
          <span>{device.name ? `${device.name} · ${id}` : id}<small>{platforms[device.platform] || device.platform}
            {unsupported && " · 当前不支持此类型"}</small></span>
        </label>;
      })}
    </div>}
  </fieldset>;
}

function ParameterInput({ definition, value, update }) {
  const label = definition.name || definition.key;
  const options = definition.options ?? [];
  if (definition.control_type === "select") return <select aria-label={label}
    value={String(options.findIndex(option => Object.is(option.value, value)))} onChange={event => update(options[Number(event.target.value)]?.value)}>
    <option value="-1">选择参数值</option>
    {options.map((option, index) => <option key={index} value={index}>{option.label}</option>)}
  </select>;
  if (["boolean", "bool", "switch"].includes(definition.control_type)) return <select aria-label={label}
    value={value === undefined ? "" : String(value)} onChange={event => update(event.target.value === "" ? undefined : event.target.value === "true")}>
    <option value="">选择参数值</option><option value="true">开启</option><option value="false">关闭</option>
  </select>;
  const numeric = ["integer", "number", "range", "int", "float"].includes(definition.control_type);
  const integer = definition.control_type === "integer" || definition.control_type === "int";
  return <input aria-label={label} type={numeric ? "number" : definition.control_type === "time" ? "time" : "text"}
    value={value ?? ""} min={numeric ? definition.min : undefined} max={numeric ? definition.max : undefined}
    step={numeric ? integer ? 1 : "any" : undefined} maxLength={numeric ? undefined : 1024}
    onChange={event => update(numeric ? event.target.value === "" ? undefined : event.target.valueAsNumber : event.target.value)}/>;
}

function RuntimeEditor({ options, draft, setDraft }) {
  const template = options.templates.find(item => item.id === draft.templateId);
  function edit(key, value) {
    const next = { ...draft.parameters };
    if (value === undefined) delete next[key];
    else next[key] = value;
    setDraft({ ...draft, parameters: next });
  }
  return <fieldset className="rp-config-fieldset">
    <legend>选择要下发的参数</legend>
    <label>参数模板<select value={draft.templateId} onChange={event => setDraft({ ...draft, templateId: event.target.value,
      selectedKeys: [], parameters: {}, extensions: "" })}>
      <option value="">手动选择参数</option>
      {options.templates.map(item => <option key={item.id} value={item.id}>{item.name} · 版本 {item.revision}</option>)}
    </select></label>
    {!options.definitions.length && <p>所选设备暂无可用参数定义。</p>}
    <div className="rp-config-parameter-list">
      {options.definitions.map(definition => {
        const { key, name } = definition;
        const checked = draft.selectedKeys.includes(key);
        const templated = template && Object.hasOwn(template.values, key);
        return <div key={key} className="rp-config-parameter">
          <label className="rp-config-check"><input type="checkbox" checked={checked}
            onChange={() => setDraft({ ...draft, selectedKeys: checked ? draft.selectedKeys.filter(item => item !== key) : [...draft.selectedKeys, key] })}/>
            <span>{name}<small>{key} · 版本 {definition.revision}</small></span>
          </label>
          {checked && (templated ? <output aria-label={name}>{String(template.values[key])}（模板）</output> :
            <ParameterInput definition={definition} value={draft.parameters[key]} update={value => edit(key, value)}/>)}
        </div>;
      })}
    </div>
    <details><summary>扩展参数 JSON</summary>
      <label>仅填写已勾选且尚未从模板或手工输入取值的键
        <textarea rows={3} spellCheck={false} value={draft.extensions} onChange={event => setDraft({ ...draft, extensions: event.target.value })}/>
      </label>
    </details>
  </fieldset>;
}

const emptyBusiness = { profileId: "", path: "", source: "file", fileId: "", content: "", mode: "", service: "", localFile: null, scopeIndex: "", uploaded: null };
const configScopeLabels = { legacy_global: "全局私有（仅全局管理员）", global_shared: "全局共享" };

function BusinessEditor({ options, draft, setDraft, action }) {
  const profile = options.profiles.find(item => item.id === draft.profileId);
  const availableProfiles = options.profiles.filter(item => ["linux", "windows", "android"].includes(item.platform));
  const bytes = configByteLength(draft.content);
  const files = matchingConfigFiles(options.files, profile, draft.path);
  const scope = draft.scopeIndex !== "" ? options.file_scopes[Number(draft.scopeIndex)] : undefined;
  function change(patch) { setDraft({ ...draft, ...patch }); }
  return <fieldset className="rp-config-fieldset">
    <legend>业务配置文件</legend>
    <p>可向 Windows、Linux 和 Android 下发登记文件。macOS 仅支持运行参数。</p>
    <div className="rp-config-fields">
      <label>业务配置档案<select aria-label="业务配置档案" value={draft.profileId} onChange={event => setDraft({ ...emptyBusiness, profileId: event.target.value })}>
        <option value="">选择档案</option>{availableProfiles.map(item => <option key={item.id} value={item.id}>
          {item.name} · {platforms[item.platform]} · 版本 {item.revision}
        </option>)}
      </select></label>
      <label>登记路径<select aria-label="登记路径" value={draft.path} disabled={!profile} onChange={event => {
        const path = event.target.value;
        const fileId = matchingConfigFiles(options.files, profile, path).some(file => file.id === draft.fileId) ? draft.fileId : "";
        change({ path, fileId });
      }}>
        <option value="">选择登记路径</option>{profile?.paths.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}
      </select></label>
      <label>生效方式<select aria-label="生效方式" value={draft.mode} disabled={!profile} onChange={event => change({ mode: event.target.value, service: "" })}>
        <option value="">选择生效方式</option><option value="hot_reload">热重载</option>
        <option value="service_restart">重启登记服务</option><option value="reboot_required">设备重启后生效</option>
      </select></label>
      {draft.mode && draft.mode !== "reboot_required" && <label>登记服务<select aria-label="登记服务" value={draft.service}
        onChange={event => change({ service: event.target.value })}>
        <option value="">选择登记服务</option>{profile?.services.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}
      </select></label>}
    </div>
    <label>配置来源<select aria-label="配置来源" value={draft.source} onChange={event => change({ source: event.target.value, fileId: "", content: "", localFile: null, uploaded: null })}>
      <option value="file">选择文件库制品</option><option value="upload">从本机上传</option><option value="text">在线编辑</option>
    </select></label>
    {draft.source === "file" && <label>业务配置制品<select aria-label="业务配置制品" value={draft.fileId} onChange={event => change({ fileId: event.target.value })}>
      <option value="">选择文件</option>{files.map(item => <option key={item.id} value={item.id}>{item.name} · {item.size_bytes} 字节</option>)}
    </select></label>}
    {draft.source === "upload" && <div className="rp-config-fields">
      <label>本地配置文件<input type="file" accept=".json,.yaml,.yml,.xml,.ini,.conf"
        onChange={event => change({ localFile: event.target.files?.[0] ?? null, uploaded: null })}/></label>
      <label>文件分区<select aria-label="文件分区" value={draft.scopeIndex} onChange={event => change({ scopeIndex: event.target.value, uploaded: null })}>
        <option value="">选择文件分区</option>{options.file_scopes.map((item, index) => <option key={index} value={index}>
          {configScopeLabels[item.mode] || `${item.key} · ${item.value}`}
        </option>)}
      </select></label>
      <button type="button" disabled={!draft.localFile || !profile || !scope || !!draft.uploaded} onClick={() => action.run(
        signal => uploadConfigFile({ file: draft.localFile, platform: profile?.platform, scope }, signal), uploaded => change({ uploaded }))}>上传配置制品</button>
      {draft.uploaded && <p role="status">已上传 {draft.uploaded.file_name} <Digest value={draft.uploaded.sha256}/></p>}
    </div>}
    {draft.source === "text" && <label>在线配置内容<textarea aria-label="在线配置内容" rows={6} spellCheck={false} value={draft.content}
      onChange={event => change({ content: event.target.value })}/>
      <small className="rp-config-byte-count" data-exceeded={bytes > maxConfigBytes}>{bytes.toLocaleString("zh-CN")} / 262,144 字节（UTF-8）</small>
    </label>}
  </fieldset>;
}

export function Digest({ value }) {
  return <code className="rp-config-digest">{value || "—"}</code>;
}

const previewLabels = { READY: "可下发", SKIPPED_UNSUPPORTED: "设备不支持或当前不可用", SKIPPED_SCOPE: "范围已变化",
  STALE_BASELINE: "设备当前值已变化", EXPIRED: "当前无法完成预检" };
const previewReasons = {
  capability_unavailable: "当前设备能力不支持本次下发，或设备离线。",
  profile_not_applicable: "该档案不适用于此设备。",
  artifact_not_applicable: "制品范围未覆盖此设备。",
  parameter_subset_unsupported: "设备只支持所选参数的一部分。",
  parameters_unsupported: "设备不支持本次选择的参数。",
  inspect_unavailable: "暂时无法读取设备的当前状态。",
  current_file_unavailable: "暂时无法校验设备当前文件的摘要。",
  parameter_observation_mismatch: "设备返回的参数与本次请求不符。",
};
const diffReasons = {
  observation_unavailable: "暂未取得可核验的设备摘要。",
  baseline_not_approved: "设备摘要与上一份已批准的配置制品不匹配，或尚无已批准制品。",
  original_unavailable: "两份原件当前无法读取或校验。",
  diff_too_large: "差异超出可安全展示的范围。",
};
const showValue = value => typeof value === "string" || typeof value === "boolean" || Number.isFinite(value) ? JSON.stringify(value) : "—";

function PreviewTarget({ target, kind }) {
  const diff = kind === "business_config" ? verifiedConfigDiff(target) : null;
  const label = previewLabels[target.status] || "不可下发";
  return <details className="rp-config-preview-target" open={target.status === "READY" ? undefined : true}>
    <summary><span>{target.device_id}</span><strong>{label}</strong></summary>
    {target.reason && <p>{Object.hasOwn(previewReasons, target.reason) ? previewReasons[target.reason] : "详情暂不可用。"}</p>}
    {!!target.skipped_keys.length && <p>本机跳过的参数 {target.skipped_keys.join("、")}</p>}
    <dl className="rp-config-summary">
      <div><dt>观测 SHA-256</dt><dd><Digest value={target.baseline_sha256}/></dd></div>
      <div><dt>目标 SHA-256</dt><dd><Digest value={target.target_sha256}/></dd></div>
    </dl>
    {kind === "business_config" && (diff === null ? <p>文本不可预览。{Object.hasOwn(diffReasons, target.diff_reason) ?
      diffReasons[target.diff_reason] : "当前没有可核对的已批准原件。"}</p> :
      diff.length ? <pre className="rp-config-diff" aria-label="已核对的文本差异">{diff.map((line, index) =>
        <span key={index} data-kind={line.kind}>{line.kind === "add" ? "+ " : line.kind === "remove" ? "− " : "  "}{line.text}{"\n"}</span>)}</pre> :
        <p>已核对的两份原件文本一致。</p>)}
    {kind === "runtime_parameters" && !!target.parameters?.length && <table className="rp-config-parameter-diff">
      <thead><tr><th scope="col">参数</th><th scope="col">当前值</th><th scope="col">下发值</th></tr></thead>
      <tbody>{target.parameters.map(({ key, before, after }) => <tr key={key}><th scope="row">{key}</th>
        <td>{showValue(before)}</td><td>{showValue(after)}</td></tr>)}</tbody>
    </table>}
  </details>;
}

export function ConfigDeploymentWizard({ kind, close, created, reportAccessFailure, session }) {
  const [deviceIds, setDevices] = useState([]);
  const [runtime, setRuntime] = useState({ templateId: "", selectedKeys: [], parameters: {}, extensions: "" });
  const [business, setBusiness] = useState(emptyBusiness);
  const [preview, setPreview] = useState(null);
  const [accepted, setAccepted] = useState(false);
  const [reason, setReason] = useState("");
  const [expired, setExpired] = useState(false);
  const [key, setKey] = useState(null);
  const [reviewInput, setReviewInput] = useState(null);
  const [issued, setIssued] = useState(false);
  const [previewScope, setPreviewScope] = useState(null);
  const reviewed = kind === "business_config";
  const previewInScope = !reviewed || previewScope === session.operationSignal;

  const taskAction = useConfigAction(reportAccessFailure);
  const choices = useOptions(deviceIds, reportAccessFailure);
  const ready = preview?.targets.filter(item => item.status === "READY").length ?? 0;
  const timeout = preview ? Date.parse(preview.expires_at) : 0;
  useEffect(() => {
    if (!timeout) return;
    const timer = setTimeout(() => setExpired(true), Math.max(0, timeout - Date.now()));
    return () => clearTimeout(timer);
  }, [timeout]);

  function showPreview(result) {
    setPreview(result);
    setExpired(Date.parse(result.expires_at) <= Date.now());
    setAccepted(false);
    setPreviewScope(session.operationSignal);
    setKey(previous => previous || globalThis.crypto.randomUUID());
  }

  function submit(event) {
    event.preventDefault();
    if (preview) {
      if (reviewInput || !accepted || !ready || expired || !reason.trim()) return;
      if (!reviewed) {
        taskAction.run(signal => confirmConfigPreview({ preview, key, reason }, signal), created);
      } else if (session.operationsReady && previewInScope) {
        setReviewInput(operationDraftCandidate("config.confirm", { objectID: preview.preview_id,
          input: { preview_sha256: preview.preview_sha256, reason: reason.trim() } }));
      }
      return;
    }
    const options = choices.data;
    if (!options?.canWrite) return;
    taskAction.run(signal => {
      const payload = kind === "runtime_parameters" ? prepareRuntimePreview({ deviceIds, ...runtime,
        template: options.templates.find(item => item.id === runtime.templateId), definitions: options.definitions }) :
        prepareBusinessPreview({ deviceIds, ...business,
          profile: options.profiles.find(item => item.id === business.profileId),
          fileId: business.source === "file" ? business.fileId : business.source === "upload" ? business.uploaded?.file_id : undefined,
          content: business.source === "text" ? business.content : undefined });
      return createConfigPreview(payload, signal);
    }, showPreview);
  }

  function changeDevices(ids) {
    setRuntime({ templateId: "", selectedKeys: [], parameters: {}, extensions: "" });
    setBusiness(emptyBusiness);
    taskAction.clear();
    setDevices(ids);
  }

  return <Overlay open title={preview ? "核对配置预检" : `新建${configKinds[kind]}任务`} onClose={close} preventOutside className="rp-config-overlay">
    <form className="rp-form rp-config-form" onSubmit={submit}>
      {!preview ? <>
        <fieldset disabled={taskAction.busy} className="rp-config-reset">
          <DeviceChoices kind={kind} devices={choices.devices} selected={deviceIds} onChange={changeDevices}/>
          {choices.loading && <p role="status">正在读取可用选项…</p>}
          {choices.error && <div className="rp-alert" role="alert">{configFailure(choices.error)} <button type="button" onClick={choices.refresh}>重试</button></div>}
          {choices.data && (choices.data.canWrite ? kind === "runtime_parameters" ?
            <RuntimeEditor options={choices.data} draft={runtime} setDraft={setRuntime}/> :
            <BusinessEditor options={choices.data} draft={business} setDraft={setBusiness} action={taskAction}/> : <p>当前会话无权新建配置任务。</p>)}
        </fieldset>
      </> : <>
        {previewInScope && !issued && <>
        <p>{ready} / {preview.targets.length} 台设备可下发。有效至 {new Date(timeout).toLocaleString("zh-CN", { hour12: false })}。</p>
        <p>预检 SHA-256 <Digest value={preview.preview_sha256}/></p>
        <div className="rp-config-preview-list">{preview.targets.map(target => <PreviewTarget key={target.device_id} target={target} kind={kind}/>)}</div>
        {expired && <p role="alert">预检已过期，请返回后重新执行。</p>}
        <label>下发原因<input required maxLength={280} value={reason} disabled={expired || taskAction.busy || Boolean(reviewInput)} onChange={event => setReason(event.target.value)}/></label>
        <label className="rp-config-check"><input type="checkbox" checked={accepted} disabled={expired || !ready || taskAction.busy || Boolean(reviewInput)}
          onChange={event => setAccepted(event.target.checked)}/><span>已核对目标设备、跳过结果和预检摘要</span></label>
        </>}
        {!previewInScope && !issued && <p role="status">权限或操作版本已变化，请刷新预检并重新核对。</p>}
        {reviewInput && <OperationAction candidate={reviewInput} initialConfirmReason={reason.trim()} enabled={previewInScope || issued}
          onAccepted={() => setIssued(true)} onSettled={receipt => {
            if (!["queued", "in_progress", "completed"].includes(receipt.state)) return;
            taskAction.run(signal => operationDetail(receipt.request_id, signal), detail => {
              if (detail.domain_receipt?.config_task_id) created(detail.domain_receipt.config_task_id);
            });
          }}/>}
      </>}
      {taskAction.error && <p className="rp-alert" role="alert">{configFailure(taskAction.error)}</p>}
      <div className="rp-actions rp-config-actions">
        <button type="button" onClick={close}>取消</button>
        {preview && !issued && <button type="button" disabled={taskAction.busy} onClick={() => {
          setPreview(null); setKey(null); setAccepted(false); setReviewInput(null); taskAction.clear();
        }}>返回修改</button>}
        {preview && !issued && <button type="button" disabled={taskAction.busy || expired} onClick={() => {
          setReviewInput(null);
          taskAction.run(signal => readConfigPreview(preview.preview_id, signal), showPreview);
        }}>刷新预检</button>}
        {!reviewInput && <button type="submit" className="rp-primary" disabled={taskAction.busy || (preview ?
          expired || !ready || !accepted || !reason.trim() || reviewed && (!previewInScope || !session.operationsReady) :
          !deviceIds.length || !choices.data?.canWrite || reviewed && configByteLength(business.content) > maxConfigBytes)}>
          {taskAction.busy ? "正在等待回执…" : preview ? reviewed ? "核对复核方式" : "确认下发" : "执行预检"}
        </button>}
      </div>
    </form>
  </Overlay>;
}
