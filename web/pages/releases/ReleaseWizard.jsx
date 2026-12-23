import React, { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { Package, Upload } from "lucide-react";
import { ArtifactPicker } from "../../shared/ArtifactPicker.jsx";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { DevicePicker } from "../../shared/DevicePicker.jsx";
import { OrganizationTree } from "../../shared/OrganizationTree.jsx";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { RoundSelect, selectOptions } from "../../shared/RoundSelect.jsx";
import { ARTIFACT_PURPOSES, ARTIFACT_SCOPES } from "../../shared/file-catalog-client.mjs";
import { compareArtifactDigest, createRelease, draftTargetError, isSilentInstaller, parseReleaseTargetLabel, readReleaseLabelTargets,
  readReleaseOrganizationTargets, releaseActionError, releaseDraftPayload, releaseKinds } from "./release-client.mjs";

const initialDraft = {
  name: "", description: "", upgradeKind: "business_app", file: null, batchSize: "10", interval: "15",
  mode: "download", installArgs: "", installCodes: "",
};
const stages = ["制品与参数", "发布目标", "批次节奏"];
const targetModes = { organization: "组织节点", label: "标签条件", devices: "具体设备" };

const digestMessages = {
  empty: "可粘贴构建清单中的 64 位十六进制摘要。",
  invalid: "格式有误，请输入 64 位十六进制字符。",
  missing: "制品未登记 SHA-256，无法对照。",
  unusable: "制品登记的 SHA-256 格式有误，无法对照。",
  match: "与制品登记的 SHA-256 一致。",
  mismatch: "与制品登记的 SHA-256 不一致，请核对所选制品。",
};

function ArtifactDigestCheck({ recorded, expected, onChange }) {
  const hint = useId();
  const status = useId();
  const result = compareArtifactDigest(expected, recorded);
  return <div className="rp-digest-check">
    <label>预期 SHA-256（选填）
      <textarea rows={2} value={expected} autoComplete="off" autoCapitalize="none" spellCheck={false}
        dir="ltr" placeholder="粘贴预期摘要" aria-describedby={hint + " " + status} aria-invalid={result === "invalid"}
        onChange={event => onChange(event.target.value)}/>
    </label>
    <span id={status} role="status" data-result={result}>{digestMessages[result]}</span>
    <small id={hint} className="rp-field-hint">仅在本页对照登记值，不读取文件，不影响创建草稿。</small>
  </div>;
}

function ReleaseArtifactControls({ file, openPicker, clearFile, expected, setExpected }) {
  const scope = file?.scope_mode === "restricted" ? [file.scope_key, file.scope_value].join(" / ") :
    ARTIFACT_SCOPES[file?.scope_mode];
  return <div className="rp-file-controls">
    <div className="rp-artifact-actions">
      <button type="button" onClick={() => openPicker("library")}><Package size={15} aria-hidden="true"/>从文件库选择</button>
      <button type="button" onClick={() => openPicker("upload")}><Upload size={15} aria-hidden="true"/>上传新软件包并绑定</button>
    </div>
    {file && <section className="rp-bound-artifact" aria-label="已选制品核对">
      {clearFile && <div className="rp-bound-artifact-heading">
        <strong>已选制品核对</strong>
        <div className="rp-artifact-actions">
          <button type="button" onClick={() => openPicker("library")}>更换</button>
          <button type="button" onClick={clearFile}>清除</button>
        </div>
      </div>}
      {clearFile && ARTIFACT_PURPOSES[file.purpose] && <span className="rp-bound-artifact-purpose">{ARTIFACT_PURPOSES[file.purpose]}</span>}
      <strong>{file.file_name}</strong>
      <span>{file.artifact_version || "版本未登记"} · {scope || "分区未登记"}</span>
      <div>SHA-256 <AtomicText value={file.sha256} copyLabel="复制完整 SHA-256"/></div>
      <ArtifactDigestCheck recorded={file.sha256} expected={expected} onChange={setExpected}/>
    </section>}
  </div>;
}

function ConfigurePackage({ draft, patch, artifactControls }) {
  const { upgradeKind, file } = draft;
  const typeID = useId();
  const hintID = useId();
  const acceptsSilentArgs = !file || isSilentInstaller(file);
  return <>
    <div className="rp-upgrade-type">
      <div className="rp-upgrade-label">
        <label htmlFor={typeID}>升级类型</label>
        <details className="rp-upgrade-help">
          <summary aria-label="升级类型说明">?</summary>
          <p>业务软件用于更新终端应用。终端 Agent 更新可能短暂断连，建议先小批次灰度。</p>
        </details>
      </div>
      <RoundSelect id={typeID} label="升级类型" value={upgradeKind} options={selectOptions(releaseKinds)}
        onChange={upgradeKind => patch({ upgradeKind, file: null, mode: "download", installArgs: "", installCodes: "" })}/>
    </div>
    {upgradeKind === "device_agent" && <p className="rp-note">终端 Agent 更新后可能短暂断连。请先安排少量设备灰度。</p>}
    <label>任务名称<input value={draft.name} maxLength={65} autoComplete="off" required
      placeholder="例如 门店前台终端更新"
      onChange={event => patch({ name: event.target.value })}/></label>
    {artifactControls}
    <div className="rp-field-with-hint">
      <label>静默安装参数<input value={draft.installArgs} placeholder="例如 /quiet /norestart" aria-describedby={hintID}
        disabled={!acceptsSilentArgs} onChange={event => {
          const installArgs = event.target.value;
          patch({ installArgs, mode: installArgs.trim() ? "silent" : "download" });
        }}/></label>
      <small id={hintID} className="rp-field-hint">{acceptsSilentArgs ?
        "适用于 Windows EXE 和 MSI；可留空，留空时仅下载制品。" : "当前制品仅支持下载。"}</small>
    </div>
  </>;
}

function ConfigureTargets({ mode, chooseMode, organizations, chooseOrganizations, selected, chooseDevices,
  labelInput, changeLabel, applyLabel, waiting, error, retry, devices, keepDevices, common, file }) {
  const mismatched = devices.length > 0 && draftTargetError(file, devices);
  const compatible = mismatched ? devices.filter(item => !draftTargetError(file, [item])) : [];
  return <>
    <div className="rp-target-tabs" role="group" aria-label="目标范围">
      {Object.entries(targetModes).map(([value, label]) => <button key={value} type="button"
        aria-pressed={mode === value} onClick={() => chooseMode(value)}>{label}</button>)}
    </div>
    {mode === "organization" && <div className="rp-target-list">
      <OrganizationTree {...common} value={organizations} onChange={chooseOrganizations} multiple purpose="release"/>
    </div>}
    {mode === "label" && <div className="rp-target-label">
      <label>目标设备标签<input value={labelInput} placeholder="例如 site=门店 A" autoComplete="off" maxLength={385}
        onChange={event => changeLabel(event.target.value)} onKeyDown={event => {
          if (event.key === "Enter" && !event.nativeEvent.isComposing) {
            event.preventDefault();
            applyLabel();
          }
        }}/></label>
      <button type="button" disabled={!labelInput.trim()} onClick={applyLabel}>匹配设备</button>
    </div>}
    {mode === "devices" && <div className="rp-target-list">
      <DevicePicker {...common} value={selected} onChange={chooseDevices} multiple purpose="release"
        platforms={file?.platform ? [file.platform] : undefined}/>
    </div>}
    <div className="rp-target-estimate" role="status">
      {waiting ? <strong>正在读取授权范围内的设备…</strong> : error ? <strong>暂时无法预估目标设备</strong> :
        <><strong>预估 {devices.length} 台设备</strong><small>· 已按设备唯一标识去重</small></>}
    </div>
    {error && <div className="rp-target-warning" role="alert">
      <span>{error.message || "目标设备暂不可读取。"}</span>
      <button type="button" onClick={retry}>重新读取</button>
    </div>}
    {mismatched && <div className="rp-target-warning" role="alert">
      <span>{mismatched} 当前范围预估 {compatible.length} 台可用。</span>
      {compatible.length > 0 && <button type="button" onClick={() => keepDevices(compatible)}>仅保留可用设备</button>}
    </div>}
  </>;
}

function ConfigureSchedule({ draft, patch, targets, artifactControls }) {
  const targetCount = targets.length;
  return <>
    <div className="rp-field-grid">
      <label>每批设备数<input type="number" min="1" max="100" value={draft.batchSize} required
        onChange={event => patch({ batchSize: event.target.value })}/></label>
      <label>批次间隔（分钟）<input type="number" min="0" max="1440" value={draft.interval} required
        onChange={event => patch({ interval: event.target.value })}/></label>
    </div>
    <dl className="rp-schedule-summary" aria-label="草稿汇总">
      <div><dt>草稿名称</dt><dd>{draft.name.trim()}</dd></div>
      <div><dt>升级类型</dt><dd>{releaseKinds[draft.upgradeKind]}</dd></div>
      <div><dt>目标设备</dt><dd>{targetCount} 台</dd></div>
      <div><dt>预计批次</dt><dd>{Number(draft.batchSize) > 0 ? Math.ceil(targetCount / Number(draft.batchSize)) : "—"}</dd></div>
    </dl>
    {artifactControls}
    <details className="rp-schedule-options">
      <summary>更多发布参数（选填）</summary>
      <label>安装方式<RoundSelect label="安装方式" value={draft.mode} onChange={mode => patch({ mode })}
        options={[{ value: "download", label: "仅下载制品" }, { value: "silent", label: "下载后静默安装", disabled: !isSilentInstaller(draft.file) }]}/></label>
      {draft.mode === "silent" && <>
        <label>静默安装参数<input value={draft.installArgs} onChange={event => patch({ installArgs: event.target.value })}/></label>
        <label>安装成功退出码（选填）<input value={draft.installCodes} placeholder="例如 0,3010"
          onChange={event => patch({ installCodes: event.target.value })}/></label>
      </>}
      <label>任务描述（选填）<textarea value={draft.description} rows={2} maxLength={500}
        onChange={event => patch({ description: event.target.value })}/></label>
      <details><summary>核对目标设备清单</summary><ul className="rp-device-snapshot">
        {targets.slice(0, 100).map(item => <li key={item.id}><AtomicText value={item.id} copyable={false}/></li>)}
      </ul>{targets.length > 100 && <p>预览前 100 台，本次草稿包含全部 {targets.length} 台已读取设备。</p>}</details>
    </details>
  </>;
}

export function ReleaseWizard({ close, created, lookup, session, reportAccessFailure }) {
  const [draft, setDraft] = useState(initialDraft);
  // Keep the local comparison out of the release draft and its request payload.
  const [expected, setExpected] = useState("");
  const [step, setStep] = useState(0);
  const [picker, setPicker] = useState(null);
  const [targetMode, setTargetMode] = useState("organization");
  const [organizations, setOrganizations] = useState([]);
  const [labelInput, setLabelInput] = useState("");
  const [appliedLabel, setAppliedLabel] = useState("");
  const [selected, setSelected] = useState([]);
  const [targets, setTargets] = useState([]);
  const [preview, setPreview] = useState(null);
  const [attempt, setAttempt] = useState(0);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState(null);
  const ticket = useRef(null);
  const reportFailure = useRef(reportAccessFailure);
  const steps = useRef(null);
  useEffect(() => () => ticket.current?.abort(), []);
  useLayoutEffect(() => { reportFailure.current = reportAccessFailure; }, [reportAccessFailure]);
  useLayoutEffect(() => {
    steps.current.parentElement.scrollTop = 0;
  }, [step]);
  const blocked = notice?.kind === "reconcile";
  const scopeGeneration = session.version;
  const common = { scopeGeneration, reportAccessFailure };
  const source = targetMode === "organization" && organizations.length ? organizations :
    targetMode === "label" && labelInput.trim() === appliedLabel ? appliedLabel : null;
  const current = source && preview?.source === source && preview.generation === scopeGeneration &&
    preview.attempt === attempt ? preview : null;
  const waiting = !!source && !current;
  const visibleTargets = targetMode === "devices" ? selected : current?.devices ?? [];
  const pickerTargets = step === 2 ? targets : visibleTargets;
  const targetScope = pickerTargets.length ? { mode: "single", devices: pickerTargets, complete: true } : undefined;

  useEffect(() => {
    if (!source) return;
    const controller = new AbortController();
    const { signal } = controller;
    const read = Array.isArray(source) ? readReleaseOrganizationTargets(source, signal) :
      readReleaseLabelTargets(parseReleaseTargetLabel(source), signal);
    read.then(devices => {
      if (!signal.aborted) setPreview({ source, generation: scopeGeneration, attempt, devices });
    }, error => {
      if (signal.aborted) return;
      if (error.status === 401 || error.status === 403) reportFailure.current?.(error.status);
      setPreview({ source, generation: scopeGeneration, attempt, error });
    });
    return () => controller.abort();
  }, [source, scopeGeneration, attempt]);

  function patch(value) {
    if ("file" in value && (value.file?.file_id !== draft.file?.file_id || value.file?.sha256 !== draft.file?.sha256)) {
      setExpected("");
    }
    setDraft(previous => ({ ...previous, ...value }));
    setNotice(null);
  }

  const artifactControls = <ReleaseArtifactControls file={draft.file} openPicker={setPicker}
    clearFile={step === 0 ? undefined : () => patch({ file: null })} {...{ expected, setExpected }}/>;

  function selectTargets(setter, value) {
    setter(value);
    setNotice(null);
  }

  function applyLabel() {
    const value = labelInput.trim();
    if (!parseReleaseTargetLabel(value)) {
      setNotice({ text: "请输入完整的标签键和值，例如 site=门店 A。" });
      return;
    }
    setNotice(null);
    setAppliedLabel(value);
    setAttempt(previous => previous + 1);
  }

  async function next(event) {
    event.preventDefault();
    if (ticket.current || blocked || picker) return;
    setNotice(null);
    if (step === 0) {
      if (!draft.name.trim() || draft.file?.purpose !== draft.upgradeKind) {
        setNotice({ text: "请填写任务名称并选择用途匹配的制品。" });
        return;
      }
      setStep(1);
      return;
    }
    if (step === 1) {
      if (waiting || current?.error) return;
      if (!draft.file) {
        setNotice({ text: "请选择与升级类型匹配的制品。" });
        return;
      }
      const invalid = draftTargetError(draft.file, visibleTargets);
      if (invalid) {
        const text = targetMode === "organization" && !source ? "请至少选择一个目标组织节点。" :
          targetMode === "label" && !source ? "请先匹配目标设备标签。" : invalid;
        setNotice({ text });
        return;
      }
      setTargets(visibleTargets);
      setStep(2);
      return;
    }

    let payload;
    try { payload = releaseDraftPayload(draft, targets); }
    catch (error) { setNotice({ text: error.message }); return; }
    const controller = new AbortController();
    ticket.current = controller;
    setBusy(true);
    try {
      const receipt = await createRelease(payload, controller.signal);
      if (!controller.signal.aborted) created(receipt);
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error.status === 401) reportAccessFailure?.(error.status);
      setNotice(releaseActionError(error));
    } finally {
      if (ticket.current === controller) ticket.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return <>
    <Overlay open kind="right-drawer" title="新建升级任务" subtitle={`第 ${step + 1} 步 · ${stages[step]}`}
      className="rp-drawer" onClose={() => { if (!ticket.current && !picker) close(); }}>
      <ol ref={steps} className="rp-steps" aria-label="发布向导步骤">{stages.map((label, index) =>
        <li key={label} aria-current={step === index ? "step" : undefined} data-complete={index < step || undefined}>
          <span aria-hidden="true">{index < step ? "✓" : index + 1}</span>{label}
        </li>)}</ol>
      <form className="rp-form rp-wizard-form" onSubmit={next}>
        <fieldset disabled={busy || blocked}>
          {step === 0 && <ConfigurePackage {...{ draft, patch, artifactControls }}/>}
          {step === 1 && <>
            <ConfigureTargets {...{ common, organizations, selected, labelInput, applyLabel, waiting }} mode={targetMode}
              devices={visibleTargets} file={draft.file} error={current?.error} retry={() => setAttempt(previous => previous + 1)}
              chooseMode={value => selectTargets(setTargetMode, value)}
              chooseOrganizations={value => selectTargets(setOrganizations, value)}
              chooseDevices={value => selectTargets(setSelected, value)}
              changeLabel={value => selectTargets(setLabelInput, value)}
              keepDevices={value => { setSelected(value); selectTargets(setTargetMode, "devices"); }}/>
            {artifactControls}
          </>}
          {step === 2 && <ConfigureSchedule {...{ draft, patch, targets, artifactControls }}/>}
        </fieldset>
        {notice && <div className="rp-alert" role="alert">
          <span>{notice.text}</span>
          {blocked && <button type="button" onClick={lookup}>返回任务列表核对</button>}
        </div>}
        <div className="rp-wizard-actions">
          <button type="button" disabled={busy} onClick={close}>取消</button>
          {step > 0 && <button type="button" disabled={busy || blocked} onClick={() => { setNotice(null); setStep(step - 1); }}>上一步</button>}
          <button className="rp-primary" type="submit" disabled={busy || blocked || step === 1 && (waiting || !!current?.error)}>
            {busy ? "正在创建…" : step === 2 ? "创建草稿" : "下一步"}
          </button>
        </div>
      </form>
    </Overlay>
    {picker && <ArtifactPicker open value={draft.file} purpose={draft.upgradeKind} targetScope={targetScope}
      identity={session.identity} canUpload uploadOnly={picker === "upload"} {...common} onClose={() => setPicker(null)} onPick={file => {
        if (file?.purpose !== draft.upgradeKind) return;
        patch({ file, ...(isSilentInstaller(file) ? {} : { mode: "download", installArgs: "", installCodes: "" }) });
        setPicker(null);
      }}/>}
  </>;
}
