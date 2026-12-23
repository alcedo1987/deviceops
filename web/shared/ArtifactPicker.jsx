import { hasAction, hasGlobalAction } from "../shell/capabilities.mjs";
import React, { useEffect, useId, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { Download, Folder, FolderTree, Globe, Layers, ListTree, LockKeyhole, Upload } from "lucide-react";
import { AtomicText } from "./AtomicText.jsx";
import { DataTable } from "./DataTable.jsx";
import {
  ARTIFACT_PURPOSE_SOURCES, ARTIFACT_PURPOSES, ARTIFACT_SCOPES, ARTIFACT_TYPES, artifactDownloadHref,
  artifactEditFields, artifactMismatchReasons, artifactPartition, canEditArtifact, cleanFileFilters,
  digestArtifact, isArtifactDigest, loadFileCatalog, partitionAllowed, patchArtifactMetadata, uploadArtifact,
} from "./file-catalog-client.mjs";
import { DEVICE_PLATFORMS } from "./organization-client.mjs";
import { OrganizationTree } from "./OrganizationTree.jsx";
import { Overlay } from "./OverlayHost.jsx";
import { Pagination } from "./Pagination.jsx";
import { RoundSelect } from "./RoundSelect.jsx";
import { usePagedCollection } from "./usePagedCollection.mjs";
import "./artifact-picker.css";

const mobileQuery = "(max-width: 720px)";
const sectionModes = ["", "global_shared", "legacy_global"];
const libraryPartitions = { "": ["全部可见文件", Layers], global_shared: ["全局共享制品", Globe], legacy_global: ["仅全范围私有", LockKeyhole] };
const writeUncertain = error => error.uncertain || error instanceof TypeError || error.status >= 500 ||
  error.message === "管理接口响应无法验证。";

function useMobilePartitions() {
  const [mobile, setMobile] = useState(() => globalThis.matchMedia?.(mobileQuery).matches ?? false);
  useEffect(() => {
    const media = matchMedia(mobileQuery);
    const change = event => setMobile(event.matches);
    media.addEventListener("change", change);
    return () => media.removeEventListener("change", change);
  }, []);
  return mobile;
}

function labelForScope({ scope_mode, scope_key, scope_value }) {
  if (scope_key) return `${scope_key} = ${scope_value || "全部取值"}`;
  return ARTIFACT_SCOPES[scope_mode] ?? "全部";
}

function FieldSelect({ label, options, empty, value, onChange, disabled = false, required = false }) {
  const choices = Object.entries(options).map(([value, label]) => ({ value, label }));
  if (empty != null) choices.unshift({ value: "", label: empty });
  return <div className="shared-picker-field artifact-select-field"><span>{label}</span>
    <RoundSelect {...{ label, onChange, disabled, required }} value={value ?? ""} options={choices}/>
  </div>;
}

function ArtifactPartitions({ identity, selection, node, onPick, scopeGeneration, reportAccessFailure, modal = false, library = false }) {
  return <nav aria-label="制品分区" className={`artifact-partitions${modal ? "" : " panel"}`}>
    {library && <h2>文件分区</h2>}
    {sectionModes.filter(mode => mode !== "legacy_global" || hasGlobalAction(identity, "file.read")).map(mode => {
      const [label, Icon] = libraryPartitions[mode];
      return <button type="button" key={mode} className={library ? "library-partition" : "ops-quiet-button"}
        aria-current={!selection.scope_key && (selection.scope_mode ?? "") === mode ? "true" : undefined}
        onClick={() => onPick(mode ? { scope_mode: mode } : {})}>
        {library ? <><Icon size={14} aria-hidden="true"/>{label}</> : ARTIFACT_SCOPES[mode] ?? "全部"}
      </button>;
    })}
    {library && <p className="library-org-label"><Folder size={13} aria-hidden="true"/>设备组织</p>}
    <OrganizationTree value={node} onChange={value => onPick(value ? artifactPartition(value) : {}, value)}
      allowProjectRoot={false} selectable={value => partitionAllowed(identity, artifactPartition(value))}
      scopeGeneration={scopeGeneration} reportAccessFailure={reportAccessFailure}
      presentation={library ? "compact" : undefined} showSelectionSummary={!library}/>
    <p className="artifact-hint">文件分区按选中组织的末级标签匹配。</p>
  </nav>;
}

function MetadataFields({ values, update, editing = false, lockedPurpose, disabled }) {
  return <>
    <FieldSelect label="制品用途" options={ARTIFACT_PURPOSES}
      empty={editing ? "保留或恢复兼容推断" : "请选择制品用途"} value={values.purpose}
      required={!editing} disabled={disabled || !!lockedPurpose}
      onChange={purpose => update({ purpose, ...(purpose === "ota_firmware" ? {} : { models: "" }) })}/>
    <FieldSelect label="适配平台" options={DEVICE_PLATFORMS} empty="未登记／按交付格式推断"
      value={values.platform} onChange={platform => update({ platform })} disabled={disabled} required={values.purpose === "ota_firmware"}/>
    <label className="shared-picker-field"><span>制品版本</span>
      <input value={values.version} maxLength={128} placeholder="例如 2.8.5" disabled={disabled}
        onChange={event => update({ version: event.target.value })}/>
    </label>
    {values.purpose === "ota_firmware" && <label className="shared-picker-field artifact-full-field"><span>适配硬件型号</span>
      <textarea rows={3} required disabled={disabled} value={values.models} placeholder="每行一个型号"
        onChange={event => update({ models: event.target.value })}/>
    </label>}
  </>;
}

function metadataFromForm(values) {
  return {
    purpose: values.purpose, platform: values.platform,
    target_models: values.models.trim() ? values.models.trim().split(/\r?\n/) : [],
    artifact_version: values.version,
  };
}

function ArtifactWriteForm({
  fileToEdit, initialPartition, lockedPurpose, identity, scopeGeneration, reportAccessFailure, onSaved, onClose, library = false,
}) {
  const base = fileToEdit ? artifactEditFields(fileToEdit) : {};
  const writeAction = fileToEdit ? "file.metadata.write" : "file.upload";
  const global = hasGlobalAction(identity, writeAction);
  const [fields, setFields] = useState(() => ({
    purpose: lockedPurpose || base.purpose || "", platform: base.platform || "", version: base.artifact_version || "",
    models: base.target_models?.join("\n") || "", fileType: "",
  }));
  const [file, setFile] = useState(null);
  const [digest, setDigest] = useState(null);
  const [scopeMode, setScopeMode] = useState(() => partitionAllowed(identity, initialPartition, writeAction) && initialPartition.scope_mode ?
    initialPartition.scope_mode : global ? "legacy_global" : "restricted");
  const [node, setNode] = useState(null);
  const [partition, setPartition] = useState(() => initialPartition?.scope_mode === "restricted" && partitionAllowed(identity, initialPartition, writeAction) ?
    initialPartition : null);
  const [failure, setFailure] = useState("");
  const [busy, setBusy] = useState(false);
  const [unknown, setUnknown] = useState(false);
  const writing = useRef(null);
  const live = useRef(true);
  const checksum = file && digest?.file === file ? digest : null;
  const editing = !!fileToEdit;
  const incompleteMetadata = (!editing && !fields.purpose) || (fields.purpose === "ota_firmware" && !fields.platform);

  useEffect(() => {
    live.current = true;
    return () => {
      live.current = false;
      writing.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (!file) return;
    const controller = new AbortController();
    digestArtifact(file, controller.signal).then(sha => {
      if (!controller.signal.aborted) setDigest({ file, sha });
    }, error => {
      if (!controller.signal.aborted) setDigest({ file, error: error.message });
    });
    return () => controller.abort();
  }, [file]);

  function update(patch) {
    setFields(value => ({ ...value, ...patch }));
    if (!unknown) setFailure("");
  }

  async function submit(event) {
    event.preventDefault();
    if (writing.current || unknown || !partitionAllowed(identity, editing ? fileToEdit : scopeMode === "restricted" ? partition : { scope_mode: scopeMode }, writeAction)) return;
    if (incompleteMetadata || (!editing && !checksum?.sha)) return;
    const controller = new AbortController();
    writing.current = controller;
    setBusy(true);
    setFailure("");
    try {
      const metadata = metadataFromForm(fields);
      const record = editing ? await patchArtifactMetadata(fileToEdit, metadata, controller.signal) :
        await uploadArtifact({
          file, digest: checksum.sha, fileType: fields.fileType, metadata,
          partition: scopeMode === "restricted" ? partition : { scope_mode: scopeMode },
        }, controller.signal);
      if (!controller.signal.aborted && live.current) onSaved(record);
    } catch (error) {
      if (controller.signal.aborted || !live.current) return;
      if (error.status === 401) reportAccessFailure?.(401);
      if (error.status === 409 && error.code === "FILE_METADATA_IN_USE") {
        setFailure("此文件已被发布任务绑定，不能保存会改变用途绑定的修改。");
      } else if (writeUncertain(error)) {
        setUnknown(true);
        setFailure("提交结果暂无法确认。请关闭弹窗、刷新文件库并核对记录后再决定是否重试。");
      } else setFailure(error.message);
    } finally {
      if (writing.current === controller) {
        writing.current = null;
        if (live.current) setBusy(false);
      }
    }
  }

  const missingPartition = !editing && scopeMode === "restricted" && !partition;
  const formFields = <>
    {!editing && <>
      <div className={library ? "artifact-full-field library-upload-source" : "artifact-full-field"}>
        {library && <Upload size={18} aria-hidden="true"/>}
        <label className="shared-picker-field"><span>{library ? "本机制品" : "制品文件"}</span>
          <input type="file" aria-label="制品文件" required disabled={busy || unknown} onChange={event => {
            setFile(event.target.files[0] ?? null);
            setDigest(null);
            setFailure("");
          }}/>
        </label>
      </div>
      <div className="artifact-full-field artifact-digest">
        <p className="artifact-hint">上传上限 100 MiB。浏览器计算 SHA-256，上传后与服务端回执核对。</p>
        {!!file && !checksum && <p role="status">正在计算 SHA-256…</p>}
        {checksum?.error && <p role="alert" className="shared-notice shared-notice--error">{checksum.error}</p>}
        {checksum?.sha && <div role="status"><strong>SHA-256 已计算</strong><AtomicText value={checksum.sha}/></div>}
      </div>
      <FieldSelect label="交付格式" options={ARTIFACT_TYPES} empty="按文件后缀与用途匹配" disabled={busy || unknown}
        value={fields.fileType} onChange={fileType => update({ fileType })}/>
    </>}
    <MetadataFields values={fields} update={update} editing={editing} lockedPurpose={lockedPurpose} disabled={busy || unknown}/>
    {!editing && <>
      {global ? <FieldSelect label="文件分区" options={ARTIFACT_SCOPES} value={scopeMode} disabled={busy || unknown}
        onChange={setScopeMode}/> : <p className="artifact-hint">受限账号仅可向授权组织分区上传。</p>}
      {scopeMode === "restricted" && <div className="artifact-full-field artifact-org-edit">
        <strong>组织分区</strong>
        {partition && <AtomicText copyable={false} value={labelForScope(partition)}/>}
        {!busy && !unknown && <OrganizationTree value={node} onChange={selected => {
          setNode(selected);
          setPartition(selected ? artifactPartition(selected) : null);
        }} allowProjectRoot={false}
          selectable={selected => partitionAllowed(identity, artifactPartition(selected), writeAction)}
          scopeGeneration={scopeGeneration} reportAccessFailure={reportAccessFailure}/>}
      </div>}
    </>}
    {failure && <div role="alert" className="shared-notice shared-notice--error artifact-full-field">{failure}</div>}
  </>;
  return <form className="artifact-edit-form" onSubmit={submit}>
    {library ? <div className="library-upload-fields">{formFields}</div> : formFields}
    <div className={`artifact-actions artifact-full-field${library ? " library-overlay-footer" : ""}`}>
      <button type="button" className="ops-quiet-button" onClick={onClose}>{library ? "取消" : "关闭"}</button>
      <button type="submit" className="artifact-primary" disabled={busy || unknown || missingPartition || incompleteMetadata || !editing && !checksum?.sha}>
        {busy ? "正在提交…" : editing ? "保存元数据" : "确认上传"}
      </button>
    </div>
  </form>;
}

function PartitionScope({ identity, filters, node, choose, scopeGeneration, reportAccessFailure, mobile, open, setOpen, library }) {
  const groups = <ArtifactPartitions identity={identity} selection={filters} node={node}
    scopeGeneration={scopeGeneration} reportAccessFailure={reportAccessFailure} modal={mobile} library={library}
    onPick={(scope, selected) => {
      if (mobile) setOpen(false);
      choose(scope, selected);
    }}/>;
  return mobile ? <Overlay open={open} onClose={() => setOpen(false)} title="选择文件分区"
    className={library ? "library-partition-overlay" : undefined}>{groups}</Overlay> : groups;
}

function formatBytes(bytes) {
  return bytes < 1024 ? bytes + " B" : bytes < 1024 * 1024 ? (bytes / 1024).toFixed(1) + " KiB" :
    (bytes / (1024 * 1024)).toFixed(1) + " MiB";
}

function Purpose({ row }) {
  return <div className="artifact-cell">
    <span className="artifact-purpose" data-purpose={row.purpose ?? "unknown"}>{ARTIFACT_PURPOSES[row.purpose] ?? "用途未登记"}</span>
    <small>{ARTIFACT_PURPOSE_SOURCES[row.purpose_source]}</small>
  </div>;
}

function ArtifactDigest({ row }) {
  return isArtifactDigest(row.sha256) ? <AtomicText value={row.sha256} copyLabel="复制完整 SHA-256"/> : "摘要未登记";
}

function ArtifactDetails({ row, onClose, onEdit }) {
  const date = row.created_at && new Date(row.created_at);
  const subtitle = [DEVICE_PLATFORMS[row.platform], row.artifact_version, ARTIFACT_PURPOSES[row.purpose]].filter(Boolean).join(" · ");
  const facts = [
    ["所属分区", labelForScope(row)], ["平台", DEVICE_PLATFORMS[row.platform]], ["版本", row.artifact_version],
    ["大小", formatBytes(row.file_size)], ["上传时间", date && Number.isFinite(date.getTime()) ? date.toLocaleString("zh-CN", { hour12: false }) : null],
    ["状态", "已入库"], ["交付格式", ARTIFACT_TYPES[row.file_type] ?? row.file_type],
  ];
  return <Overlay open kind="right-drawer" className="library-artifact-overlay library-artifact-drawer" title={row.file_name} subtitle={subtitle} onClose={onClose}>
    <div className="library-artifact-body">
      <Purpose row={row}/>
      <dl className="library-artifact-facts">
        {facts.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value || "未登记"}</dd></div>)}
      </dl>
      {row.target_models?.length > 0 && <section className="library-artifact-digest">
        <h3>适配硬件型号</h3><p>{row.target_models.join("、")}</p>
      </section>}
      <section className="library-artifact-digest"><h3>SHA-256</h3><ArtifactDigest row={row}/></section>
    </div>
    <div className="artifact-actions library-overlay-footer">
      <button type="button" className="ops-quiet-button" aria-label="关闭详情" onClick={onClose}>关闭</button>
      {onEdit && <button type="button" className="ops-quiet-button"
        aria-label={`编辑元数据 ${row.file_name}`} onClick={onEdit}>编辑元数据</button>}
      {row.purpose !== "business_config" &&
        <a className="artifact-primary" download href={artifactDownloadHref(row.file_id)}><Download size={15} aria-hidden="true"/>下载</a>}
    </div>
  </Overlay>;
}

export function ArtifactCatalog({
  identity, scopeGeneration, reportAccessFailure, params = {}, changeFilters, requirement, value, onPick, canUpload = true,
  uploadOnly = false, onCloseUpload, renderHeader,
}) {
  const library = typeof renderHeader === "function";
  const mobile = useMobilePartitions();
  const initial = cleanFileFilters(params);
  const initialKey = JSON.stringify([initial, params.org_node_id]);
  const [local, setLocal] = useState({ key: initialKey, filters: initial, unresolved: !!params.org_node_id && !initial.scope_key });
  if (local.key !== initialKey) setLocal({ key: initialKey, filters: initial, unresolved: !!params.org_node_id && !initial.scope_key });
  const filters = local.key === initialKey ? local.filters : initial;
  const unresolved = local.key === initialKey ? local.unresolved : !!params.org_node_id && !initial.scope_key;
  const [showMismatches, setShowMismatches] = useState(false);
  const [partitionOpen, setPartitionOpen] = useState(false);
  const [treeVisible, setTreeVisible] = useState(true);
  const [node, setNode] = useState(null);
  const [modal, setModal] = useState(null);
  const [message, setMessage] = useState("");
  const helpID = useId();
  const picker = typeof onPick === "function";
  const purposeFilter = picker && !showMismatches ? requirement?.purpose ?? filters.purpose : filters.purpose;
  const catalog = usePagedCollection({
    listKey: picker ? "artifact-picker" : "file-catalog",
    source: loadFileCatalog, scopeGeneration, enabled: !unresolved,
    filters: { ...filters, purpose: purposeFilter },
  });

  useEffect(() => {
    if (catalog.error?.status === 401 || catalog.error?.status === 403) reportAccessFailure?.(catalog.error.status);
  }, [catalog.error, reportAccessFailure]);

  const mayUpload = canUpload && hasAction(identity, "file.upload");
  const mismatches = row => picker ? artifactMismatchReasons(row, requirement) : [];
  const matching = catalog.items.filter(row => !mismatches(row).length);
  const shown = picker && !showMismatches ? matching : catalog.items;
  const activeNode = node && filters.scope_key === node.path.at(-1)?.key && filters.scope_value === node.path.at(-1)?.value ? node : null;

  function apply(patch, nextNode) {
    const next = cleanFileFilters({ ...filters, ...patch });
    const scopeChange = Object.hasOwn(patch, "scope_mode");
    const stillUnresolved = unresolved && !scopeChange;
    const orgNodeId = scopeChange ? nextNode?.id : params.org_node_id;
    setLocal({ key: initialKey, filters: next, unresolved: stillUnresolved });
    changeFilters?.(orgNodeId ? { ...next, org_node_id: orgNodeId } : next);
  }

  function choosePartition(scope, selected = null) {
    setNode(selected);
    apply({ scope_mode: "", scope_key: "", scope_value: "", ...scope }, selected);
  }

  function saved(row) {
    const reasons = mismatches(row);
    if (picker && !reasons.length) {
      flushSync(() => setModal(null));
      onPick(row);
      return;
    }
    setModal(null);
    catalog.retry();
    if (!picker) setMessage("文件库记录已更新。");
    else {
      setShowMismatches(true);
      setMessage("已上传至文件库。当前绑定条件不匹配：" + reasons.join("；"));
    }
  }

  if (uploadOnly) {
    if (catalog.loading) return <p className="shared-notice" role="status">正在核对制品上传权限…</p>;
    if (catalog.error) return <div className="shared-notice shared-notice--error" role="alert">
      暂无法核对制品上传权限。
      <button type="button" className="ops-quiet-button" onClick={catalog.retry}>重试</button>
    </div>;
    if (!mayUpload) return <p className="shared-notice">当前账号没有可用的制品上传权限。</p>;
    if (message) return <>
      <p className="shared-notice" role="status">{message}</p>
      <button type="button" className="ops-quiet-button" onClick={onCloseUpload}>返回升级任务</button>
    </>;
    return <ArtifactWriteForm initialPartition={filters} lockedPurpose={requirement?.purpose}
      {...{ identity, scopeGeneration, reportAccessFailure }} onSaved={saved} onClose={onCloseUpload}/>;
  }

  const pickerColumns = [
    { key: "file", header: "制品", renderCell: row => <div className="artifact-cell">
      <strong title={row.file_name}>{row.file_name}</strong>
      <AtomicText value={row.artifact_version} empty="版本未登记" copyable={false}/>
      <small>{ARTIFACT_TYPES[row.file_type] ?? row.file_type} · {formatBytes(row.file_size)}</small>
    </div> },
    { key: "purpose", header: "用途", renderCell: row => <Purpose row={row}/> },
    { key: "scope", header: "平台 / 分区", renderCell: row => <div className="artifact-cell">
      <span>{DEVICE_PLATFORMS[row.platform] ?? "平台未登记"}</span>
      <AtomicText value={labelForScope(row)} copyable={false}/>
      {row.target_models?.length > 0 && <AtomicText value={row.target_models.join("、")} copyable={false}/>}
    </div> },
    { key: "sha256", header: "SHA-256", renderCell: row => isArtifactDigest(row.sha256) ?
      <AtomicText value={row.sha256} copyLabel="复制完整 SHA-256"/> : "摘要未登记" },
    { key: "action", header: "操作", renderCell: row => {
      const reasons = mismatches(row);
      return <div className="artifact-cell">{picker ? reasons.length ? <details>
        <summary>查看不匹配原因</summary>
        <ul>{reasons.map(reason => <li key={reason}>{reason}</li>)}</ul>
      </details> : <button type="button" className="ops-quiet-button" aria-label={`选择 ${row.file_name}`}
        onClick={() => onPick(row)}>{value?.file_id === row.file_id ? "已选制品" : "选择"}</button> : <>
        {row.purpose !== "business_config" && <a download href={artifactDownloadHref(row.file_id)}>下载</a>}
        {canEditArtifact(identity, row) && <button type="button" className="ops-quiet-button"
          aria-label={`编辑元数据 ${row.file_name}`} onClick={() => setModal({ row })}>编辑元数据</button>}
      </>}</div>;
    } },
  ];

  const libraryColumns = [
    { key: "file_name", header: "文件名", renderCell: row => <div className="artifact-cell">
      <strong title={row.file_name}>{row.file_name}</strong>
      {row.target_models?.length > 0 && <span className="library-models" title={row.target_models.join("、")}>{row.target_models.join("、")}</span>}
    </div> },
    { key: "purpose", header: "用途", renderCell: row => <Purpose row={row}/> },
    { key: "scope", header: "所属分区", renderCell: row => {
      const label = libraryPartitions[row.scope_mode]?.[0] ?? labelForScope(row);
      return <span className="library-scope" title={label}>{label}</span>;
    } },
    { key: "platform", header: "平台", renderCell: row => DEVICE_PLATFORMS[row.platform] ?? "未登记" },
    { key: "version", header: "版本", renderCell: row => <AtomicText value={row.artifact_version} empty="版本未登记" copyable={false}/> },
    { key: "size", header: "大小", renderCell: row => formatBytes(row.file_size) },
    { key: "sha256", header: "SHA-256", renderCell: row => <ArtifactDigest row={row}/> },
    { key: "status", header: "状态", renderCell: () => <span className="shared-status shared-status--neutral">已入库</span> },
    { key: "action", header: "操作", renderCell: row => <button type="button" className="library-detail" onClick={() => setModal({ detail: row })}>详情</button> },
  ];
  const currentPartition = activeNode?.path.map(segment => segment.value).join(" / ") ||
    (filters.scope_key ? labelForScope(filters) : libraryPartitions[filters.scope_mode ?? ""]?.[0]);
  const platformSelect = <FieldSelect label="平台" options={DEVICE_PLATFORMS} empty={library ? "全部平台" : "全部"} value={filters.platform}
    onChange={platform => apply({ platform })}/>;
  const purposeSelect = <FieldSelect label="用途" options={ARTIFACT_PURPOSES} empty={library ? "全部用途" : "全部"} value={purposeFilter}
    onChange={purpose => {
      if (picker && requirement?.purpose !== purpose) setShowMismatches(true);
      apply({ purpose });
    }}/>;
  const formatSelect = <FieldSelect label="交付格式" options={ARTIFACT_TYPES} empty="全部" value={filters.file_type}
    onChange={file_type => apply({ file_type })}/>;
  const modelSearch = <label className="shared-picker-field"><span>适配型号</span>
    <input key={filters.target_model ?? ""} name="target_model" type="search" placeholder="精确匹配型号" defaultValue={filters.target_model} maxLength={128}/>
  </label>;
  const searchButton = <button type="submit" className="ops-quiet-button">筛选</button>;
  const actions = <div className={`artifact-toolbar${library ? " library-actions" : ""}`}>
    {mobile && <button type="button" className="ops-quiet-button" onClick={() => setPartitionOpen(true)}
      aria-label="选择文件分区"><ListTree size={16} aria-hidden="true"/>{library ? "选择文件分区" : <AtomicText value={labelForScope(filters)} copyable={false}/>}</button>}
    {library && !mobile && <button type="button" className="ops-quiet-button" aria-expanded={treeVisible}
      onClick={() => setTreeVisible(open => !open)}><FolderTree size={15} aria-hidden="true"/>{treeVisible ? "收起分区树" : "展开分区树"}</button>}
    {mayUpload && <button type="button" className="artifact-primary" onClick={() => setModal({})}>
      <Upload size={16} aria-hidden="true"/>上传制品
    </button>}
  </div>;

  return <div className="artifact-catalog">
    {library ? renderHeader(actions) : actions}
    <div className="artifact-grid" data-tree-hidden={library && !treeVisible || undefined}>
      {(mobile || treeVisible) && <PartitionScope identity={identity} filters={filters} node={activeNode} choose={choosePartition}
        scopeGeneration={scopeGeneration} reportAccessFailure={reportAccessFailure}
        mobile={mobile} open={partitionOpen} setOpen={setPartitionOpen} library={library}/>}
      <section className="panel artifact-results" aria-label={picker ? "制品选择结果" : "下发制品清单"}>
        {library && <header className="library-results-heading"><h2>发布制品</h2><p>{currentPartition}</p></header>}
        <form className="artifact-search" onSubmit={event => {
          event.preventDefault();
          const data = new FormData(event.currentTarget);
          apply({ q: data.get("q").trim(), target_model: data.get("target_model").trim() });
        }}>
          <label className="shared-picker-field"><span>搜索制品</span>
            <input key={filters.q ?? ""} name="q" type="search" placeholder="搜索文件名或文件 ID" defaultValue={filters.q} maxLength={256}/>
          </label>
          {library ? <>{platformSelect}{purposeSelect}{searchButton}
            <details className="library-extra-filters" open={filters.file_type || filters.target_model ? true : undefined}>
              <summary>更多筛选</summary><div className="artifact-search">{formatSelect}{modelSearch}</div>
            </details>
          </> : <>{modelSearch}{searchButton}</>}
        </form>
        {!library && <div className="artifact-search">{formatSelect}{purposeSelect}{platformSelect}</div>}
        {picker && <label className="artifact-mismatch"><input type="checkbox" checked={showMismatches}
          onChange={event => {
            setShowMismatches(event.target.checked);
            if (event.target.checked) apply({ purpose: "" });
          }}/>显示不匹配并查看原因</label>}
        {message && <p className="shared-notice" role="status">{message}</p>}
        {unresolved ? <div id={helpID} role="status" className="shared-notice">
          链接未提供可核对的文件分区，请从组织树重新选择或清除分区。
          <button type="button" className="ops-quiet-button" onClick={() => choosePartition({})}>清除分区</button>
        </div> : <>
          {catalog.data && <p className="artifact-hint" role="status">
            当前授权筛选共 {catalog.total} 项{picker && ` · 本页可绑定 ${matching.length} 项`}
          </p>}
          <DataTable name="制品" rows={shown} columns={library ? libraryColumns : pickerColumns} idKey="file_id" selectedKey={value?.file_id}
            loading={catalog.loading} error={catalog.error} onRetry={catalog.retry}
            empty={picker ? "本页没有符合绑定条件的制品。" : "当前范围暂无制品。"}/>
          {catalog.data && <Pagination listKey="制品" page={catalog.page} pageSize={catalog.pageSize}
            total={catalog.total} onChange={catalog.changePage} numbered={library}/>}
        </>}
      </section>
    </div>
    {modal?.detail && <ArtifactDetails row={modal.detail} onClose={() => setModal(null)}
      onEdit={canEditArtifact(identity, modal.detail) ? () => setModal({ row: modal.detail }) : undefined}/>}
    {modal && !modal.detail && (modal.row ? canEditArtifact(identity, modal.row) : mayUpload) && <Overlay open onClose={() => setModal(null)} title={modal.row ? "编辑制品元数据" : "上传制品"}
      className={library ? "library-artifact-overlay library-artifact-modal" : undefined}
      subtitle={library ? modal.row?.file_name ?? "选择本机制品及可见分区，计算 SHA-256 后加入文件库。" : undefined}>
      <ArtifactWriteForm fileToEdit={modal.row} initialPartition={filters} lockedPurpose={requirement?.purpose}
        {...{ identity, scopeGeneration, reportAccessFailure, library }} onSaved={saved}
        onClose={() => { setModal(null); catalog.retry(); }}/>
    </Overlay>}
  </div>;
}

export function ArtifactPicker({ open, onPick, onClose, value, purpose, platform, targetModels, targetScope,
  canUpload, identity, scopeGeneration, reportAccessFailure, uploadOnly = false }) {
  return <Overlay open={open} onClose={onClose} title={uploadOnly ? "上传制品" : "从文件库选择"}
    className={uploadOnly ? "" : "artifact-picker-overlay"}>
    <ArtifactCatalog key={scopeGeneration} {...{ identity, scopeGeneration, reportAccessFailure, canUpload, value, uploadOnly }}
      onCloseUpload={onClose}
      requirement={{ purpose, platform, targetModels, targetScope }} onPick={file => {
        onPick(file);
        onClose();
      }}/>
  </Overlay>;
}
