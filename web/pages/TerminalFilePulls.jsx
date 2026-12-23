import { hasAction, hasGlobalAction } from "../shell/capabilities.mjs";
import React, { useRef, useState } from "react";
import { Check, Download, GitFork, Trash2, X } from "lucide-react";
import { AtomicText } from "../shared/AtomicText.jsx";
import { DataTable } from "../shared/DataTable.jsx";
import { Overlay } from "../shared/OverlayHost.jsx";
import { Pagination } from "../shared/Pagination.jsx";
import { RoundSelect } from "../shared/RoundSelect.jsx";
import { FileLibraryHeader } from "./FileLibraryHeader.jsx";
import { OrganizationSelectionDialog } from "./OrganizationSelectionDialog.jsx";
import "./terminal-file-pulls.css";

const phases = {
  sent: ["下发拉取指令", "info"], packing: ["终端打包校验 SHA-256", "info"],
  uploading: ["上传至服务端暂存", "info"], ready: ["已就绪", "success"],
  failed: ["拉取失败", "danger"], expired: ["已过期", "neutral"],
};
export const pullTimeline = ["sent", "packing", "uploading", "ready"];
export const pullStageLabel = stage => phases[stage]?.[0] ?? "状态待确认";
export const pullStageOptions = [{ value: "", label: "全部状态" }, ...Object.entries(phases).map(([value, [label]]) => ({ value, label }))];
const removableStages = new Set(["ready", "failed", "expired"]);

export function savePreviewFile(name, file) {
  const url = URL.createObjectURL(new Blob([file.bytes], { type: file.mime }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function PullStatus({ row }) {
  const [label, tone] = phases[row.stage] ?? ["状态待确认", "neutral"];
  return <div className="terminal-pull-pair">
    <span className={`shared-status shared-status--${tone}`}><span className="shared-status-dot" aria-hidden="true"/>{label}</span>
    {row.stage === "ready" && row.remaining && <small><code>{row.remaining}</code> 后清理</small>}
    {row.stage === "expired" && <small>留存已到期</small>}
  </div>;
}

export function PullTimeline({ row }) {
  const stage = pullTimeline.indexOf(row.stage);
  return <ol className="terminal-pull-timeline" aria-label="拉取阶段">
    {pullTimeline.map((key, index) => {
      const complete = row.stages ? Boolean(row.stages[key]) : stage >= 0 && index <= stage;
      return <li key={key} aria-current={stage === index ? "step" : undefined} data-complete={complete || undefined}>
        <span className="terminal-pull-step-marker" aria-hidden="true">
          {complete ? <Check size={13}/> : String(index + 1).padStart(2, "0")}
        </span>
        <span>{pullStageLabel(key)}{complete && <span className="shared-sr-only">（已发生）</span>}</span>
      </li>;
    })}
  </ol>;
}

function PullAudit({ row }) {
  return <>
    <p className="terminal-pull-audit-meta">{row.reason}<small>{row.actor} · 原型合成数据</small></p>
    <ul className="terminal-pull-audit">{row.audit.map(({ time, label }) => <li key={label}><code>{time}</code>{label}</li>)}</ul>
  </>;
}

export function PullDetail({ entry, onClose, onDownload, showPreviewAudit = false }) {
  const { row, mode } = entry;
  if (mode === "audit") {
    return <Overlay open onClose={onClose} title="拉取审计" subtitle={`${row.id} · ${row.deviceID}`} className="terminal-pull-overlay">
      <PullTimeline row={row}/>
      <PullAudit row={row}/>
      {showPreviewAudit && <footer className="terminal-pull-footer">
        <button type="button" className="terminal-pull-secondary" onClick={onClose}>关闭</button>
      </footer>}
    </Overlay>;
  }
  const hasManifest = row.files.length > 1 || showPreviewAudit && row.hasManifest;
  return <Overlay open onClose={onClose} title="在线预览" subtitle={`${row.name} · ${row.deviceID}`} className="terminal-pull-overlay">
    <section className="terminal-pull-digest terminal-pull-info">
      <strong>{row.digestLabel ?? "完整 SHA-256"}</strong>
      <AtomicText value={row.digest}/>
    </section>
    {hasManifest && <section><h3>文件清单</h3><ul className="terminal-pull-audit">
      {row.files.map(({ name, size }) => <li key={name}><span>{name}</span><code>{size}</code></li>)}
    </ul></section>}
    <section><h3>受限头部片段</h3><pre>{row.text}</pre></section>
    {showPreviewAudit && <details><summary>拉取审计</summary><PullAudit row={row}/></details>}
    <footer className="terminal-pull-footer">
      <button type="button" className="terminal-pull-secondary" onClick={onClose}>关闭</button>
      {onDownload && <button type="button" className="terminal-pull-primary" onClick={onDownload}>
        <Download size={15} aria-hidden="true"/>下载到本地
      </button>}
    </footer>
  </Overlay>;
}

export function ConfirmPullRemoval({ row, onCancel, onConfirm, pending = false, error }) {
  const cancel = useRef(null);
  return <Overlay open preventOutside title="删除拉取记录" onClose={onCancel} initialFocusRef={cancel} className="terminal-pull-delete-dialog">
    <p>{row.name} 的暂存文件与列表记录将被移除，审计记录继续保留。</p>
    {error && <p className="dd-file-error" role="alert">{error}</p>}
    <footer className="terminal-pull-footer">
      <button type="button" ref={cancel} className="terminal-pull-secondary" onClick={onCancel}>取消</button>
      <button type="button" className="terminal-pull-danger" disabled={pending} onClick={onConfirm}>确认删除</button>
    </footer>
  </Overlay>;
}

export function TerminalFilePulls({ session, previewRows = [], loadPreviewOrganizations, loadPreviewFile }) {
  const authorizedRows = hasGlobalAction(session.identity, "terminal_file.read") ? previewRows : [];
  const preview = authorizedRows.length > 0;
  const [query, setQuery] = useState("");
  const [stage, setStage] = useState("");
  const [organization, setOrganization] = useState(null);
  const [organizationPicker, setOrganizationPicker] = useState(false);
  const [detail, setDetail] = useState(null);
  const [pendingRemoval, setPendingRemoval] = useState(null);
  const [removed, setRemoved] = useState(() => new Set());
  const [notice, setNotice] = useState("");
  const [pagination, setPagination] = useState({ page: 1, pageSize: 10 });
  const { page, pageSize } = pagination;
  const keyword = query.trim().toLocaleLowerCase();
  const matches = authorizedRows.filter(row => !removed.has(row.id) && (!stage || row.stage === stage) &&
    (!organization || row.organizationNodeIDs.includes(organization.id)) &&
    (!keyword || [row.name, row.id, row.deviceID, row.deviceName].some(text => text.toLocaleLowerCase().includes(keyword))));

  function setFilter(setValue, value) {
    setValue(value);
    setPagination(current => ({ ...current, page: 1 }));
  }

  const canRead = row => row.stage === "ready" && !!row.digest;
  const canDownload = row => canRead(row) && typeof loadPreviewFile === "function";
  const canRemove = row => preview && hasAction(session.identity, "terminal_file.delete") && removableStages.has(row.stage);

  function download(row) {
    if (!canDownload(row) || !authorizedRows.includes(row) || removed.has(row.id)) return;
    const file = loadPreviewFile(row.id);
    if (file) savePreviewFile(row.name, file);
  }

  function confirmRemoval() {
    if (!pendingRemoval || !canRemove(pendingRemoval) || !authorizedRows.includes(pendingRemoval)) return;
    setRemoved(current => new Set(current).add(pendingRemoval.id));
    const lastPage = Math.max(1, Math.ceil((matches.length - 1) / pageSize));
    setPagination(current => ({ ...current, page: Math.min(current.page, lastPage) }));
    setNotice("已删除拉取记录");
    setPendingRemoval(null);
  }

  const columns = [
    { key: "name", header: "文件 / 压缩包名", renderCell: row => <div className="terminal-pull-pair">
      <strong title={row.name}>{row.name}</strong>
      <button type="button" className="terminal-pull-link" aria-label={`审计 ${row.id}`} title={row.id}
        onClick={() => setDetail({ row, mode: "audit" })}><code>{row.id}</code></button>
    </div> },
    { key: "source", header: "来源 / 组织", renderCell: row => <div className="terminal-pull-pair">
      <code title={row.deviceName}>{row.deviceID}</code><small title={row.organization}>{row.organization}</small>
    </div> },
    { key: "directory", header: "白名单目录", renderCell: row => <span title={row.path}>{row.directory}</span> },
    { key: "size", header: "大小 / SHA-256", renderCell: row => <div className="terminal-pull-pair">
      <span>{row.size}</span>{row.digest && <code className="terminal-pull-sha" title={row.digest}>{row.digest.slice(0, 10)}…</code>}
    </div> },
    { key: "reason", header: "原因 / 操作人", renderCell: row => <div className="terminal-pull-pair">
      <span title={row.reason}>{row.reason}</span><small>{row.actor}</small>
    </div> },
    { key: "stage", header: "状态 / 留存", renderCell: row => <PullStatus row={row}/> },
    { key: "action", header: "操作", renderCell: row => <div className="terminal-pull-row-actions">
      {canRead(row) && <button type="button" className="terminal-pull-link" title="在线预览"
        onClick={() => setDetail({ row, mode: "preview" })}>预览</button>}
      {canDownload(row) && <button type="button" className="terminal-pull-link" title="下载到本地" onClick={() => download(row)}>下载</button>}
      {canRemove(row) && <button type="button" className="terminal-pull-link terminal-pull-remove"
        aria-label={`删除拉取记录 ${row.id}`} title="删除拉取记录" onClick={() => setPendingRemoval(row)}>
        <Trash2 size={14} aria-hidden="true"/>
      </button>}
    </div> },
  ];

  return <div className="file-library-page terminal-file-pulls">
    <FileLibraryHeader tab="pulls" session={session}/>
    <section className="panel terminal-pull-card" aria-labelledby="terminal-pull-title">
      <header>
        <h2 id="terminal-pull-title">终端拉取文件</h2>
        <div className="terminal-pull-tags"><span>Phase 2 · C-4</span><span>按目录策略留存</span>
          {preview && <span>原型合成数据</span>}</div>
      </header>
      <div className="terminal-pull-filters" role="search" aria-label="筛选拉取记录">
        <input type="search" aria-label="搜索设备或拉取记录" placeholder="搜索设备名称、编号或文件名"
          maxLength={100} disabled={!preview} value={query} onChange={event => setFilter(setQuery, event.target.value)}/>
        <button type="button" disabled={!preview || !loadPreviewOrganizations} onClick={() => setOrganizationPicker(true)}>
          <GitFork size={15} aria-hidden="true"/>设备组织
        </button>
        <RoundSelect label="拉取状态" value={stage} disabled={!preview} options={pullStageOptions}
          className="terminal-pull-status-filter" onChange={value => setFilter(setStage, value)}/>
        {organization && <button type="button" onClick={() => setFilter(setOrganization, null)}><X size={15} aria-hidden="true"/>清除组织筛选</button>}
      </div>
      {organization && <p className="terminal-pull-organization">{organization.path.map(pair => pair.value).join(" / ")}</p>}
      {notice && <p role="status" className="terminal-pull-notice">{notice}</p>}
      <DataTable name="终端拉取文件" rows={matches.slice((page - 1) * pageSize, page * pageSize)} columns={columns} showEmptyTable
        empty={preview ? "暂无符合条件的拉取记录。" : "拉取记录查询随 Phase 2 开放。"}/>
      {matches.length > 0 && <Pagination numbered listKey="终端拉取文件" {...pagination} total={matches.length} onChange={setPagination}/>}
    </section>
    {preview && organizationPicker && <OrganizationSelectionDialog title="筛选来源设备组织" target={organization}
      common={{ loadNodes: loadPreviewOrganizations, scopeGeneration: session.version }} close={() => setOrganizationPicker(false)}
      confirm={value => { setFilter(setOrganization, value); setOrganizationPicker(false); }}/>}
    {preview && detail && <PullDetail entry={detail} onClose={() => setDetail(null)}
      onDownload={canDownload(detail.row) ? () => download(detail.row) : undefined}/>}
    {preview && pendingRemoval && <ConfirmPullRemoval row={pendingRemoval}
      onCancel={() => setPendingRemoval(null)} onConfirm={confirmRemoval}/>}
  </div>;
}
