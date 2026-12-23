import { hasAction, hasGlobalAction } from "../../shell/capabilities.mjs";
import React, { useCallback, useEffect, useRef, useState } from "react";
import { Download, Send, Shield, Trash2 } from "lucide-react";
import { DataTable } from "../../shared/DataTable.jsx";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { normalizeDevicePlatform } from "../../shared/organization-client.mjs";
import { usePagedCollection } from "../../shared/usePagedCollection.mjs";
import { consoleHref } from "../../shell/route.mjs";
import { readDeviceTerminalPolicies } from "../../terminal-policy-client.mjs";
import { PolicyTable } from "../terminal-policy/policy-workspace.jsx";
import { ConfirmPullRemoval, PullDetail, PullStatus, savePreviewFile } from "../TerminalFilePulls.jsx";
import { LiveDeviceTerminalFiles } from "./LiveDeviceTerminalFiles.jsx";
import { buildPreviewPull, matchesPreviewName, MB, previewFiles, previewSize } from "./terminal-file-preview.mjs";
import "./device-terminal-files.css";

const firstPage = { page: 1, pageSize: 10 };
const removableStages = new Set(["ready", "failed", "expired"]);
const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
const auditTime = () => new Date().toLocaleTimeString("zh-CN", { hour12: false });
const limitLabel = rule => `${rule.maxMB} MB`;

function retentionClock(expiresAt, now) {
  const seconds = Math.ceil(Math.max(0, expiresAt - now) / 1000);
  return [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
    .map(value => String(value).padStart(2, "0")).join(":");
}

function recordView(row, now) {
  if (!row.expiresAt || row.stage !== "ready") return row;
  if (row.expiresAt > now) return { ...row, remaining: retentionClock(row.expiresAt, now) };
  return {
    ...row, stage: "expired", remaining: "", payload: null, parts: null,
    audit: [...row.audit, { time: new Date(row.expiresAt).toLocaleTimeString("zh-CN", { hour12: false }), label: "暂存已到期，合成文件已自动清理" }],
  };
}

function initialRecords(previewRows, deviceID, startedAt) {
  return previewRows.filter(row => row.deviceID === deviceID).map(row => {
    const seconds = row.remaining?.split(":").reduce((elapsed, part) => elapsed * 60 + Number(part), 0);
    return {
      ...row,
      hasManifest: row.name.endsWith(".zip") || row.name.endsWith(".dmp"),
      expiresAt: seconds && startedAt + seconds * 1000,
    };
  });
}

function viewSlice(rows, { page, pageSize }) {
  return rows.slice((page - 1) * pageSize, page * pageSize);
}

function PullConfirmation({ rule, device, files, total, onClose, onStart }) {
  const reasonRef = useRef(null);
  const [zip, setZip] = useState(files.length > 1);
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");

  function submit(event) {
    event.preventDefault();
    if (!reason.trim()) {
      setError("请填写拉取原因。");
      reasonRef.current?.focus();
      return;
    }
    if (!onStart(zip, reason.trim())) setError("当前目标、目录策略或文件大小已变化，请重新选择。");
  }

  return <Overlay open title="发起拉取" subtitle="确认目标、白名单路径与审计原因。" className="dd-file-dialog"
    onClose={onClose} initialFocusRef={reasonRef}>
    <form onSubmit={submit}>
      <div className="dd-file-summary">
        <strong>{device.id} · {device.name || device.id}</strong>
        <span>{rule.name} · {previewSize(total)} / {limitLabel(rule)}</span>
        <code>{rule.path}</code>
      </div>
      <ul className="terminal-pull-audit dd-file-confirm-list">
        {files.map(file => <li key={file.name}><span>{file.name}</span><code>{previewSize(file.size)}</code></li>)}
      </ul>
      <label className="dd-file-check"><input type="checkbox" checked={zip} onChange={event => setZip(event.target.checked)}/>自动打包为 ZIP</label>
      <label className="dd-file-cause">
        <span>拉取原因（留审计）</span>
        <textarea ref={reasonRef} rows={3} maxLength={240} required value={reason} aria-invalid={Boolean(error)}
          placeholder="例如：复核服务异常退出日志" onChange={event => { setReason(event.target.value); setError(""); }}/>
      </label>
      {error && <p role="alert" className="dd-file-error">{error}</p>}
      <footer className="terminal-pull-footer">
        <button type="button" className="terminal-pull-secondary" onClick={onClose}>取消</button>
        <button type="submit" className="terminal-pull-primary"><Send size={15} aria-hidden="true"/>确认拉取</button>
      </footer>
    </form>
  </Overlay>;
}

function FileGroupDownload({ row, onClose }) {
  return <Overlay open title="下载到本地" subtitle="逐项下载未打包的文件。" className="dd-file-dialog" onClose={onClose}>
    <ul className="terminal-pull-audit dd-file-confirm-list">
      {row.parts.map(part => <li key={part.name}><span>{part.name}</span>
        <button type="button" className="dd-file-button" onClick={() => savePreviewFile(part.name, part)}>
          <Download size={14} aria-hidden="true"/>下载
        </button>
      </li>)}
    </ul>
    <footer className="terminal-pull-footer">
      <button type="button" className="terminal-pull-secondary" onClick={onClose}>关闭</button>
    </footer>
  </Overlay>;
}

const projectionColumns = [
  { key: "name", header: "规则名称" },
  { key: "extensions", header: "允许扩展名", renderCell: row => row.extensions.join("、") },
  { key: "maxMB", header: "单次上限", renderCell: row => limitLabel(row) },
  { key: "retentionHours", header: "留存时长", renderCell: row => row.retentionHours + " 小时" },
];

function DeviceApplicablePolicies({ deviceID, session, reportAccessFailure }) {
  const source = useCallback(({ page, pageSize, targetId }, signal) =>
    readDeviceTerminalPolicies(targetId, { page, pageSize }, signal), []);
  const collection = usePagedCollection({ source, targetId: deviceID, scopeGeneration: session.version });
  useEffect(() => {
    if ([401, 403].includes(collection.error?.status) && collection.error.code !== "CROSS_ORIGIN") {
      reportAccessFailure?.(collection.error.status);
    }
  }, [collection.error, reportAccessFailure]);
  return <div className="dd-file-policies">
    <PolicyTable collection={collection} name="适用的拉取白名单策略" columns={projectionColumns}
      empty="此设备当前没有适用的启用策略。" compact/>
  </div>;
}

export function DeviceTerminalFiles(props) {
  return props.session.modules?.terminalFilePull && !props.preview ? <LiveDeviceTerminalFiles {...props}/> :
    <PreviewDeviceTerminalFiles {...props}/>;
}

function PreviewDeviceTerminalFiles({ device, session, canWrite, preview, reportAccessFailure }) {
  const sampleDevice = preview?.devices?.find(item => item.id === device.id);
  const global = hasGlobalAction(session.identity, "terminal_file.read");
  const isDemo = global && Boolean(preview);
  const platform = normalizeDevicePlatform(device.platform);
  const initialRows = isDemo ? preview.rows ?? [] : [];
  const isSample = preview?.devices ? Boolean(sampleDevice) : initialRows.some(row => row.deviceID === device.id);
  const orgIDs = [sampleDevice?.nodeId, ...(sampleDevice?.ancestorIds ?? []),
    ...initialRows.filter(row => row.deviceID === device.id).flatMap(row => row.organizationNodeIDs ?? [])];
  const rules = isDemo && isSample ? (preview.rules ?? []).filter(rule => rule.enabled &&
    normalizeDevicePlatform(rule.platform) === platform && (!rule.nodeId || orgIDs.includes(rule.nodeId))) : [];
  const canStart = canWrite && device.status !== "offline" && rules.length > 0;

  const [dir, setDir] = useState("");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(() => new Set());
  const [sourcePage, setSourcePage] = useState(firstPage);
  const [recordPage, setRecordPage] = useState(firstPage);
  const [created, setCreated] = useState([]);
  const [removed, setRemoved] = useState(() => new Set());
  const [action, setAction] = useState(null);
  const [notice, setNotice] = useState("");
  const [startedAt] = useState(Date.now);
  const [now, setNow] = useState(startedAt);
  const serial = useRef(1051);
  const mounted = useRef(false);

  const rule = rules.find(item => item.id === dir) ?? rules.find(item => item.fixture === "agent") ?? rules[0];
  const files = previewFiles(device, rule);
  const visibleFiles = files.filter(file => matchesPreviewName(file.name, query));
  const chosen = files.filter(file => selected.has(file.name));
  const total = chosen.reduce((sum, file) => sum + file.size, 0);
  const overLimit = Boolean(rule && total > rule.maxMB * MB);
  const records = isDemo ? [...created, ...initialRecords(initialRows, device.id, startedAt)]
    .filter(row => !removed.has(row.id)).map(row => recordView(row, now)) : [];
  const ticking = records.some(row => row.stage === "ready" && row.expiresAt);
  const active = records.find(row => row.id === action?.id);

  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  useEffect(() => {
    if (!ticking) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [ticking]);

  useEffect(() => {
    if (!created.some(row => row.stage === "ready" && row.expiresAt <= now)) return;
    setCreated(current => current.map(row => row.expiresAt <= now ? recordView(row, now) : row));
  }, [created, now]);

  function chooseDirectory(id) {
    if (id === rule?.id) return;
    setDir(id);
    setQuery("");
    setSelected(new Set());
    setSourcePage(current => ({ ...current, page: 1 }));
  }

  function selectFile(name, checked) {
    setSelected(current => {
      const next = new Set(current);
      if (checked) next.add(name);
      else next.delete(name);
      return next;
    });
  }

  function advance(id, stage, label, update = {}) {
    const time = auditTime();
    setCreated(current => current.map(row => row.id === id ?
      { ...row, ...update, stage, audit: [...row.audit, { time, label }] } : row));
  }

  async function simulatePull(id, selectedFiles, zip, hours) {
    await delay(500);
    if (!mounted.current) return;
    advance(id, "packing", "已生成本地合成文件，开始校验 SHA-256");
    let result;
    try {
      result = await buildPreviewPull(selectedFiles, zip);
    } catch {
      if (mounted.current) advance(id, "failed", "浏览器无法完成本地 SHA-256 校验");
      return;
    }
    await delay(470);
    if (!mounted.current) return;
    advance(id, "uploading", "演示上传至暂存阶段");
    await delay(480);
    if (!mounted.current) return;
    setNow(Date.now());
    advance(id, "ready", "合成文件已校验并归档", { ...result, expiresAt: Date.now() + hours * 3600000 });
  }

  function start(zip, reason) {
    if (!canStart || !rule || !chosen.length || overLimit || !reason || action?.rule !== rule) return false;
    const id = `PULL-${serial.current++}`;
    const name = zip ? `${device.id}-${id}.zip` : chosen.length === 1 ? chosen[0].name : `${chosen[0].name} 等 ${chosen.length} 个`;
    const actor = "本机演示";
    const item = {
      id, name, deviceID: device.id, path: rule.path, directory: rule.name, size: previewSize(total), reason, actor, stage: "sent",
      audit: [{ time: auditTime(), label: "已登记拉取原因，等待本地演示处理" }],
    };
    setCreated(current => [item, ...current]);
    setSelected(new Set());
    setRecordPage(current => ({ ...current, page: 1 }));
    setNotice("已创建合成拉取任务。");
    setAction(null);
    void simulatePull(id, chosen, zip, rule.retentionHours);
    return true;
  }

  const canRead = row => row.stage === "ready" && Boolean(row.digest);
  const canDownload = row => canRead(row) && Boolean(row.payload || row.parts ||
    !created.some(item => item.id === row.id) && typeof preview?.loadFile === "function");
  const canRemove = row => hasAction(session.identity, "terminal_file.delete") && removableStages.has(row.stage);
  const close = () => setAction(null);

  function download(row) {
    if (!canDownload(row)) return;
    if (row.parts) {
      setAction({ mode: "download", id: row.id });
      return;
    }
    const file = row.payload ?? preview.loadFile?.(row.id);
    if (file) savePreviewFile(row.name, file);
  }

  function remove(row) {
    if (!canRemove(row)) return;
    setCreated(current => current.filter(item => item.id !== row.id));
    setRemoved(current => new Set(current).add(row.id));
    setRecordPage(current => ({ ...current, page: Math.min(current.page, Math.max(1, Math.ceil((records.length - 1) / current.pageSize))) }));
    setNotice("已删除拉取记录。");
    close();
  }

  const fileColumns = [
    { key: "selected", header: "选择", renderCell: file => <input type="checkbox" aria-label={`选择 ${file.name}`}
      disabled={!canStart} checked={selected.has(file.name)} onChange={event => selectFile(file.name, event.target.checked)}/> },
    { key: "name", header: "文件名", renderCell: file => <span title={file.name}>{file.name}</span> },
    { key: "size", header: "大小", renderCell: file => previewSize(file.size) },
    { key: "changed", header: "修改时间", renderCell: file => <code>{file.changed}</code> },
  ];
  const recordColumns = [
    { key: "name", header: "文件 / 压缩包名", renderCell: row => <div className="terminal-pull-pair">
      <strong title={row.name}>{row.name}</strong>
      <button type="button" className="terminal-pull-link" aria-label={`审计 ${row.id}`} title={row.id}
        onClick={() => setAction({ mode: "audit", id: row.id })}><code>{row.id}</code></button>
    </div> },
    { key: "directory", header: "白名单目录", renderCell: row => <span title={row.path}>{row.directory}</span> },
    { key: "size", header: "大小 / SHA-256", renderCell: row => <div className="terminal-pull-pair">
      <span>{row.size}</span>{row.digest && row.stage === "ready" && <code className="terminal-pull-sha" title={row.digest}>{row.digest.slice(0, 10)}…</code>}
    </div> },
    { key: "reason", header: "原因 / 操作人", renderCell: row => <div className="terminal-pull-pair">
      <span title={row.reason}>{row.reason}</span><small>{row.actor}</small>
    </div> },
    { key: "stage", header: "状态 / 留存", renderCell: row => <PullStatus row={row}/> },
    { key: "action", header: "操作", renderCell: row => <div className="terminal-pull-row-actions">
      {canRead(row) && <button type="button" className="terminal-pull-link" title="在线预览"
        onClick={() => setAction({ mode: "preview", id: row.id })}>预览</button>}
      {canDownload(row) && <button type="button" className="terminal-pull-link" title="下载到本地" onClick={() => download(row)}>下载</button>}
      {canRemove(row) && <button type="button" className="terminal-pull-link terminal-pull-remove"
        aria-label={`删除拉取记录 ${row.id}`} title="删除拉取记录" onClick={() => setAction({ mode: "remove", id: row.id })}>
        <Trash2 size={14} aria-hidden="true"/>
      </button>}
    </div> },
  ];

  return <div className="dd-file-pane">
    <div className="dd-file-notice terminal-pull-info"><Shield size={17} aria-hidden="true"/>
      <p>仅允许拉取白名单目录中的只读文件，每次拉取均写入审计。
        {rule ? <>当前目录单次上限 <strong>{limitLabel(rule)}</strong>，暂存 <strong>{rule.retentionHours} 小时</strong>后清理。</> :
          isDemo ? "此设备当前没有适用的启用目录。" : "终端文件拉取随 Phase 2 开放。"}
      </p>
    </div>
    <section className="panel terminal-pull-card dd-file-source" aria-labelledby="dd-file-allowlist">
      <header>
        <h2 id="dd-file-allowlist">白名单文件</h2>
        <div className="terminal-pull-tags"><span title="端侧受控文件采集扩展">Phase 2 · C-4</span>{isDemo && <span>原型合成数据</span>}</div>
      </header>
      {rule ? <>
        <div className="dd-file-dirs" role="group" aria-label="白名单目录">
          {rules.map(item => <button type="button" key={item.id} className="dd-file-button" aria-pressed={item.id === rule.id}
            onClick={() => chooseDirectory(item.id)}>{item.name}</button>)}
        </div>
        <div className="dd-file-tools">
          <code>{rule.path}</code>
          <input type="search" aria-label="筛选白名单文件" placeholder="关键词或 *.log" maxLength={100} value={query} onChange={event => {
            setQuery(event.target.value);
            setSourcePage(current => ({ ...current, page: 1 }));
          }}/>
        </div>
        <p className="dd-file-muted">允许扩展名 · {rule.extensions.join("、")}</p>
        <div className="dd-file-entries">
          <DataTable name="白名单文件" idKey="name" columns={fileColumns} rows={viewSlice(visibleFiles, sourcePage)}
            showEmptyTable empty="暂无匹配文件。"/>
        </div>
        <Pagination numbered listKey="白名单文件" {...sourcePage} total={visibleFiles.length} onChange={setSourcePage}/>
        <div className="dd-file-select-summary">
          <span className={overLimit ? "dd-file-error" : "dd-file-muted"}>已选 {chosen.length} 项 · {previewSize(total)}
            {overLimit && ` · 超出 ${limitLabel(rule)} 上限`}</span>
          <button type="button" className="dd-file-button dd-file-button-primary" disabled={!canStart || !chosen.length || overLimit}
            onClick={() => setAction({ mode: "start", rule })}><Download size={15} aria-hidden="true"/>发起拉取</button>
        </div>
        {!canStart && <p className="dd-file-muted">{!canWrite ? "只读查看者可查看目录与已归档文件。" : "设备离线，恢复连接后可发起拉取。"}</p>}
      </> : !isDemo && session.modules?.terminalPolicy ? <>
        <DeviceApplicablePolicies deviceID={device.id} {...{ session, reportAccessFailure }}/>
        {hasAction(session.identity, "terminal_policy.read") && <a href={consoleHref("terminal-policy", "pull")}>终端策略与白名单</a>}
      </> : <p className="shared-notice" role="status">
        {isDemo ? "设备所在组织和平台暂无启用的拉取白名单目录。" : "设备适用策略服务尚未启用。"}
      </p>}
    </section>
    <section className="panel terminal-pull-card dd-file-records" aria-labelledby="dd-file-records">
      <header><h2 id="dd-file-records">本机拉取记录</h2>
        {!isDemo && <a href={consoleHref("files", "pulls")}>终端拉取文件</a>}
      </header>
      {notice && <p className="terminal-pull-notice" role="status">{notice}</p>}
      <DataTable name="本机拉取记录" columns={recordColumns} rows={viewSlice(records, recordPage)} showEmptyTable
        empty={isDemo ? "暂无符合条件的拉取记录。" : "拉取记录查询随 Phase 2 开放。"} />
      {isDemo && <Pagination numbered listKey="本机拉取记录" {...recordPage} total={records.length} onChange={setRecordPage}/>}
    </section>
    {action?.mode === "start" && rule && <PullConfirmation {...{ rule, device, files: chosen, total, onClose: close, onStart: start }}/>}
    {active && (action.mode === "audit" || action.mode === "preview" && canRead(active)) && <PullDetail
      entry={{ mode: action.mode, row: active }} onClose={close} showPreviewAudit
      onDownload={canDownload(active) ? () => download(active) : undefined}/>}
    {active && action.mode === "download" && canRead(active) && active.parts && <FileGroupDownload row={active} onClose={close}/>}
    {active && action.mode === "remove" && canRemove(active) && <ConfirmPullRemoval row={active} onCancel={close} onConfirm={() => remove(active)}/>}
  </div>;
}
