import { hasAction } from "../shell/capabilities.mjs";
import React, { useEffect, useState } from "react";
import { Download, GitFork, Trash2, X } from "lucide-react";
import { AtomicText } from "../shared/AtomicText.jsx";
import { DataTable } from "../shared/DataTable.jsx";
import { Overlay, useOverlayActive } from "../shared/OverlayHost.jsx";
import { Pagination } from "../shared/Pagination.jsx";
import { RoundSelect } from "../shared/RoundSelect.jsx";
import { loadOrganizationNodes } from "../shared/organization-client.mjs";
import { useDebouncedValue } from "../shared/useDebouncedValue.mjs";
import { consoleHref } from "../shell/route.mjs";
import {
  canPullAccessFailure, readTerminalFilePreview, readTerminalFilePull, readTerminalFilePullAudit,
  readTerminalFilePulls, removeTerminalFilePull, terminalFileDownloadURL, terminalFileError,
} from "../terminal-file-client.mjs";
import {
  createsNewRecordEpoch, nextTerminalFileExpiry, terminalFileRecordCache, terminalFileRemaining, terminalFileScopeKey,
} from "../terminal-file-polling.mjs";
import { useTerminalFileAction, useTerminalFileClock, useTerminalFileQuery, useTerminalFileVisibility } from "../useTerminalFileQuery.mjs";
import { FileLibraryHeader } from "./FileLibraryHeader.jsx";
import { OrganizationSelectionDialog } from "./OrganizationSelectionDialog.jsx";
import { ConfirmPullRemoval, PullStatus, PullTimeline, pullStageLabel, pullStageOptions } from "./TerminalFilePulls.jsx";
import { previewSize } from "./devices/terminal-file-preview.mjs";
import "./terminal-file-pulls.css";

const firstPage = { page: 1, pageSize: 10 };
const timestamp = time => time ? new Date(time).toLocaleString("zh-CN", { hour12: false }) : "—";
const auditActions = {
  pull_requested: "登记拉取作业", dispatch_reserved: "等待发送", dispatched: "已下发至设备",
  dispatch_blocked: "已阻止下发", delivery_uncertain: "下发结果待确认",
  packing: "终端开始打包", upload_prepared: "确认上传清单", upload_claimed: "服务端认领上传",
  ready: "暂存文件已校验", failed: "拉取失败", expired: "作业已到期",
  upload_acknowledged: "设备确认上传", deleted: "移出活动列表", cleanup_complete: "暂存对象已清理",
  read_authorized: "授权读取", read_complete: "文件读取完成", read_cancelled: "文件读取中断",
  read_unavailable: "暂存文件不可读", cleanup_retry: "重试清理",
};

function retentionClock(ms) {
  const seconds = Math.ceil(ms / 1000);
  return [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
    .map(part => String(part).padStart(2, "0")).join(":");
}

function DownloadLink({ row, allowed, children, primary = false }) {
  return <a className={`terminal-pull-link${primary ? " terminal-pull-primary" : ""}`} href={terminalFileDownloadURL(row.id)} download
    onClick={event => { if (!allowed()) event.preventDefault(); }}>{children}</a>;
}

function LivePreview({ row, signalKey, onError, onClose, allowDownload }) {
  const response = useTerminalFileQuery(signalKey, { read: signal => readTerminalFilePreview(row.id, signal),
    active: () => false, blocked: false, onError });
  const preview = response.data;
  const valid = !preview || !row.digest || preview.digest === row.digest;
  return <Overlay open title="在线预览" subtitle={`${row.name} · ${row.deviceID}`} className="terminal-pull-overlay" onClose={onClose}>
    {response.loading && <p role="status">正在读取受限头部片段…</p>}
    {response.error && <p role="alert">{response.error.message}</p>}
    {!valid && <p role="alert">文件摘要已变化，请重新读取记录。</p>}
    {valid && preview && <>
      <section className="terminal-pull-digest terminal-pull-info">
        <strong>完整 SHA-256</strong><AtomicText value={preview.digest}/>
      </section>
      {preview.kind === "zip" && <section><h3>文件清单</h3><ul className="terminal-pull-audit">
        {preview.files.map(({ name, bytes }) => <li key={name}><span>{name}</span><code>{previewSize(bytes)}</code></li>)}
      </ul></section>}
      <section><h3>受限头部片段</h3><pre>{preview.text}</pre>
        {preview.truncated && <p className="dd-file-muted">已截断其余内容。</p>}
      </section>
    </>}
    <footer className="terminal-pull-footer">
      <button type="button" className="terminal-pull-secondary" onClick={onClose}>关闭</button>
      {valid && preview && allowDownload() && <DownloadLink {...{ row }} allowed={allowDownload} primary>
        <Download size={15} aria-hidden="true"/>下载到本地
      </DownloadLink>}
    </footer>
  </Overlay>;
}

function LiveAudit({ id, signalKey, onError, onClose }) {
  const [pagination, setPagination] = useState(firstPage);
  const detail = useTerminalFileQuery(signalKey, {
    read: signal => readTerminalFilePull(id, signal).catch(error => {
      if (error.status !== 404) throw error;
      return null;
    }).then(row => ({ row })), active: () => false, blocked: false,
    onError: error => { if (canPullAccessFailure(error)) onError(error); },
  });
  const audit = useTerminalFileQuery(signalKey + ":" + JSON.stringify(pagination), {
    read: signal => readTerminalFilePullAudit(id, pagination, signal),
    active: () => false, blocked: false, onError: error => { if (canPullAccessFailure(error)) onError(error); },
  });
  const row = detail.data?.row;
  const events = audit.data?.items;
  const recoveredHistory = { stage: "", stages: Object.fromEntries((events ?? [])
    .filter(event => event.after).map(event => [event.after, event.time])) };
  return <Overlay open title="拉取审计" subtitle={id} className="terminal-pull-overlay" onClose={onClose}>
    {audit.loading && <p role="status">正在读取拉取审计…</p>}
    {audit.error && <p role="alert">{audit.error.message}</p>}
    {events && <>
      <PullTimeline row={row ?? recoveredHistory}/>
      {row && <p className="terminal-pull-audit-meta">{row.reason}<small>{row.actor}</small>
        {row.dispatchedAt && <small>已下发 · {timestamp(row.dispatchedAt)}</small>}
        {row.errorCode && <small>{terminalFileError(row.errorCode, "作业未完成。")}</small>}
      </p>}
      {events.length > 0 ? <ul className="terminal-pull-audit">
        {events.map(event => <li key={event.id}><code>{timestamp(event.time)}</code>
          <span>{auditActions[event.action] ?? (event.after ? pullStageLabel(event.after) : "审计事件")}
            {event.actor && <small> · {event.actor}</small>}
            {event.reason && <small> · {event.reason}</small>}</span>
        </li>)}
      </ul> : <p role="status">暂无审计事件。</p>}
      {audit.data.total > pagination.pageSize && <Pagination listKey="拉取审计" {...pagination}
        total={audit.data.total} onChange={setPagination}/>}
    </>}
    <footer className="terminal-pull-footer"><button type="button" className="terminal-pull-secondary" onClick={onClose}>关闭</button></footer>
  </Overlay>;
}

export function LiveTerminalFileRecords({ session, deviceID, params = {}, changeURL, blocked: elsewhere = false, reportAccessFailure }) {
  const compact = Boolean(deviceID);
  const scope = terminalFileScopeKey(session);
  const [query, setQuery] = useState(params.q ?? "");
  const [organization, setOrganization] = useState(null);
  const [pagination, setPagination] = useState(firstPage);
  const [organizationPicker, setOrganizationPicker] = useState(false);
  const [action, setAction] = useState(null);
  const [notice, setNotice] = useState("");
  const [removedID, setRemovedID] = useState(null);
  const [removing, setRemoving] = useState(false);
  const [removeError, setRemoveError] = useState("");
  const openOverlay = useOverlayActive();
  const filter = { deviceID: deviceID ?? params.device_id, orgNodeID: params.org_node_id,
    q: useDebouncedValue(query, 300), stage: params.stage, ...pagination };
  const queryKey = JSON.stringify([scope, filter]);
  const target = action ?? (params.id ? { id: params.id, mode: "audit" } : null);
  const dialogKey = target && JSON.stringify([queryKey, target]);

  function onAuthorityError(error) {
    if (canPullAccessFailure(error)) {
      terminalFileRecordCache.clear(scope);
      reportAccessFailure?.(error.status);
    }
  }

  const result = useTerminalFileQuery(queryKey, {
    read: async signal => {
      const value = await readTerminalFilePulls(filter, signal);
      if (signal.aborted) return value;
      return { ...value, items: terminalFileRecordCache.reconcile(scope, value.items) };
    },
    active: data => data.hasActive,
    expiry: nextTerminalFileExpiry,
    blocked: Boolean(target || elsewhere || openOverlay || organizationPicker),
    onError: error => {
      if (createsNewRecordEpoch(error)) {
        terminalFileRecordCache.clear(scope);
        setAction(null);
      }
      onAuthorityError(error);
    },
    onClear: () => {
      terminalFileRecordCache.clear(scope);
      setAction(null);
      setRemoving(false);
      setOrganizationPicker(false);
    },
  });
  useEffect(() => terminalFileRecordCache.listen(changed => {
    if (changed === scope) result.refresh();
  }), [scope, result.refresh]);
  const actionRequest = useTerminalFileAction(dialogKey, onAuthorityError);
  const visible = useTerminalFileVisibility(() => setAction(null));
  const now = useTerminalFileClock(visible);
  const rows = result.data?.items.filter(row => row.id !== removedID) ?? [];
  const selected = rows.find(row => row.id === target?.id);
  const canReadContent = hasAction(session.identity, "terminal_file.content.read");
  const canDelete = hasAction(session.identity, "terminal_file.delete");
  const allowed = (row, operation) => visible && canReadContent && row[operation] && row.stage === "ready" &&
    terminalFileRemaining(row.expiresAt, result.data) > 0;
  const expiredWhileOpen = target?.mode === "preview" && selected && terminalFileRemaining(selected.expiresAt, result.data, now) === 0;

  useEffect(() => {
    if (!expiredWhileOpen) return;
    setAction(null);
    setNotice("暂存文件已过期，正在核对状态。");
    result.refresh();
  }, [expiredWhileOpen, result.refresh]);

  function setFilters(fields) {
    setPagination(current => ({ ...current, page: 1 }));
    const search = query.trim();
    const next = { ...params, q: new TextEncoder().encode(search).length <= 256 ? search : "", ...fields };
    changeURL?.(consoleHref("files", "pulls", Object.fromEntries(Object.entries(next).filter(([, value]) => value))));
  }

  function close() {
    actionRequest.abort();
    setAction(null);
    setRemoveError("");
    setRemoving(false);
    if (params.id) {
      const { id, ...rest } = params;
      changeURL?.(consoleHref("files", "pulls", rest), true);
    }
  }

  function choosePage(next) {
    close();
    setPagination(next);
  }

  function remove() {
    if (removing || !selected?.deleteAllowed || !canDelete || !["ready", "failed", "expired"].includes(selected.stage)) return;
    setRemoving(true);
    setRemoveError("");
    void actionRequest.run(signal => removeTerminalFilePull(selected.id, signal), id => {
      setRemovedID(id);
      setNotice("已移除拉取记录，暂存文件等待清理。");
      const lastPage = Math.max(1, Math.ceil(((result.data?.total ?? 1) - 1) / pagination.pageSize));
      setPagination(current => ({ ...current, page: Math.min(current.page, lastPage) }));
      close();
      terminalFileRecordCache.invalidate(scope, id);
    }, error => {
      setRemoving(false);
      if (createsNewRecordEpoch(error) || error.status === 409) {
        close();
        setNotice(error.message);
        terminalFileRecordCache.invalidate(scope, selected.id);
      } else {
        setRemoveError(error.message);
      }
    });
  }

  function checkReadError(error) {
    onAuthorityError(error);
    if (createsNewRecordEpoch(error) || error.status === 409) {
      close();
      setNotice(error.message);
      terminalFileRecordCache.invalidate(scope, target.id);
    }
  }

  const columns = [
    { key: "name", header: "文件 / 压缩包名", renderCell: row => <div className="terminal-pull-pair">
      <strong title={row.name}>{row.name}</strong>
      <button type="button" className="terminal-pull-link" aria-label={`审计 ${row.id}`} title={row.id}
        onClick={() => setAction({ id: row.id, mode: "audit" })}><code>{row.id}</code></button>
    </div> },
    ...(!compact ? [{ key: "source", header: "来源 / 组织", renderCell: row => <div className="terminal-pull-pair">
      <code title={row.deviceName}>{row.deviceID}</code><small title={row.organization}>{row.organization}</small>
    </div> }] : []),
    { key: "directory", header: "白名单规则", renderCell: row => <span title={row.directory}>{row.directory}</span> },
    { key: "size", header: "大小 / SHA-256", renderCell: row => <div className="terminal-pull-pair">
      <span>{row.bytes === null ? "—" : previewSize(row.bytes)}</span>
      {row.digest && <code className="terminal-pull-sha" title={row.digest}>{row.digest.slice(0, 10)}…</code>}
    </div> },
    { key: "reason", header: "原因 / 操作人", renderCell: row => <div className="terminal-pull-pair">
      <span title={row.reason}>{row.reason || "—"}</span><small>{row.actor}</small>
    </div> },
    { key: "stage", header: "状态 / 留存", renderCell: row => {
      const remaining = terminalFileRemaining(row.expiresAt, result.data, now);
      return <PullStatus row={{ ...row, remaining: row.stage === "ready" ? retentionClock(remaining) : "" }}/>;
    } },
    { key: "action", header: "操作", renderCell: row => <div className="terminal-pull-row-actions">
      {allowed(row, "previewAllowed") && <button type="button" className="terminal-pull-link" title="在线预览"
        onClick={() => { if (allowed(row, "previewAllowed")) setAction({ id: row.id, mode: "preview" }); }}>预览</button>}
      {allowed(row, "downloadAllowed") && <DownloadLink {...{ row }} allowed={() => allowed(row, "downloadAllowed")}>下载</DownloadLink>}
      {canDelete && row.deleteAllowed && <button type="button" className="terminal-pull-link terminal-pull-remove"
        aria-label={`删除拉取记录 ${row.id}`} title="删除拉取记录" onClick={() => setAction({ id: row.id, mode: "remove" })}>
        <Trash2 size={14} aria-hidden="true"/></button>}
    </div> },
  ];
  const name = compact ? "本机拉取记录" : "终端拉取文件";
  const title = compact ? "dd-file-records" : "terminal-pull-title";
  const panel = <section className={`panel terminal-pull-card${compact ? " dd-file-records" : ""}`} aria-labelledby={title}>
    <header><h2 id={title}>{name}</h2>
      {compact ? <a href={consoleHref("files", "pulls", { device_id: deviceID })}>终端拉取文件</a> :
        <div className="terminal-pull-tags"><span>按目录策略留存</span></div>}
    </header>
    {!compact && <div className="terminal-pull-filters" role="search" aria-label="筛选拉取记录">
      <input type="search" aria-label="搜索设备或拉取记录" placeholder="搜索设备名称、编号或文件名" maxLength={100}
        value={query} onChange={event => {
          setQuery(event.target.value);
          setPagination(current => ({ ...current, page: 1 }));
        }}/>
      <button type="button" onClick={() => setOrganizationPicker(true)}><GitFork size={15} aria-hidden="true"/>设备组织</button>
      <RoundSelect label="拉取状态" value={params.stage ?? ""} options={pullStageOptions}
        className="terminal-pull-status-filter" onChange={stage => setFilters({ stage })}/>
      {params.org_node_id && <button type="button" onClick={() => { setOrganization(null); setFilters({ org_node_id: "" }); }}>
        <X size={15} aria-hidden="true"/>清除组织筛选
      </button>}
      {params.device_id && <button type="button" onClick={() => setFilters({ device_id: "" })}>
        <X size={15} aria-hidden="true"/>清除设备筛选
      </button>}
    </div>}
    {!compact && params.org_node_id && <p className="terminal-pull-organization">
      {organization?.path.map(pair => pair.value).join(" / ") || "已按设备组织筛选"}
    </p>}
    {notice && <p role="status" className="terminal-pull-notice">{notice}</p>}
    {result.stale && <p role="status" className="dd-file-muted">暂未取得最新状态，当前记录可能已变化。</p>}
    <DataTable name={name} rows={rows} {...{ columns }} showEmptyTable loading={result.loading}
      error={result.stale ? null : result.error} onRetry={result.refresh} empty="暂无符合条件的拉取记录。"/>
    {result.data?.total > 0 && <Pagination numbered listKey={name} {...pagination}
      total={Math.max(0, result.data.total - Number(rows.length !== result.data.items.length))} onChange={choosePage}/>}
  </section>;

  const dialogs = <>
    {organizationPicker && <OrganizationSelectionDialog title="筛选来源设备组织" target={organization}
      common={{ loadNodes: loadOrganizationNodes, scopeGeneration: session.version, reportAccessFailure }}
      close={() => setOrganizationPicker(false)} confirm={value => {
        setOrganization(value);
        setFilters({ org_node_id: value.id });
        setOrganizationPicker(false);
      }}/>}
    {visible && target?.mode === "audit" && <LiveAudit key={dialogKey} {...{ id: target.id, signalKey: dialogKey }}
      onError={onAuthorityError} onClose={close}/>}
    {visible && target?.mode === "preview" && selected && allowed(selected, "previewAllowed") &&
      <LivePreview row={selected} signalKey={dialogKey} onError={checkReadError} onClose={close}
        allowDownload={() => allowed(selected, "downloadAllowed")}/>}
    {visible && target?.mode === "remove" && selected?.deleteAllowed && canDelete &&
      <ConfirmPullRemoval row={selected} onCancel={close} onConfirm={remove} pending={removing} error={removeError}/>}
  </>;

  return compact ? <>{panel}{dialogs}</> : <div className="file-library-page terminal-file-pulls">
    <FileLibraryHeader tab="pulls" session={session}/>
    {panel}{dialogs}
  </div>;
}
