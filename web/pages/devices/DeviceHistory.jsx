import { hasDeviceAction } from "../../shell/capabilities.mjs";
import React, { useCallback, useEffect, useId, useRef, useState } from "react";
import { Search } from "lucide-react";
import { readDeviceBatches, readDeviceDesktopAudit, readDeviceLogs } from "../../management-client.mjs";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { DataTable } from "../../shared/DataTable.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { RoundSelect, selectOptions } from "../../shared/RoundSelect.jsx";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { PAGE_SIZES } from "../../shared/pagination.mjs";
import { statusPresentation } from "../../shared/status.mjs";
import { usePagedCollection } from "../../shared/usePagedCollection.mjs";
import { consoleHref } from "../../shell/route.mjs";
import { alertHref, alertTitle, logTypes, readAlertLogWindow } from "../alerts-logs-data.mjs";
import { formatObservationTime } from "./observability.mjs";
import "./device-history.css";

const empty = Object.freeze([]);
const logDays = selectOptions({ 1: "最近 1 天", 7: "最近 7 天", 30: "最近 30 天" });
const logLevels = selectOptions({ "": "全部级别", low: "低", medium: "中", high: "高", critical: "严重" });
const auditEntries = { dashboard: "控制台", cli: "命令行", dingtalk: "钉钉", chat: "对话入口" };
const auditReasons = {
  manual: "手动结束", disconnected: "连接断开", connection_timeout: "客户端未接入", expire: "会话到期",
  takeover: "管理员接管", "denied:viewer": "查看者无操作权限", "denied:scope": "不在授权范围",
  "denied:busy": "设备已有活跃会话", "denied:offline": "设备离线", "denied:not_found": "设备不可见或已不存在",
  REMOTE_DESKTOP_PROTOCOL_INVALID: "设备连接参数无效",
  CAPABILITY_PLATFORM_UNKNOWN: "设备平台未知",
  CAPABILITY_MANIFEST_TIMESTAMP_MISSING: "能力清单缺少上报时间",
  CAPABILITY_MANIFEST_STALE: "设备能力清单已过期",
  CAPABILITY_FEATURE_MISSING: "设备未声明所需远程桌面能力",
  CAPABILITY_LEGACY_UNSUPPORTED: "旧版客户端不支持远程桌面",
};

function useHistoryPage({ name, source, scope, deviceID, filters, onFailure, enabled = true }) {
  const list = usePagedCollection({ listKey: name, source, scopeGeneration: scope, targetId: deviceID, filters, enabled });
  useEffect(() => {
    if (list.error) onFailure?.(list.error);
  }, [list.error, onFailure]);
  return list;
}

// Read each bounded result once, then paginate it without repeating the API request.
function useHistoryWindow(options) {
  const result = useHistoryPage({ ...options, name: `${options.name}-window` });
  const rows = Array.isArray(result.data?.items) ? result.data.items : empty;
  const capped = result.data?.capped;
  const source = useCallback(({ page, pageSize }) => ({
    items: rows.slice((page - 1) * pageSize, page * pageSize), total: rows.length, capped,
  }), [rows, capped]);
  const list = usePagedCollection({ listKey: options.name, source, scopeGeneration: options.scope,
    targetId: options.deviceID, enabled: options.enabled !== false && !result.loading && !result.error });
  return { ...list, error: result.error, loading: result.loading || list.loading, retry: result.retry };
}

async function fetchBatches({ targetId }, signal) {
  const reply = await readDeviceBatches(targetId, signal);
  return { items: reply.batches };
}

async function fetchAuditPage({ targetId, page, pageSize }, signal) {
  const reply = await readDeviceDesktopAudit(targetId, { page, pageSize }, signal);
  return { items: reply.sessions, total: reply.total };
}

async function fetchLogs({ targetId, filters }, signal) {
  const reply = await readDeviceLogs(targetId, filters, signal);
  const items = Array.isArray(reply.logs) ? reply.logs : empty;
  return { items, capped: items.length >= filters.limit };
}

async function fetchAlerts({ targetId }, signal) {
  const result = await readAlertLogWindow({ tab: "alerts", filters: { days: 7, deviceID: targetId } }, signal);
  if (result.items.some(row => row.device_id !== targetId)) throw new Error("关联告警的设备范围无法核对。");
  return result;
}

function HistoryPanel({ id, panelRef, title, phase, className = "", children }) {
  const titleId = useId();
  return <section id={id} ref={panelRef} tabIndex={id ? -1 : undefined}
    className={`dd-panel dd-history-panel ${className}`} aria-labelledby={titleId}>
    <div className="dd-section-title dd-history-heading">
      <h2 id={titleId}>{title}</h2>
      {phase && <span className="dd-phase">{phase}</span>}
    </div>
    {children}
  </section>;
}

function HistoryPagination({ name, list }) {
  if (list.loading || list.error || (!list.items.length && list.page === 1)) return null;
  return <Pagination listKey={name} page={list.page} pageSize={list.pageSize} total={list.total}
    hasNext={list.hasNext} onChange={list.changePage} capped={list.capped} numbered/>;
}

function HistoryTable({ name, list, columns, emptyMessage }) {
  return <>
    <DataTable name={name} rows={list.items} columns={columns} loading={list.loading}
      error={list.error && { message: `${name}暂不可读取。` }} onRetry={list.retry} empty={emptyMessage}/>
    <HistoryPagination name={name} list={list}/>
  </>;
}

function HistoryTime({ value }) {
  const label = formatObservationTime(value);
  return label ? <time className="dd-history-time" dateTime={value}>{label}</time> : "—";
}

function ReleaseRow({ row }) {
  const taskURL = consoleHref("release", "software", { task_id: row.task_id });
  const batchURL = consoleHref("release", "software", { task_id: row.task_id, batch_id: row.batch_id });
  const { label, tone } = row.task_status ? statusPresentation("releaseTask", row.task_status) :
    statusPresentation("releaseBatchDevice", row.status);
  const batchNumber = Number.isSafeInteger(row.batch_number) && row.batch_number > 0 ? row.batch_number : null;
  const batchCount = batchNumber && Number.isSafeInteger(row.total_batches) && row.total_batches >= batchNumber ?
    ` / ${row.total_batches}` : "";
  const batchLabel = row.is_seed_batch ? "种子批次" : batchNumber ? `批次 ${batchNumber}${batchCount}` :
    <>批次 <AtomicText value={row.batch_id} copyable={false}/></>;
  return <li className="dd-release-row">
    <div className="dd-release-main">
      <strong>{row.task_name || <AtomicText value={row.task_id} copyable={false}/>}</strong>
      <a className="dd-history-link dd-release-context" href={batchURL}>{batchLabel}</a>
    </div>
    <div className="dd-release-status">
      <span className={`dd-release-badge dd-release-badge--${tone}`}>{row.task_status === "running" ? "进行中" : label}</span>
      {row.status === "needs_attended" && !row.attendance && <StatusBadge domain="releaseBatchDevice" status={row.status}/>}
      {row.attendance && <div className="dd-release-attendance">
        <span>人工接管</span>
        <StatusBadge domain="releaseAttendance" status={row.attendance.state}/>
        {row.attendance.needs_reconciliation && <StatusBadge domain="releaseAttendance" status="needs_reconciliation"/>}
      </div>}
    </div>
    <a className="dd-history-link dd-release-action" href={taskURL}>查看任务</a>
  </li>;
}

export function DeviceBatches({ deviceID, scope, onFailure }) {
  const list = useHistoryWindow({ name: "device-release-batches", source: fetchBatches, deviceID, scope, onFailure });
  return <HistoryPanel title="所属发布批次" phase="Phase 1" className="dd-release-panel">
    <div role="region" aria-label="发布批次">
      {list.loading && <p className="shared-notice" role="status">正在加载发布批次…</p>}
      {list.error && <div className="shared-notice shared-notice--error" role="alert">
        <span>发布批次暂不可读取。</span>
        <button type="button" onClick={list.retry}>重试</button>
      </div>}
      {!list.loading && !list.error && (list.items.length
        ? <ul className="dd-release-feed">{list.items.map(row => <ReleaseRow key={row.batch_id} row={row}/>)}</ul>
        : <div className="dd-release-empty" role="status">
          <Search size={16} aria-hidden="true"/><p>该设备暂未加入发布批次</p>
        </div>)}
    </div>
    {list.total > PAGE_SIZES[0] && <HistoryPagination name="发布批次" list={list}/>}
  </HistoryPanel>;
}

function auditDuration(milliseconds) {
  const seconds = Math.floor(milliseconds / 1000);
  if (seconds < 60) return `${seconds} 秒`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} 分钟`;
  const hours = Math.floor(minutes / 60);
  return hours < 24 ? `${hours} 小时 ${minutes % 60} 分钟` : `${Math.floor(hours / 24)} 天 ${hours % 24} 小时`;
}

const auditColumns = [
  { key: "started_at", header: "时间", renderCell: row => <div className="dd-history-stack">
    <HistoryTime value={row.started_at}/>
    {row.confirmed_at && <small>确认 <HistoryTime value={row.confirmed_at}/></small>}
    {row.ended_at && <small>结束 <HistoryTime value={row.ended_at}/></small>}
  </div> },
  { key: "entry", header: "审计阶段", renderCell: row => <div className="dd-history-stack">
    <span>{Object.hasOwn(auditEntries, row.entry) ? auditEntries[row.entry] : "其他入口"}</span>
    {row.end_reason && row.end_reason !== "confirm" &&
      <small>{Object.hasOwn(auditReasons, row.end_reason) ? auditReasons[row.end_reason] : "其他原因"}</small>}
  </div> },
  { key: "status", header: "状态", renderCell: row => <div className="dd-history-stack">
    <StatusBadge domain="remoteDesktopAudit" status={row.status}/>
    {row.ended_at && Number.isFinite(row.duration_ms) && row.duration_ms >= 0 &&
      <small>时长 {auditDuration(row.duration_ms)}</small>}
  </div> },
];

const columns = {
  time: { key: "timestamp", header: "时间", renderCell: row => <HistoryTime value={row.timestamp}/> },
  severity: { key: "severity", header: "级别", renderCell: row => <StatusBadge domain="deviceLog" status={row.severity}/> },
};

const logColumns = [
  columns.time, columns.severity,
  { key: "message", header: "日志正文", renderCell: row => <div className="dd-history-stack">
    <span>{row.message || "—"}</span>
    <small>{[Object.hasOwn(logTypes, row.type) ? logTypes[row.type] : row.type,
      row.resolved === true ? "已处理" : row.resolved === false ? "未处理" : ""].filter(Boolean).join(" · ")}</small>
  </div> },
];

const alertColumns = [
  columns.time, columns.severity,
  { key: "message", header: "告警摘要", renderCell: row => alertTitle(row) },
  { key: "action", header: "操作", renderCell: row =>
    <a className="dd-history-link" href={alertHref(row.id, { device_id: row.device_id })}>查看告警</a> },
];

export function DeviceActivity({ deviceID, scope, onFailure, identity, device }) {
  const canReadAudit = hasDeviceAction(identity, device, "remote_desktop.audit.read");
  const canReadMonitor = hasDeviceAction(identity, device, "device.monitor.read");
  const [filters, setFilters] = useState({ days: 7, severity: "", type: "", limit: 200 });
  const audit = useHistoryPage({ name: "device-desktop-audit", source: fetchAuditPage, deviceID, scope, onFailure, enabled: canReadAudit });
  const logs = useHistoryWindow({ name: "device-logs", source: fetchLogs, deviceID, scope, filters, onFailure, enabled: canReadMonitor });
  const alerts = useHistoryWindow({ name: "device-linked-alerts", source: fetchAlerts, deviceID, scope, onFailure, enabled: canReadMonitor });
  const alertPanel = useRef(null);
  const openAtAlerts = useRef(globalThis.location?.hash === "#alerts");
  const loading = audit.loading || logs.loading || alerts.loading;
  useEffect(() => {
    if (loading || !openAtAlerts.current) return;
    openAtAlerts.current = false;
    if (window.location.hash === "#alerts") {
      alertPanel.current?.focus({ preventScroll: true });
      alertPanel.current?.scrollIntoView({ block: "start" });
    }
  }, [loading]);

  function applyFilters(event) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    setFilters(previous => ({ ...previous, days: Number(values.get("days")),
      severity: String(values.get("severity")), type: String(values.get("type")).trim() }));
  }

  return <div className="dd-history">
    {canReadAudit && <HistoryPanel title="远程桌面审计" phase="Phase 1 · 会话 API">
      <HistoryTable name="远程桌面审计" list={audit} columns={auditColumns} emptyMessage="暂无远程桌面审计记录。"/>
    </HistoryPanel>}
    {canReadMonitor && <HistoryPanel title="设备日志" className="dd-history-logs">
      <details className="dd-history-filters">
        <summary>日志筛选</summary>
        <form className="dd-filters" onSubmit={applyFilters}>
          <label>时间范围<RoundSelect label="时间范围" name="days" defaultValue={filters.days} options={logDays}/></label>
          <label>日志级别<RoundSelect label="日志级别" name="severity" defaultValue={filters.severity} options={logLevels}/></label>
          <label>日志类型<input name="type" defaultValue={filters.type} maxLength={64}/></label>
          <button type="submit">筛选日志</button>
        </form>
      </details>
      <HistoryTable name="设备日志" list={logs} columns={logColumns} emptyMessage="当前筛选条件下暂无设备日志。"/>
    </HistoryPanel>}
    {canReadMonitor && <HistoryPanel id="alerts" panelRef={alertPanel} title="关联告警" className="dd-history-alerts">
      <HistoryTable name="关联告警" list={alerts} columns={alertColumns} emptyMessage="最近 7 天暂无关联告警。"/>
    </HistoryPanel>}
  </div>;
}
