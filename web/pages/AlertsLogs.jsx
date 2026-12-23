import React, { useEffect, useRef, useState } from "react";
import { ArrowLeft, Monitor } from "lucide-react";
import { AtomicText } from "../shared/AtomicText.jsx";
import { DataTable } from "../shared/DataTable.jsx";
import { DevicePicker } from "../shared/DevicePicker.jsx";
import { Overlay } from "../shared/OverlayHost.jsx";
import { Pagination } from "../shared/Pagination.jsx";
import { RoundSelect, selectOptions } from "../shared/RoundSelect.jsx";
import { StatusBadge } from "../shared/StatusBadge.jsx";
import { statusPresentation } from "../shared/status.mjs";
import { useDebouncedValue } from "../shared/useDebouncedValue.mjs";
import { usePagedCollection } from "../shared/usePagedCollection.mjs";
import { consoleHref } from "../shell/route.mjs";
import { alertHref, alertSeverities, alertTitle, filterAlertLogRows, logTypes, logWindow, readAlertLogWindow, selectedAlertID } from "./alerts-logs-data.mjs";
import { formatObservationTime } from "./devices/observability.mjs";
import "./alerts-logs.css";

const tabs = [["alerts", "设备告警"], ["logs", "设备日志"]];
const logSeverities = ["low", "medium", ...alertSeverities];
const typeOptions = selectOptions({ "": "全部类型", ...logTypes, custom: "输入其他类型" });
const deviceHref = id => consoleHref("devices", "running", { device_id: id });

function ReportTime({ timestamp }) {
  return <time dateTime={timestamp}><AtomicText value={formatObservationTime(timestamp)} copyable={false}/></time>;
}

function RowDevice({ id }) {
  const href = deviceHref(id);
  const label = <AtomicText value={id} copyable={false}/>;
  return href ? <a href={href}>{label}</a> : label;
}

function AlertStatus({ resolved }) {
  if (typeof resolved !== "boolean") return <span>未记录</span>;
  return <StatusBadge domain="alert" status={resolved ? "resolved" : "pending"}/>;
}

const timeColumn = header => ({ key: "timestamp", header, atomic: true, renderCell: row => <ReportTime timestamp={row.timestamp}/> });
const severityColumn = { key: "severity", header: "级别", renderCell: row => <StatusBadge domain="deviceLog" status={row.severity}/> };
const deviceColumn = { key: "device_id", header: "设备", atomic: true, renderCell: row => <RowDevice id={row.device_id}/> };
const logColumns = [timeColumn("上报时间"), severityColumn, deviceColumn,
  { key: "message", header: "日志内容", renderCell: row => <span>{row.message || "—"}</span> }];

function alertColumns(params) {
  return [
    { key: "title", header: "告警标题", renderCell: row => <strong className="ops-alert-title">{alertTitle(row)}</strong> },
    deviceColumn,
    severityColumn,
    timeColumn("最近触发"),
    { key: "resolved", header: "处理状态", renderCell: row => <AlertStatus resolved={row.resolved}/> },
    { key: "actions", header: "操作", renderCell: row => <a className="ops-alert-link" href={alertHref(row.id, params)}>查看详情</a> },
  ];
}

function AlertDetail({ row, listHref, detailRef, showProcessAction }) {
  const href = deviceHref(row.device_id);
  return <section className="panel ops-alert-detail" aria-labelledby="ops-alert-detail-title" ref={detailRef} tabIndex={-1}>
    <header className="ops-alert-card-heading">
      <div className="ops-alert-detail-title">
        <h2 id="ops-alert-detail-title">{alertTitle(row)}</h2>
        <a className="ops-alert-link ops-alert-return" href={listHref}><ArrowLeft size={13} aria-hidden="true"/>返回列表</a>
      </div>
      <div className="ops-alert-actions">
        {href && <a className="ops-alert-ghost" href={href}>查看设备</a>}
        {showProcessAction && row.resolved === false && <>
          <button className="ops-alert-primary" type="button" disabled
            aria-describedby="ops-alert-process-unavailable" title="当前接口仅支持查询告警">标记已处理</button>
          <span id="ops-alert-process-unavailable" className="shared-sr-only">当前接口仅支持查询告警。</span>
        </>}
      </div>
    </header>
    <dl className="ops-alert-facts">
      <div><dt>终端</dt><dd><AtomicText value={row.device_id} copyable={false}/></dd></div>
      <div><dt>告警级别</dt><dd><StatusBadge domain="deviceLog" status={row.severity}/></dd></div>
      <div><dt>触发时间</dt><dd><ReportTime timestamp={row.timestamp}/></dd></div>
      <div><dt>处理状态</dt><dd><AlertStatus resolved={row.resolved}/></dd></div>
    </dl>
    {row.message && <p className="ops-alert-message">{row.message}</p>}
  </section>;
}

function AlertLogResults({ name, items, capped, columns, selected }) {
  const [position, setPosition] = useState({ page: 1, pageSize: 10 });
  const selectedIndex = selected == null ? -1 : items.findIndex(row => row.id === selected);
  useEffect(() => {
    if (selectedIndex < 0) return;
    setPosition(previous => ({ ...previous, page: Math.floor(selectedIndex / previous.pageSize) + 1 }));
  }, [selectedIndex]);
  const first = (position.page - 1) * position.pageSize;
  return <>
    <DataTable name={name} rows={items.slice(first, first + position.pageSize)} columns={columns} selectedKey={selected}
      empty="没有符合条件的记录。" showEmptyTable/>
    <Pagination listKey={name} {...position} total={items.length} capped={capped} numbered onChange={setPosition}/>
  </>;
}

export function AlertsLogs({ tab, params, hash, scopeGeneration, reportAccessFailure, showProcessAction }) {
  const alerts = tab === "alerts";
  const name = alerts ? "设备告警" : "设备日志";
  const severities = alerts ? [...new Set([...(params.severity ? [params.severity] : []), ...alertSeverities])] : logSeverities;
  const listHref = consoleHref("alerts", tab, params);
  const focusID = alerts ? selectedAlertID(hash) : "";
  const [filters, setFilters] = useState(() => ({
    days: Number(params.days || 7),
    severity: severities.includes(params.severity) ? params.severity : "",
    deviceID: params.device_id || "",
    organizationID: params.org_node_id || "",
  }));
  const [keyword, setKeyword] = useState(params.q || "");
  const [type, setType] = useState("");
  const [customType, setCustomType] = useState("");
  const activeType = type === "custom" ? customType.trim() : type;
  const queryType = useDebouncedValue(activeType);
  const [status, setStatus] = useState("");
  const [deviceDialog, setDeviceDialog] = useState(false);
  const [device, setDevice] = useState(null);
  const detailRef = useRef(null);
  const listRef = useRef(null);
  const lastFocusedID = useRef("");
  const collection = usePagedCollection({ listKey: name, source: readAlertLogWindow, scopeGeneration, tab,
    filters: { ...filters, type: queryType } });
  const loading = collection.loading || queryType !== activeType;
  const selected = focusID && !loading ? collection.items.find(row => String(row.id) === focusID) : null;
  useEffect(() => {
    if (collection.error?.status === 401 || collection.error?.status === 403) reportAccessFailure?.(collection.error.status);
  }, [collection.error, reportAccessFailure]);
  useEffect(() => {
    if (focusID && !loading && detailRef.current && lastFocusedID.current !== focusID) {
      lastFocusedID.current = focusID;
      detailRef.current.focus({ preventScroll: true });
      detailRef.current.scrollIntoView({ block: "nearest" });
    }
    if (!focusID && lastFocusedID.current) {
      lastFocusedID.current = "";
      listRef.current?.focus({ preventScroll: true });
      listRef.current?.scrollIntoView({ block: "nearest" });
    }
  }, [focusID, loading]);
  const select = (name, value) => setFilters(previous => ({ ...previous, [name]: value }));
  const entries = filterAlertLogRows(collection.items, status, keyword);
  const timeRange = <RoundSelect label="时间范围" value={filters.days} onChange={value => select("days", Number(value))}
    options={[...new Set([1, 3, 7, 14, 30, filters.days])].sort((a, b) => a - b)
      .map(value => ({ value, label: `最近 ${value} 天` }))}/>;

  return <div className="ops-alerts-page">
    <header className="ops-alerts-heading">
      <h1>告警与日志</h1><p>检查风险信号、设备日志和处置状态。</p>
    </header>
    <nav className="ops-alerts-tabs" aria-label="告警与日志页签">
      {tabs.map(([value, label]) => <a key={value} href={consoleHref("alerts", value)}
        aria-current={value === tab ? "page" : undefined}>{label}</a>)}
    </nav>
    {selected && <AlertDetail row={selected} {...{ listHref, detailRef, showProcessAction }}/>}
    {focusID && !selected && !loading && !collection.error && <section ref={detailRef} tabIndex={-1} className="panel ops-alert-detail">
      <p className="ops-alert-message" role="status">当前查询范围内未找到这条告警。</p>
      <div className="ops-alert-actions"><a href={listHref}><ArrowLeft size={15} aria-hidden="true"/>返回列表</a></div>
    </section>}
    <section className="panel ops-alert-logs" data-tab={tab} aria-labelledby="ops-alert-logs-title">
      <h2 id="ops-alert-logs-title" ref={listRef} tabIndex={-1}>{alerts ? "告警列表" : "设备日志"}</h2>
      <div className="ops-alert-filters" role="group" aria-label={name + "筛选"}>
        <RoundSelect label="严重级" value={filters.severity} onChange={value => select("severity", value)}
          options={[{ value: "", label: "全部级别" }, ...severities.map(value => ({ value, label: statusPresentation("deviceLog", value).label }))]}/>
        {!alerts && timeRange}
        <div className="ops-alert-keyword">
          <input type="search" aria-label="关键词" maxLength={128} value={keyword} onChange={event => setKeyword(event.target.value)}
            placeholder="搜索设备或记录内容"/>
        </div>
        <div className="ops-alert-device">
          <button type="button" onClick={() => { setDevice(null); setDeviceDialog(true); }}>
            <Monitor size={15} aria-hidden="true"/>选择设备
          </button>
          {filters.deviceID && <><AtomicText value={filters.deviceID} copyable={false}/>
            <button type="button" onClick={() => select("deviceID", "")}>清除设备</button></>}
          {filters.organizationID && <button type="button" onClick={() => select("organizationID", "")}>清除组织筛选</button>}
        </div>
      </div>
      <details className="ops-alert-extra">
        <summary>更多筛选</summary>
        <div className="ops-alert-extra-fields">
          <div className="shared-picker-field"><span>处理状态</span>
            <RoundSelect label="处理状态" value={status} onChange={setStatus}
              options={selectOptions({ "": "全部状态", pending: "待处置", resolved: "已处理" })}/>
          </div>
          {alerts && <div className="shared-picker-field"><span>时间范围</span>{timeRange}</div>}
          <div className="shared-picker-field"><span>类型</span>
            <RoundSelect label="类型" value={type} onChange={setType} options={typeOptions}/>
          </div>
          {type === "custom" && <label className="shared-picker-field"><span>类型代码</span>
            <input value={customType} maxLength={64} onChange={event => setCustomType(event.target.value)} placeholder="输入日志类型代码"/>
          </label>}
        </div>
        <p className="ops-alert-window">在授权范围内读取最近 {logWindow} 条{alerts ? "记录（每个级别分别读取）" : "日志"}。</p>
      </details>
      {loading || collection.error ? <DataTable name={name} loading={loading} error={collection.error} onRetry={collection.retry}/> :
        <AlertLogResults key={JSON.stringify([filters, queryType, status, keyword])} name={name} items={entries}
          columns={alerts ? alertColumns(params) : logColumns} selected={selected?.id} capped={collection.capped}/>}
    </section>
    {deviceDialog && <Overlay open title="按设备筛选" className="alert-device-picker-dialog" onClose={() => setDeviceDialog(false)}>
      <DevicePicker presentation="console" value={device} onChange={setDevice} scopeNodeId={filters.organizationID || undefined}
        scopeGeneration={scopeGeneration} reportAccessFailure={reportAccessFailure} onConfirm={selection => {
          select("deviceID", selection.id);
          setDeviceDialog(false);
        }}/>
    </Overlay>}
  </div>;
}
