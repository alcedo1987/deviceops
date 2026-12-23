import React, { useState } from "react";
import { RefreshCw } from "lucide-react";
import { AtomicText } from "../shared/AtomicText.jsx";
import { RoundSelect } from "../shared/RoundSelect.jsx";
import { consoleHref } from "../shell/route.mjs";
import { DistributionTable } from "./DistributionTable.jsx";
import { completionPathLabel, formatMetric, formatRatio, monitorSelection, P2P_POLL_MS, readMonitor, savedTraffic } from "./distribution-data.mjs";
import { useDistributionRead } from "./useDistributionRead.mjs";
import "./distribution-monitor.css";

const list = value => Array.isArray(value) ? value : [];

function SampleTime({ value }) {
  if (typeof value !== "string" || value.startsWith("0001-") || !Number.isFinite(Date.parse(value))) return "未采集";
  return <time className="dp-time" dateTime={value} title={value}>{new Date(value).toLocaleString("zh-CN", { hour12: false })}</time>;
}

function MonitorMetrics({ values, compact = false }) {
  return <dl className={`dp-monitor-metrics${compact ? " dp-monitor-metrics-compact" : ""}`}>
    {values.map(([label, value, description]) => <div key={label}>
      <dt>{label}</dt><dd className="dp-monitor-metric-value">{value}</dd>
      {description && <dd className="dp-monitor-note">{description}</dd>}
    </div>)}
  </dl>;
}

function MonitorFilters({ selection, changeURL }) {
  const [error, setError] = useState("");
  const selectors = Array.from(selection.query).filter(([key]) => key.startsWith("label."));
  const [first, ...other] = selectors;
  function apply(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const value = name => String(form.get(name) ?? "").trim();
    const from = value("from");
    const to = value("to");
    const label = value("selector_key");
    const labelValue = value("selector_value");
    if (!!label !== !!labelValue || label && other.some(([key]) => key === "label." + label)) {
      setError("请成对填写标签键和值。同一个标签键只能筛选一次。");
      return;
    }
    const next = monitorSelection({ ...Object.fromEntries(other), from, to, ...(label && { ["label." + label]: labelValue }) });
    if (!next) {
      setError("请同时提供有效的 RFC3339 起止时间（起点早于终点），或留空使用滚动窗口。");
      return;
    }
    setError("");
    changeURL(next.href);
  }

  return <form className="dp-monitor-filters" aria-label="P2P 筛选" onSubmit={apply}>
    <label>起点（RFC3339）<input name="from" defaultValue={selection.from ?? ""} maxLength={48} placeholder="例：2026-11-17T00:00:00+08:00"/></label>
    <label>终点（RFC3339）<input name="to" defaultValue={selection.to ?? ""} maxLength={48} placeholder="例：2026-11-18T00:00:00+08:00"/></label>
    <label>标签键<input name="selector_key" defaultValue={first?.[0].slice(6) ?? ""} maxLength={128}/></label>
    <label>标签值<input name="selector_value" defaultValue={first?.[1] ?? ""} maxLength={256}/></label>
    <button type="submit" className="dp-monitor-primary">查询</button>
    {(other.length > 0 || selection.mode === "fixed") && <div className="dp-monitor-filter-actions">
      {other.map(([key, value]) => <button key={key} type="button" className="dp-monitor-button" onClick={() => {
        const query = new URLSearchParams(selection.query);
        query.delete(key);
        const next = monitorSelection(Object.fromEntries(query));
        if (next) changeURL(next.href);
      }}>移除 {key.slice(6)}={value}</button>)}
      {selection.mode === "fixed" && <a href={monitorSelection(Object.fromEntries(selectors)).href}>恢复 7 天滚动窗口</a>}
    </div>}
    {error && <p role="alert" className="dp-alert dp-monitor-filter-actions">{error}</p>}
  </form>;
}

function HitMeter({ value }) {
  if (!Number.isFinite(value) || value < 0 || value > 100) return "未采集";
  return <span className="dp-monitor-hit">
    <meter value={value} min={0} max={100} aria-label="缓存命中率"/>
    <strong>{value.toFixed(1)}%</strong>
  </span>;
}

const pathColumns = [
  { key: "path", header: "完成路径", renderCell: row => <span className="dp-monitor-path">
    <strong>{completionPathLabel(row.path)}</strong><AtomicText value={row.path} copyable={false}/>
  </span> },
  { key: "count", header: "计数", renderCell: row => formatMetric(row.count) },
  { key: "ratio", header: "占比", renderCell: row => formatRatio(row.ratio) },
  { key: "downloaded_bytes", header: "下载字节", renderCell: row => formatMetric(row.downloaded_bytes) },
  { key: "peer_bytes", header: "同伴字节", renderCell: row => formatMetric(row.peer_bytes) },
  { key: "web_seed_bytes", header: "Web Seed 字节", renderCell: row => formatMetric(row.web_seed_bytes) },
];
const offenderColumns = [
  { key: "device_id", header: "设备", atomic: true, renderCell: row => <a href={consoleHref("devices", "running", { device_id: row.device_id })}>
    <AtomicText value={row.device_id} copyable={false}/></a> },
  { key: "bytes", header: "蜂窝上传字节", renderCell: row => formatMetric(row.bytes) },
  { key: "updated_at", header: "最近上报", renderCell: row => <SampleTime value={row.updated_at}/> },
];

const formatBytes = value => Number.isFinite(value) && value >= 0 ? `${formatMetric(value)} 字节` : "未采集";

function CellularUpload({ guard }) {
  return <section className="dp-panel dp-monitor-panel">
    <header className="dp-monitor-card-heading">
      <div><h2>蜂窝上传守门</h2><p>当前授权范围的设备累计上报，独立于上方时间窗。</p></div>
    </header>
    <MonitorMetrics compact values={[
      ["违例设备", guard?.device_count == null ? "未采集" : `${formatMetric(guard.device_count)} 台`],
      ["累计蜂窝上传", formatBytes(guard?.total_bytes)],
    ]}/>
    {list(guard?.devices).length > 0 && <DistributionTable name="蜂窝上传违例设备" items={guard.devices} columns={offenderColumns} idKey="device_id"/>}
  </section>;
}

function LiveMonitor({ params, changeURL, session, reportAccessFailure }) {
  const selection = monitorSelection(params);
  const report = useDistributionRead(selection && `${session.version}:${selection.href}`,
    signal => readMonitor(selection, signal), reportAccessFailure, P2P_POLL_MS);
  const data = report.data;
  const exact = savedTraffic(data?.saved_bytes_exact, false);
  const estimate = savedTraffic(data?.saved_bytes_estimate, true);

  if (!selection) return <p role="alert" className="dp-alert">P2P 时间窗或标签筛选无效。</p>;
  return <section className="dp-monitor" aria-label="P2P 监控">
    {data && <MonitorMetrics values={[
      ["分发总命中率", formatRatio(data.p2p_hit_rate)],
      ["已节省回源流量", formatBytes(exact?.bytes)],
      ["完成数", formatMetric(data.total_completed)],
    ]}/>}
    <section className="dp-panel dp-monitor-panel">
      <header className="dp-monitor-card-heading">
        <div><h2>完成路径分布</h2>
          {data && <p>{selection.mode === "fixed" ? "固定窗口" : "最近 7 天 · 滚动窗口"} · <SampleTime value={data.from}/> 至 <SampleTime value={data.to}/></p>}
        </div>
        <button type="button" className="dp-monitor-button" onClick={report.refresh}><RefreshCw size={14} aria-hidden="true"/>刷新</button>
      </header>
      <MonitorFilters key={selection.href} {...{ selection, changeURL }}/>
      {report.loading && <p role="status">正在读取分发监控…</p>}
      {report.error && <p role="alert" className="dp-alert">分发监控暂不可读取。 <button type="button" onClick={report.refresh}>重试</button></p>}
      {data && <DistributionTable key={selection.href} name="P2P 完成数据" items={list(data.paths)} columns={pathColumns} idKey="path"
        empty="当前范围和时间窗内暂无完成记录。"/>}
    </section>
    {data && <>
      <section className="dp-panel dp-monitor-panel">
        <header className="dp-monitor-card-heading"><h2>分发统计</h2></header>
        <MonitorMetrics compact values={[
          ["精确省流量", formatBytes(exact?.bytes), exact && "设备上报的同伴传输字节总和"],
          ["估算省流量", formatBytes(estimate?.bytes), estimate && "以 P2P 为主的完成记录下载量（上界估算）"],
          ["旧端或未记录占比", formatRatio(data.unspecified_ratio)],
        ]}/>
      </section>
      <CellularUpload guard={data.cellular_upload_guard}/>
    </>}
  </section>;
}

const previewColumns = [
  { key: "name", header: "设备组织", renderCell: row => <strong>{row.name}</strong> },
  { key: "state", header: "节点状态", renderCell: row => <span className={"shared-status" +
    (row.state === "正常" ? " shared-status--success" : row.state === "观察中" ? " shared-status--info" : "")}>
    <span className="shared-status-dot" aria-hidden="true"/>{row.state}</span> },
  { key: "peers", header: "种子 / 同伴", renderCell: row => `${row.seeds} / ${row.peers}` },
  { key: "hit", header: "缓存命中率", renderCell: row => <HitMeter value={row.hit}/> },
  { key: "saved", header: "节省流量" },
];

function PreviewMonitor({ preview }) {
  const [group, setGroup] = useState("");
  const groupName = row => row.group || row.name.split(" · ")[0];
  const rows = preview.rows.filter(row => !group || groupName(row) === group);
  const groups = [...new Set(preview.rows.map(groupName))];
  const options = [{ value: "", label: "全部组织" }, ...groups.map(name => ({ value: name, label: name }))];
  return <section className="dp-monitor" aria-label="P2P 监控">
    <MonitorMetrics values={[
      ["分发总命中率", preview.hitRate],
      ["已节省回源流量", preview.savedTraffic],
      ["可用种子节点", formatMetric(preview.availableSeeds)],
    ]}/>
    <section className="dp-panel dp-monitor-panel">
      <header className="dp-monitor-card-heading"><h2>节点与命中率</h2></header>
      <div className="dp-monitor-scope"><RoundSelect label="P2P 组织筛选" value={group} onChange={setGroup} options={options}/></div>
      <DistributionTable key={group} name="节点与命中率" items={rows} columns={previewColumns} idKey="name"
        empty="当前组织暂无分发节点。"/>
    </section>
  </section>;
}

export function DistributionMonitor({ preview, ...props }) {
  return preview ? <PreviewMonitor preview={preview}/> : <LiveMonitor {...props}/>;
}
