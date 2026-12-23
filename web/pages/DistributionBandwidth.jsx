import React, { useState } from "react";
import { RefreshCw } from "lucide-react";
import { RoundSelect, selectOptions } from "../shared/RoundSelect.jsx";
import { DistributionTable } from "./DistributionTable.jsx";
import { formatMetric, formatRate, P2P_POLL_MS, readBandwidth } from "./distribution-data.mjs";
import { useDistributionRead } from "./useDistributionRead.mjs";
import "./distribution-bandwidth.css";

const demoRanges = selectOptions({ 1: "最近 1 小时", 6: "最近 6 小时", 24: "最近 24 小时" });
const demoNetworks = selectOptions({ all: "全部网络", 有线: "有线", 无线: "无线" });
const demoTicks = {
  1: ["−60 分", "−45 分", "−30 分", "−15 分", "现在"],
  6: ["−6 小时", "−4.5 小时", "−3 小时", "−1.5 小时", "现在"],
  24: ["−24 小时", "−18 小时", "−12 小时", "−6 小时", "现在"],
};
const plot = { left: 20, right: 580, top: 12, baseline: 124 };
const rateConversion = 8 / (1024 * 1024);

function formatSampleTime(value) {
  return typeof value === "string" && Number.isFinite(Date.parse(value)) && !value.startsWith("0001-")
    ? <time className="dp-time" dateTime={value} title={value}>{new Date(value).toLocaleString("zh-CN", { hour12: false })}</time>
    : "未采集";
}

const sampleColumns = [
  { key: "sample_time", header: "采样时间", renderCell: row => formatSampleTime(row.sample_time) },
  { key: "bps_limit", header: "限速", renderCell: row => formatRate(row.bps_limit) },
  { key: "current_rate_bps", header: "实际速率", renderCell: row => <strong>{formatRate(row.current_rate_bps)}</strong> },
  { key: "active_connections", header: "活跃连接", renderCell: row => formatMetric(row.active_connections) },
  { key: "token_wait_count", header: "令牌等待次数", renderCell: row => formatMetric(row.token_wait_count) },
  { key: "token_wait_total_ms", header: "令牌等待总时长（毫秒）", renderCell: row => formatMetric(row.token_wait_total_ms) },
  { key: "tokens_available", header: "可用令牌", renderCell: row => formatMetric(row.tokens_available) },
];

const demoColumns = [
  { key: "name", header: "组织" },
  { key: "kind", header: "网络类型" },
  { key: "rate", header: "采样入口速率", renderCell: row => <strong>{row.rate.toFixed(1)} Mbps</strong> },
  { key: "sampledAt", header: "采样时间" },
];

function BandwidthChart({ series, ticks, upperBound }) {
  if (!series.length) return <p className="shared-notice" role="status">最近 1 小时暂无可绘制的带宽采样。</p>;

  const span = series.at(-1).at - series[0].at;
  const maxRate = upperBound ?? Math.max(1, ...series.map(point => point.rate));
  const points = series.map(point => ({
    ...point,
    x: plot.left + (span > 0 ? (point.at - series[0].at) / span : 0.5) * (plot.right - plot.left),
    y: plot.baseline - point.rate / maxRate * (plot.baseline - plot.top),
  }));
  const line = points.map(({ x, y }) => `${x},${y}`).join(" ");
  const area = `${points[0].x},${plot.baseline} ${line} ${points.at(-1).x},${plot.baseline}`;

  return <figure className="dp-bandwidth-chart">
    <svg viewBox="0 0 600 138" role="img" aria-label="带宽采样趋势，单位 Mbps">
      <path d="M20 18H580 M20 56H580 M20 94H580 M20 124H580" className="dp-bandwidth-gridlines"/>
      {points.length > 1 && <>
        <polygon points={area} className="dp-bandwidth-area"/>
        <polyline points={line} className="dp-bandwidth-line"/>
      </>}
      {points.map((point, index) => <circle key={index} cx={point.x} cy={point.y} r="4" className="dp-bandwidth-point">
        <title>{point.label}</title>
      </circle>)}
    </svg>
    <figcaption className="dp-bandwidth-axis">{ticks.map((label, index) => <span key={index}>{label}</span>)}</figcaption>
  </figure>;
}

function liveChart(samples) {
  const series = samples.flatMap(sample => {
    const at = Date.parse(sample?.sample_time);
    const rawRate = sample?.current_rate_bps;
    return Number.isFinite(at) && Number.isFinite(rawRate) && rawRate >= 0 ? [{
      at, rate: rawRate * rateConversion,
      label: `${new Date(at).toLocaleString("zh-CN", { hour12: false })} · ${formatRate(rawRate)}`,
    }] : [];
  }).sort((first, next) => first.at - next.at);
  if (!series.length) return { series, ticks: [] };
  const start = series[0].at;
  const span = series.at(-1).at - start;
  const count = span ? 5 : 1;
  const shortTime = new Intl.DateTimeFormat("zh-CN", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  return { series, ticks: Array.from({ length: count }, (_, index) => shortTime.format(start + span * index / 4)) };
}

function RefreshButton({ refresh }) {
  return <button type="button" className="dp-bandwidth-refresh" onClick={refresh}>
    <RefreshCw size={15} aria-hidden="true"/>刷新采样
  </button>;
}

function GatewayMetrics({ data }) {
  const current = data.current;
  const metrics = [
    ["基准限速", formatRate(data.config.bps_limit)],
    ["并发推送上限", formatMetric(data.config.max_concurrent_pushes)],
    ["当前速率", current ? formatRate(current.current_rate_bps) : "无采样"],
    ["活跃连接", current ? formatMetric(current.active_connections) : "无采样"],
  ];
  return <section className="dp-panel dp-bandwidth-gateway">
    <header className="dp-bandwidth-card-header">
      <h2>网关全局带宽</h2>
      {current && <p className="dp-source">最近上报 {formatSampleTime(current.sample_time)}</p>}
    </header>
    <dl className="dp-bandwidth-metrics">
      {metrics.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}
    </dl>
  </section>;
}

function LiveBandwidth({ session, reportAccessFailure }) {
  const report = useDistributionRead(`bandwidth:${session.version}`, readBandwidth, reportAccessFailure, P2P_POLL_MS);
  return <>
    <section className="dp-panel dp-bandwidth">
      <h2>带宽采样</h2>
      <div className="dp-bandwidth-toolbar">
        <span className="dp-bandwidth-scope">最近 1 小时</span>
        <span className="dp-bandwidth-scope">全部网络 · 网关汇总</span>
        <RefreshButton refresh={() => report.refresh()}/>
      </div>
      {report.loading && <p className="shared-notice" role="status">正在读取带宽采样…</p>}
      {report.error && <div className="shared-notice shared-notice--error" role="alert">
        <span>带宽采样暂不可读取。</span>
        <button type="button" onClick={() => report.refresh()}>重试</button>
      </div>}
      {report.data && <>
        <BandwidthChart {...liveChart(report.data.samples)}/>
        <h3 className="dp-bandwidth-sample-title">最近 1 小时采样</h3>
        <DistributionTable name="采样" items={report.data.samples} columns={sampleColumns} empty="近一小时暂无网关采样。"/>
      </>}
    </section>
    {report.data && <GatewayMetrics data={report.data}/>}
  </>;
}

function PreviewBandwidth({ preview }) {
  const [range, setRange] = useState("6");
  const [network, setNetwork] = useState("all");
  const [revision, setRevision] = useState(0);
  const [sampledAt, setSampledAt] = useState(preview.sampledAt);
  const figures = preview.series[range];
  const series = figures.map((value, index) => {
    const rate = value + (revision + index) % 4;
    return { at: index, rate, label: `${rate} Mbps` };
  });
  const rows = preview.rows.filter(row => network === "all" || row.kind === network).map(row => ({
    ...row, rate: row.rate + revision % 5 * 0.3, sampledAt,
  }));

  function refresh() {
    setRevision(current => current + 1);
    setSampledAt(new Date().toLocaleTimeString("zh-CN", { hour12: false }));
  }

  return <section className="dp-panel dp-bandwidth">
    <h2>带宽采样</h2>
    <div className="dp-bandwidth-toolbar">
      <RoundSelect label="带宽采样时段" value={range} options={demoRanges} onChange={setRange}/>
      <RoundSelect label="带宽网络类型" value={network} options={demoNetworks} onChange={setNetwork}/>
      <RefreshButton refresh={refresh}/>
    </div>
    <BandwidthChart series={series} ticks={demoTicks[range]} upperBound={72}/>
    <DistributionTable key={network} name="带宽采样" items={rows} columns={demoColumns} idKey="name" empty="没有符合条件的带宽采样。"/>
    <span className="shared-sr-only" role="status">{revision ? `已刷新带宽采样，采样时间 ${sampledAt}` : ""}</span>
  </section>;
}

export function DistributionBandwidth({ session, reportAccessFailure, preview }) {
  return preview ? <PreviewBandwidth preview={preview}/> : <LiveBandwidth {...{ session, reportAccessFailure }}/>;
}
