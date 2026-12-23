import React, { useId, useLayoutEffect, useRef, useState } from "react";
import {
  BatteryCharging, Cpu, Ellipsis, FileText, Gauge, HardDrive, MemoryStick,
  Monitor, Network, Server, Shield, TriangleAlert,
} from "lucide-react";
import { DataTable } from "../../shared/DataTable.jsx";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { consoleHref } from "../../shell/route.mjs";
import { adjacentNetworkRate, bootRuntimeLabel, formatBytes, formatObservationTime, formatUptime } from "./observability.mjs";
import { MoleDesktop, MoleExpiredNotice, MoleHealthNote, MolePower, MoleProcesses, MoleReadNotice, MoleResource } from "./DeviceMole.jsx";
import { useMoleFreshness } from "./use-mole-freshness.mjs";
import "./device-running.css";

const missing = "未采集";
const empty = Object.freeze([]);
const gibibyte = 1024 ** 3;
const sources = { available: "采集正常", partial: "部分采集", stale: "历史快照", unavailable: missing };
const connections = { CELLULAR: "蜂窝网络", WIFI: "无线局域网", ETHERNET: "有线局域网" };
const formatNumber = new Intl.NumberFormat("zh-CN", { maximumFractionDigits: 1 }).format;
const percent = value => Number.isFinite(value) ? `${formatNumber(value)}%` : missing;
const mbps = bytesPerSecond => bytesPerSecond * 8 / 1_000_000;
const yesNo = value => value == null ? missing : value ? "是" : "否";

// The offline prototype comparison explicitly opts in to these AND-BUS-018 samples.
const prototypeSample = Object.freeze({
  health: 92, uptime: 677022, cpuPercent: 28, cpuModel: "Snapdragon", cpuCount: 8, temperature: 59, load: 2.24,
  memoryPercent: 61, memoryTotal: 8 * gibibyte, swap: 0.3, diskPercent: 87.5, diskTotal: 128 * gibibyte,
  battery: 72, batteryHealth: 91, latency: 29, lanIP: "bus-east-18", connection: "CELLULAR",
  rate: { rx: 2_325_000, tx: 437_500 }, remoteMode: "无人值守",
  agentVersion: "2.8.3", firmware: "UP1A.231", faults: 0, heartbeat: "10:34:38",
  cpuHistory: [22, 30, 20, 36, 24, 40, 26, 36, 28, 34, 20, 32, 28],
  memoryHistory: [56, 63, 54, 68, 58, 71, 59, 68, 61, 66, 54, 64, 61],
  rxHistory: [15, 20, 14, 23, 17, 26, 18, 23, 19, 22, 14, 21, 18.6],
  txHistory: [5.5, 3.2, 4.9, 3.5, 4.5, 2.1, 4.2, 2.5, 3.8, 4.5, 1.6, 3.8, 3.5],
});

const prototypeProcesses = [
  ["DeviceAgent", "终端管理服务", 96, 3.1, 2350, true],
  ["Bus Validator", "车载刷卡与校验", 203, 7.5, 2831, true],
  ["system_server", "Android 框架服务", 289, 3.4, 1520],
  ["surfaceflinger", "图形合成", 97, 2.2, 911],
  ["zygote64", "应用进程派生", 71, 0.4, 655],
  ["com.android.systemui", "系统界面", 146, 1.0, 1652],
  ["netd", "系统网络管理", 31, 0.5, 840],
  ["audioserver", "音频调度", 22, 0.2, 902],
  ["cameraserver", "扫码相机服务", 42, 0.3, 906],
  ["keystore2", "本机密钥服务", 27, 0.2, 796],
  ["vold", "存储卷管理", 24, 0.2, 556],
  ["statsd", "系统统计采样", 33, 0.3, 1012],
  ["com.android.nfc", "读卡与 NFC 服务", 64, 0.4, 2041],
].map(([name, hint, memory, cpu, pid, core]) => ({ name, hint, memory, cpu, pid, core }));

function Phase({ version = 2, children }) {
  return <span className="dd-running-phase" data-phase={version}>Phase {version} · {children}</span>;
}

function Chip({ tone = "neutral", children }) {
  return <span className="dd-running-chip" data-tone={tone}>{children}</span>;
}

function Tile({ title, icon: Icon, badge, phases, context, children, className = "" }) {
  return <article className={`dd-running-tile ${className}`}>
    <header className="dd-running-tile-heading">
      <h2><span className="dd-running-icon"><Icon size={15} aria-hidden="true"/></span>{title}</h2>
      {badge}
    </header>
    <div className="dd-running-measurements">{children}</div>
    <footer className="dd-running-tile-footer">
      <div className="dd-running-context">{context.map((value, index) =>
        value != null && value !== false ? <span key={index}>{value}</span> : null)}</div>
      <div className="dd-running-phases">{phases}</div>
    </footer>
  </article>;
}

function Metric({ value, unit }) {
  return <div className="dd-running-metric" data-missing={value == null || undefined}>
    <strong>{value ?? missing}</strong>{value != null && unit && <span>{unit}</span>}
  </div>;
}

function Chart({ label, viewBox = "0 0 208 44", className = "", children }) {
  return <svg className={`dd-running-chart ${className}`} viewBox={viewBox}
    preserveAspectRatio="none" role="img" aria-label={label}>{children}</svg>;
}

function Ring({ value, label }) {
  return <Chart label={label} className="dd-running-ring" viewBox="0 0 72 72">
    <circle cx="36" cy="36" r="30" fill="#f1e6fc"/>
    <circle cx="36" cy="36" r="21" fill="#faf6ff"/>
    <circle cx="36" cy="36" r="25" className="dd-running-ring-track"/>
    <circle cx="36" cy="36" r="25" pathLength="100" strokeDasharray={`${value} 100`}
      transform="rotate(-90 36 36)" className="dd-running-ring-value"/>
    <path d="m26 37 6 0 4-8 4 14 3-6h5" className="dd-running-line"/>
  </Chart>;
}

function GridLines() {
  return <path className="dd-running-chart-grid" d="M0 4H208 M0 16H208 M0 28H208 M0 40H208"/>;
}

function CPUBars({ history }) {
  if (!history.length) return null;
  const unit = 208 / history.length;
  return <Chart label="CPU 使用率趋势">
    <GridLines/>
    {history.map((value, index) => Array.from({ length: 10 }, (_, segment) => <rect key={`${index}-${segment}`}
      x={index * unit + 1} y={40 - segment * 3.7} width={Math.min(14, unit * 0.67)} height="2.6" rx=".7"
      className="dd-running-chart-bar" data-level={segment >= Math.ceil(value / 10) ? "empty" :
        segment >= 7 ? "high" : index === history.length - 1 ? "current" : "normal"}/>))}
  </Chart>;
}

function curve(values, max) {
  const points = values.map((value, index) => [208 * index / (values.length - 1), 41 - value / max * 37]);
  return points.reduce((path, [x, y], index) => {
    if (!index) return `M0 ${y}`;
    const [previousX, previousY] = points[index - 1];
    const middle = (previousX + x) / 2;
    return `${path} C${middle} ${previousY} ${middle} ${y} ${x} ${y}`;
  }, "");
}

function Trend({ label, values, second, max = 100, area = false }) {
  const fill = useId();
  if (values.length < 2) return null;
  const path = curve(values, max);
  return <Chart label={label}>
    <GridLines/>
    {area && <>
      <defs><linearGradient id={fill} x1="0%" x2="0%" y1="0%" y2="100%">
        <stop stopColor="#a27ad7" stopOpacity=".34"/><stop offset="100%" stopColor="#a27ad7" stopOpacity=".025"/>
      </linearGradient></defs>
      <path d={`${path} L208 44H0Z`} fill={`url(#${fill})`}/>
    </>}
    <path d={path} className="dd-running-line"/>
    {second?.length > 1 && <path d={curve(second, max)} className="dd-running-line dd-running-line-secondary"/>}
  </Chart>;
}

function SpaceBars({ used }) {
  if (used == null) return null;
  return <Chart label={`磁盘占用 ${percent(used)}`}>
    {Array.from({ length: 26 }, (_, index) => <rect key={index} x={2 + index * 8} y="11" width="5" height="22" rx="2"
      className="dd-running-chart-bar" data-level={index >= Math.round(used * 26 / 100) ? "empty" :
        used >= 85 ? "high" : "normal"}/>)}
  </Chart>;
}

function HeartbeatTrace() {
  return <Chart label="合成心跳趋势" viewBox="0 0 208 14" className="dd-running-chart-micro">
    <path className="dd-running-chart-grid" d="M0 7H208"/>
    <path className="dd-running-line dd-running-line-secondary" d="M0 7H29l5-4 5 8 5-4H82l5-4 5 8 5-4h48l5-4 5 8 5-4h48"/>
  </Chart>;
}

function RemoteConnector() {
  return <div className="dd-running-connector" aria-hidden="true">
    <span><Monitor size={14}/></span><i/><span><Shield size={14}/></span><i/><span><Network size={14}/></span>
  </div>;
}

function validPercent(value) {
  return Number.isFinite(value) && value >= 0 && value <= 100;
}

// Keep the final consecutive run. Gaps and source changes are meaningful.
function recentHistory(samples, metric) {
  const result = [];
  const source = samples.at(-1)?.source;
  for (let index = samples.length - 1; index >= 0 && result.length < 13; index--) {
    const sample = samples[index];
    if (!sample || !source || sample.source !== source || !validPercent(sample[metric])) break;
    result.unshift(sample[metric]);
  }
  return result;
}

function rateHistory(samples) {
  const rx = [];
  const tx = [];
  for (let index = samples.length - 1; index > 0 && rx.length < 13; index--) {
    const rate = adjacentNetworkRate([samples[index - 1], samples[index]]);
    if (!rate) break;
    rx.unshift(mbps(rate.rx));
    tx.unshift(mbps(rate.tx));
  }
  return { rx, tx };
}

function TelemetryTiles({ device, snapshot, history, demo, trusted }) {
  const value = demo ? prototypeSample : snapshot;
  const cpuHistory = demo ? value.cpuHistory : recentHistory(history, "cpu_percent");
  const memoryHistory = demo ? value.memoryHistory : recentHistory(history, "memory_percent");
  const networkHistory = demo ? { rx: value.rxHistory, tx: value.txHistory } : rateHistory(history);
  const diskUsed = value.diskPercent != null && value.diskTotal != null ? value.diskTotal * value.diskPercent / 100 : null;
  const diskFree = diskUsed == null ? null : value.diskTotal - diskUsed;
  const diskPercent = demo ? Math.round(value.diskPercent) : value.diskPercent;
  const connection = Object.hasOwn(connections, value.connection) ? connections[value.connection] : missing;
  const offline = device.status === "offline";
  const heartbeat = formatObservationTime(device.last_heartbeat);
  const features = Array.isArray(device.capabilities?.supported_features) ? device.capabilities.supported_features : empty;
  const remoteFeatures = [
    features.includes("remote_desktop_vnc") && "远程桌面（VNC）",
    features.includes("android_remote_assistance") && "Android 远程协助",
  ].filter(Boolean);
  const system = [value.osName, value.osVersion, value.architecture].filter(Boolean).join(" ");
  const memoryTotal = formatBytes(value.memoryTotal);
  const diskTotal = formatBytes(value.diskTotal);
  const agentVersion = device.agent_version;
  const firmware = device.capabilities?.firmware_version || device.firmware;
  const health = trusted?.health;

  return <>
    <Tile icon={Gauge} title="综合健康度" className="dd-running-health"
      badge={demo ? <Chip tone="green">良好</Chip> : <StatusBadge domain="device" status={device.status}/>}
      context={demo ? [<strong>关键服务运行正常</strong>, `运行 ${formatUptime(value.uptime)}`, <Chip>{value.cpuModel}</Chip>] :
        [<strong>{bootRuntimeLabel(value.uptime, offline || value.telemetryAvailability === "stale")}</strong>,
          `清单 · ${sources[value.inventoryAvailability]}`,
          `遥测 · ${sources[value.telemetryAvailability]}`, system || null]}
      phases={<><Phase version={1}>运行时长</Phase>{demo && <Phase>健康评分</Phase>}</>}>
      <div className="dd-running-graphic">
        {demo || health ? <Metric value={demo ? value.health : health.score} unit="分"/> :
          <div className="dd-running-metric" data-missing><strong>健康评分暂未采集 · Phase 2</strong></div>}
        {demo && <Ring value={value.health} label={`综合健康度 ${value.health} 分`}/>}
        {health?.score != null && <Ring value={health.score} label={`综合健康度 ${health.score} 分`}/>}
      </div>
      {health && <MoleHealthNote health={health}/>}
    </Tile>
    <Tile icon={Cpu} title="CPU" badge={<Chip>{demo ? `${value.temperature} °C` : value.cpuCount != null ? `${value.cpuCount} 核` : missing}</Chip>}
      context={[value.cpuModel, demo && `${value.cpuCount} 核 · 平均负载 ${value.load}`]}
      phases={<><Phase version={1}>使用率</Phase><Phase>温度 / 负载</Phase></>}>
      <Metric value={validPercent(value.cpuPercent) ? formatNumber(value.cpuPercent) : null} unit="%"/>
      <CPUBars history={cpuHistory}/>
      {trusted && <MoleResource group={trusted.resources} field="cpu_bp"/>}
    </Tile>
    <Tile icon={MemoryStick} title="内存"
      badge={<Chip tone={demo ? "green" : "neutral"}>{demo ? "压力正常" : memoryTotal ?? missing}</Chip>}
      context={demo ? ["4.9 / 8 GB 已用", `交换 ${value.swap} GB`] : [memoryTotal && `总容量 ${memoryTotal}`]}
      phases={<><Phase version={1}>使用率</Phase><Phase>压力 / 交换</Phase></>}>
      <Metric value={validPercent(value.memoryPercent) ? formatNumber(value.memoryPercent) : null} unit="%"/>
      <Trend label="内存使用率趋势" values={memoryHistory} area/>
      {trusted && <MoleResource group={trusted.resources} field="memory_bp"/>}
    </Tile>
    <Tile icon={HardDrive} title="可用空间" badge={diskTotal && <Chip>{demo ? "128 GB" : diskTotal} 总容量</Chip>}
      context={[diskUsed != null && (demo ? "112 GB 已用" : `约 ${formatBytes(diskUsed)} 已用`),
        diskPercent != null && <Chip tone={diskPercent >= 85 ? "red" : "green"}>占用 {percent(diskPercent)}</Chip>]}
      phases={<Phase version={1}>空间用量</Phase>}>
      <Metric value={demo ? diskFree / gibibyte : diskFree == null ? null : `约 ${formatBytes(diskFree)}`} unit={demo ? "GB" : undefined}/>
      <SpaceBars used={diskPercent}/>
      {trusted && <MoleResource group={trusted.resources} field="disk_bp"/>}
    </Tile>
    <Tile icon={Network} title="网络与 P2P" badge={<Chip>{demo ? "蜂窝" : connection}</Chip>}
      context={demo ? [<strong className="dd-running-up">↑ {mbps(value.rate.tx)} Mbps</strong>, `LAN ${value.lanIP}`,
        `RTT ${value.latency} ms`] : [
        value.rate && <strong className="dd-running-up">↑ {formatNumber(mbps(value.rate.tx))} Mbps</strong>,
        value.lanIP && `LAN ${value.lanIP}`, value.publicIP && `公网 ${value.publicIP}`,
        `快照 · ${sources[value.networkAvailability]}`, value.received != null && `累计接收 ${formatBytes(value.received)}`,
        value.sent != null && `累计发送 ${formatBytes(value.sent)}`, `计量 / 漫游 ${yesNo(value.metered)} / ${yesNo(value.roaming)}`,
      ]}
      phases={<><Phase version={1}>链路 / 字节计数</Phase><Phase>速率 / RTT</Phase></>}>
      <Metric value={value.rate ? formatNumber(mbps(value.rate.rx)) : null} unit="Mbps ↓"/>
      <Trend label="网络上下行速率趋势" values={networkHistory.rx} second={networkHistory.tx}
        max={Math.max(8, ...networkHistory.rx, ...networkHistory.tx) * 1.12}/>
    </Tile>
    <Tile icon={BatteryCharging} title="电源 / 外设" badge={demo && <Chip>外接电源</Chip>}
      context={demo ? ["充电 4.3 W", `电池健康度 ${value.batteryHealth}%`] : trusted ? [] : ["电源、外设和温度状态暂未采集"]}
      phases={!trusted && <Phase>电池 / 外设自检</Phase>}>
      {trusted ? <MolePower groups={trusted.power_peripherals}/> : <div className="dd-running-graphic">
        <Metric value={demo ? value.battery : null} unit="%"/>
        {demo && <Ring value={value.battery} label={`电池电量 ${value.battery}%`}/>}
      </div>}
    </Tile>
    <Tile icon={Monitor} title="图形会话与远程协助"
      badge={demo ? <Chip tone="green">已就绪</Chip> : !trusted && <Chip>会话状态{missing}</Chip>}
      context={demo ? ["远程桌面（VNC）", "远程协助已开放，可发起两步预检。"] :
        [remoteFeatures.length ? remoteFeatures.join(" · ") : "未上报远程协助能力", !trusted && "GPU 未采集"]}
      phases={<><Phase version={1}>远程能力</Phase>{!trusted && <Phase>桌面会话</Phase>}</>}>
      {demo ? <div className="dd-running-desktop"><strong>已解锁</strong><span>{value.remoteMode}</span></div> :
        trusted ? <MoleDesktop group={trusted.desktop}/> : <Metric value={null}/>}
      {!trusted && <RemoteConnector/>}
    </Tile>
    <Tile icon={Server} title="DeviceAgent 服务"
      badge={<Chip tone={demo ? "green" : "neutral"}>{demo ? "心跳正常" : offline ? "末次快照" : "最近心跳"}</Chip>}
      context={demo ? [`Agent ${value.agentVersion}`, `固件 ${value.firmware}`, `故障 ${value.faults}`] :
        [agentVersion && `Agent ${agentVersion}`, firmware && `固件 ${firmware}`]}
      phases={<Phase version={1}>心跳 / 版本 / 故障</Phase>}>
      {demo ? <>
        <Metric value="22" unit="秒前心跳"/>
        <HeartbeatTrace/>
        <div className="dd-running-service"><span>mTLS 恢复通道</span><Chip>当前平台未启用</Chip></div>
      </> : <div className="dd-running-desktop">
        {heartbeat ? <time dateTime={device.last_heartbeat}>{heartbeat}</time> : <strong>{missing}</strong>}
      </div>}
    </Tile>
  </>;
}

function ProcessPanel({ device, demo, activityHref }) {
  const titleId = useId();
  const [all, setAll] = useState(false);
  const [query, setQuery] = useState("");
  const [page, setPage] = useState({ page: 1, pageSize: 10 });
  const [dialog, setDialog] = useState(null);
  const logSummary = useRef(null);
  const search = query.trim().toLowerCase();
  const visible = demo ? prototypeProcesses.filter(process => (all || process.core) &&
    `${process.name} ${process.hint} ${process.pid}`.toLowerCase().includes(search)) : empty;
  const offset = (page.page - 1) * page.pageSize;
  const selected = dialog?.process;
  const showLogs = dialog?.view === "logs";
  useLayoutEffect(() => {
    if (showLogs) logSummary.current?.focus();
  }, [showLogs]);
  const close = () => setDialog(null);
  const related = activityHref ?? consoleHref("devices", "activity", { device_id: device.id }, "#alerts");
  const columns = [
    { key: "name", header: "名称", renderCell: row => <div className="dd-running-process-name" data-core={row.core || undefined}>
      <strong>{row.name}</strong><small>{row.hint}</small></div> },
    { key: "memory", header: "内存", renderCell: row => <span className="dd-running-mono">{row.memory} MB</span> },
    { key: "cpu", header: "% CPU", renderCell: row => <div className="dd-running-process-meter">
      <span className="dd-running-mono">{row.cpu.toFixed(1)}%</span>
      <span className="dd-running-process-track"><span style={{ width: `${row.cpu}%` }}/></span>
    </div> },
    { key: "state", header: "状态 / 能耗", renderCell: row => <div className="dd-running-process-state">
      <Chip tone="blue">运行中</Chip><small>能耗{row.cpu >= 25 ? "高" : row.cpu >= 7 ? "中" : "低"}</small>
    </div> },
    { key: "pid", header: "PID", renderCell: row => <span className="dd-running-mono">{row.pid}</span> },
    { key: "action", header: "操作", renderCell: row => <button type="button" className="dd-running-more"
      aria-haspopup="dialog"
      aria-label={`${row.name} 的操作`} title={`${row.name} 的操作`} onClick={() => setDialog({ process: row, view: "menu" })}>
      <Ellipsis size={16} aria-hidden="true"/>
    </button> },
  ];
  return <section className="dd-panel dd-running-processes" aria-labelledby={titleId}>
    <header><h2 id={titleId}>运行中进程与关键服务</h2><Phase>端侧进程采集扩展</Phase></header>
    <div className="dd-running-process-toolbar">
      <div className="dd-running-segmented" role="group" aria-label="进程筛选">
        {[[false, "核心业务与代理"], [true, "全部进程"]].map(([showAll, label]) => <button type="button" key={label}
          aria-pressed={all === showAll} disabled={!demo} onClick={() => {
            setAll(showAll);
            setPage(current => ({ ...current, page: 1 }));
          }}>{label}</button>)}
      </div>
      <input type="search" aria-label="搜索进程" placeholder="搜索进程名称或 PID" value={query} disabled={!demo}
        onChange={event => { setQuery(event.target.value); setPage(current => ({ ...current, page: 1 })); }}/>
      {demo && <Chip tone="purple">原型合成数据</Chip>}
    </div>
    <DataTable name="进程" columns={columns} rows={visible.slice(offset, offset + page.pageSize)} idKey="pid" showEmptyTable
      empty={demo ? "没有符合条件的进程。" : "当前未采集终端进程数据。"}/>
    {demo && <Pagination listKey="进程" {...page} total={visible.length} onChange={setPage} numbered/>}
    {selected && demo && <Overlay open onClose={close} className="dd-running-process-dialog"
      title={showLogs ? `${selected.name} · 进程日志` : selected.name}
      subtitle={showLogs ? `${device.id} · 合成快照 · ${prototypeSample.heartbeat}` : `${device.id} · PID ${selected.pid}`}>
      {showLogs ? <div className="dd-running-process-log">
        <p ref={logSummary} tabIndex={-1}>进程快照 · PID {selected.pid} · 运行中</p>
        <ul><li><time className="dd-running-mono">{prototypeSample.heartbeat}</time><Chip tone="blue">运行中</Chip>
          <span>{selected.hint}</span></li></ul>
      </div> : <div className="dd-running-process-menu">
        <button type="button" onClick={() => setDialog({ process: selected, view: "logs" })}>
          <FileText size={16} aria-hidden="true"/>查看进程日志
        </button>
        {related && <a href={related} onClick={close}><TriangleAlert size={16} aria-hidden="true"/>定位关联告警</a>}
      </div>}
      <footer className="dd-running-dialog-footer"><button type="button" onClick={close}>关闭</button></footer>
    </Overlay>}
  </section>;
}

export default function DeviceRunning({ device, snapshot, terminal, stats, network, mole, moleAccess, session, revision,
  reportAccessFailure, preview = false, activityHref }) {
  const collecting = terminal.loading || stats.loading || network.loading || mole?.loading;
  const history = Array.isArray(stats.data?.samples) ? stats.data.samples : empty;
  const demo = preview === true && device.id === "AND-BUS-018";
  const moleExpired = useMoleFreshness(mole?.data);
  const trusted = moleExpired ? null : mole?.data;
  const sourcesToRead = [
    ["终端硬件信息", terminal], ["历史遥测", stats], ["网络快照", network],
  ];
  return <div className="dd-pane dd-running" data-offline={device.status === "offline" && !demo || undefined}>
    {demo && <p className="dd-notice" role="status">原型合成数据 · 本页运行状态使用固定合成快照。</p>}
    {device.status === "offline" && snapshot.collectedAt && !demo &&
      <p className="dd-notice" role="status">设备当前离线，显示最后收到的快照。</p>}
    {collecting && <p className="dd-muted" role="status">正在读取运行状态…</p>}
    {sourcesToRead.map(([name, read]) => read.error && <p className="dd-read-error" role="alert" key={name}>
      <span>{name}暂不可读取。</span> <button type="button" onClick={read.retry}>重试</button>
    </p>)}
    {!demo && mole && <MoleReadNotice read={mole} label="Mole 遥测"/>}
    {!demo && moleExpired && <MoleExpiredNotice label="Mole 遥测" retry={mole.retry}/>}
    <section className="dd-running-grid" aria-label="设备运行状态" aria-busy={collecting}>
      <TelemetryTiles {...{ device, snapshot, history, demo, trusted }}/>
    </section>
    {demo ? <ProcessPanel key={device.id} {...{ device, demo, activityHref }}/> :
      moleAccess?.readProcesses || moleAccess?.manageProcesses ?
        <MoleProcesses key={device.id} {...{ device, session, revision, reportAccessFailure }} access={moleAccess}/> :
        <section className="dd-panel dd-running-processes" aria-label="运行中进程与关键服务">
          <header><h2>运行中进程与关键服务</h2></header><p className="dd-muted">当前未采集终端进程数据。</p>
        </section>}
  </div>;
}
