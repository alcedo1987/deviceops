import { desktop as desktopCompiled } from "../../extensions/builtin.mjs";
import { OperationActionDialog } from "../../operations/OperationAction.jsx";
import { operationDraftAction, operationDraftCandidate } from "../../operations/operation-intents.mjs";
import { hasDeviceAction } from "../../shell/capabilities.mjs";
import React, { useCallback, useEffect, useId, useRef, useState } from "react";
import { Activity, ArrowLeft, Download, Monitor, Pencil, RefreshCw, Workflow } from "lucide-react";
import {
  listLabelValues, readControlledDeviceLabels, readDeviceDetail, readDeviceGrouping,
  readDeviceNetwork, readDeviceStats, readDeviceTerminal, request, updateDeviceLabel,
} from "../../management-client.mjs";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { DataTable } from "../../shared/DataTable.jsx";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { RoundSelect } from "../../shared/RoundSelect.jsx";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { deviceOrganizationBreadcrumbs, devicePlatformLabel, loadOrganizationDevices } from "../../shared/organization-client.mjs";
import { normalizePage } from "../../shared/pagination.mjs";
import { consoleTabs } from "../../shell/navigation.mjs";
import { consoleHref } from "../../shell/route.mjs";
import { deviceObservability, formatObservationTime } from "./observability.mjs";
import { molePermissions, moleScopeSignal, readMoleTelemetry } from "./mole-client.mjs";
import { useDeviceReading as useReading } from "./use-device-reading.mjs";
import { components } from "../../extensions/components.jsx";
const { CreateProposal } = components;
import { DeviceActivity, DeviceBatches } from "./DeviceHistory.jsx";
import DeviceRunning from "./DeviceRunning.jsx";
import { DeviceTerminalFiles } from "./DeviceTerminalFiles.jsx";
import "../organization.css";
import "./device-detail.css";

const missing = "未采集";
const emptyRows = Object.freeze([]);
const rows = value => Array.isArray(value) ? value : emptyRows;
const isAccessFailure = error => error?.status === 401 || error?.status === 403;
const featureNames = {
  capability_manifest_v1: "能力清单", heartbeat_basic: "基础心跳", heartbeat_metrics: "心跳遥测",
  status_report: "状态上报", inventory_basic: "硬件与系统清单", network_info: "网络信息",
  command_reboot: "受控重启", config_apply: "配置应用", command_app_upgrade: "应用升级命令",
  release_download: "发布制品下载", release_install_silent: "静默安装", release_install_attended: "人工接管安装",
  p2p_config: "P2P 配置应用", remote_desktop_vnc: "远程桌面（VNC）",
  resource_telemetry: "运行状态采集（资源监控）", mole_telemetry_v1: "Mole 扩展遥测", auto_reboot_enabled: "定时受控重启",
  process_inventory: "运行进程采集",
  android_remote_assistance: "Android 远程协助", command_firmware: "固件升级命令",
};
async function findOrganization(deviceID, signal) {
  const pageSize = 50;
  let projectNames;
  const read = async (url, readSignal) => {
    const envelope = await request(url, readSignal);
    projectNames = envelope.result.organization_project_names;
    return envelope;
  };
  for (let page = 1; page <= 20; page++) {
    const result = await loadOrganizationDevices({ keyword: deviceID, page, pageSize }, signal, read);
    const device = result.items.find(item => item.id === deviceID);
    if (device) return { device, paths: [...new Set(deviceOrganizationBreadcrumbs(device, projectNames))] };
    if (page * pageSize >= result.total || signal.aborted) break;
  }
  return null;
}

function DevicePath({ organization }) {
  if (organization.error) return <ReadFailure read={organization} label="组织路径"/>;
  if (organization.loading) return <p className="dd-muted">正在读取组织路径…</p>;
  if (!organization.data?.paths.length) return <p className="dd-muted">未取得组织路径</p>;
  return <ul className="dd-paths" aria-label="组织路径">{organization.data.paths.map(path =>
    <li key={path}>{path}</li>)}</ul>;
}

function ReadFailure({ read, label }) {
  return <p role="alert" className="dd-read-error">
    <span>{label}暂不可读取。</span> <button type="button" onClick={read.retry}>重试</button>
  </p>;
}

function DetailHeader({ device, snapshot, organization, tab, canRemote, canPull, canRecover, canReboot, onReboot, onRecover, onRemoteDesktop, onRefresh, refreshing, syntheticTelemetry }) {
  const online = device.status === "online";
  const collectedAt = formatObservationTime(snapshot.collectedAt);
  const platform = [devicePlatformLabel(device.platform), snapshot.architecture].filter(Boolean).join(" · ");
  return <header className="dd-header">
    <div className="dd-header-top">
      <a href={consoleHref("devices")} className="dd-back"><ArrowLeft size={15} aria-hidden="true"/>返回设备列表</a>
      {tab === "running" && <div className="dd-snapshot" role="status" data-offline={device.status === "offline" || undefined}>
        <Activity size={13} aria-hidden="true"/>
        <span>{syntheticTelemetry ? "原型合成快照" : refreshing ? "正在读取采集状态…" : collectedAt ?
          <><StatusBadge domain="deviceObservability" status={snapshot.availability}/> <span className="dd-time">{collectedAt}</span></> :
          "暂无运行状态采集"}</span>
      </div>}
    </div>
    <div className="dd-heading">
      <div className="dd-heading-main">
        <div className="dd-heading-title">
          <h1><AtomicText value={device.id} copyLabel="复制完整设备 ID"/></h1>
          <StatusBadge domain="device" status={device.status}/>
          <span className="dd-platform">{platform}</span>
        </div>
        {device.name && device.name !== device.id && <p className="dd-name">{device.name}</p>}
        <DevicePath organization={organization}/>
      </div>
      <div className="dd-actions" aria-label="设备操作">
        {canRemote && onRemoteDesktop && <button type="button" className="dd-primary" disabled={!online}
          title={online ? undefined : "当前设备不在线"} onClick={() => onRemoteDesktop(device)}>
          <Monitor size={15} aria-hidden="true"/>远程桌面
        </button>}
        {canReboot && <button type="button" data-testid="reboot-device" onClick={onReboot}>重启设备</button>}
        {canRecover && <button type="button" onClick={onRecover}><Activity size={15} aria-hidden="true"/>发起故障恢复</button>}
        {canPull && (device.status === "offline" ?
          <button type="button" disabled title="设备离线，暂无法拉取文件"><Download size={15} aria-hidden="true"/>拉取文件</button> :
          <a href={consoleHref("devices", "terminal-files", { device_id: device.id })}><Download size={15} aria-hidden="true"/>拉取文件</a>)}
        {tab === "running" ? <button type="button" disabled={refreshing} onClick={onRefresh}>
          <RefreshCw size={15} aria-hidden="true"/>刷新运行状态
        </button> : <a href={consoleHref("devices", "running", { device_id: device.id })}><RefreshCw size={15} aria-hidden="true"/>刷新运行状态</a>}
      </div>
    </div>
  </header>;
}

function EditLabels({ deviceID, labels, close, saved, onFailure }) {
  const fieldId = useId();
  const read = useReading(deviceID, readControlledDeviceLabels, onFailure);
  const dictionary = rows(read.data?.keys).filter(item => item.controlled === true && item.locked !== true &&
    !labels.some(label => label.key === item.key && label.locked === true));
  const [selection, setSelection] = useState(null);
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const writing = useRef(null);
  useEffect(() => () => writing.current?.abort(), []);
  const key = selection?.key ?? "";
  const valueRead = useReading(selection, signal => listLabelValues(key, signal), onFailure);
  const values = rows(valueRead.data);
  async function save(event) {
    event.preventDefault();
    if (writing.current || !values.includes(value)) return;
    const controller = new AbortController();
    writing.current = controller;
    setError(null);
    setBusy(true);
    try {
      await updateDeviceLabel(deviceID, { key, value, source: "manual" }, controller.signal);
      if (!controller.signal.aborted) saved();
    } catch (failure) {
      if (controller.signal.aborted) return;
      onFailure(failure);
      setError(failure.status === 400 ? "标签值未通过受控字典校验。请重新读取字典。" : "标签更新暂未完成，请核对后重试。");
    } finally {
      if (writing.current === controller) writing.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  return <Overlay open title="编辑单设备受控标签" subtitle={deviceID} onClose={() => { if (!busy) close(); }}
    className="dd-label-dialog">
    {read.loading && <p className="dd-muted" role="status">正在读取受控标签字典…</p>}
    {read.error && <ReadFailure read={read} label="受控标签字典"/>}
    {read.data && !dictionary.length && <p className="dd-muted">当前没有可编辑的受控标签。</p>}
    {dictionary.length > 0 && <form className="dd-label-form" onSubmit={save}>
      <label><span id={fieldId + "-key"}>标签键</span>
      <RoundSelect labelledBy={fieldId + "-key"} value={key} disabled={busy} required onChange={next => {
        setSelection(next ? { key: next } : null);
        setValue("");
        setError(null);
      }} options={[{ value: "", label: "选择标签键" }, ...dictionary.map(item => ({ value: item.key, label: item.key }))]}/></label>
      <label><span id={fieldId + "-value"}>标签值</span>
      <RoundSelect labelledBy={fieldId + "-value"} value={value} disabled={busy || !values.length} required onChange={setValue}
        options={[{ value: "", label: "选择标签值" }, ...values.map(value => ({ value, label: value }))]}/></label>
      {valueRead.loading && <p className="dd-muted" role="status">正在读取标签候选值…</p>}
      {valueRead.error && <ReadFailure read={valueRead} label="标签候选值"/>}
      {valueRead.data && !values.length && <p className="dd-muted">此标签键暂无候选值。</p>}
      {error && <p className="dd-read-error" role="alert">{error} <button type="button" onClick={() => {
        setValue("");
        setError(null);
        valueRead.retry();
      }}>重新读取字典</button></p>}
      <div className="dd-actions dd-label-footer"><button type="button" disabled={busy} onClick={close}>取消</button>
        <button type="submit" className="dd-primary" disabled={busy || !values.includes(value)}>{busy ? "正在保存…" : "保存标签"}</button>
      </div>
    </form>}
  </Overlay>;
}

const featureColumns = [
  { key: "name", header: "能力", renderCell: ({ id }) => <div className="dd-feature-name">
    <strong>{Object.hasOwn(featureNames, id) ? featureNames[id] : "其他能力"}</strong>
    <AtomicText value={id} copyable={false}/>
  </div> },
  { key: "status", header: "状态", renderCell: ({ status, tone }) =>
    <span className="dd-capability-badge" data-tone={tone}>{status}</span> },
];

function CapabilityTab({ device, organization, canEdit, onFailure, onSaved, preview }) {
  const grouping = useReading(device.id, signal => readDeviceGrouping(device.id, signal), onFailure);
  const [editing, setEditing] = useState(false);
  const [paging, setPaging] = useState(normalizePage);
  const capability = device.capabilities;
  const sample = preview?.deviceID === device.id && rows(preview.features).length > 0;
  const features = sample ? preview.features :
    [...new Set(rows(capability?.supported_features).filter(feature => typeof feature === "string" && feature))]
      .map(id => ({ id, status: "已上报", tone: "reported" }));
  const { page, pageSize } = paging;
  const labels = rows(grouping.data?.labels);
  const tags = rows(grouping.data?.tags);
  return <div className="dd-pane dd-capability-grid">
    <section className="dd-panel" aria-labelledby="dd-labels-title">
      <div className="dd-section-title">
        <h2 id="dd-labels-title">设备标识与组织</h2>
        <a className="dd-back" href={consoleHref("organization", "tree")}><Workflow size={15} aria-hidden="true"/>查看组织树</a>
      </div>
      <dl className="dd-identity">
        <div><dt>设备标识</dt><dd><AtomicText value={device.id} copyLabel="复制设备标识"/></dd></div>
        <div><dt>组织路径</dt><dd><DevicePath organization={organization}/></dd></div>
        <div><dt>设备标签</dt><dd>
          {grouping.loading && <p className="dd-muted" role="status">正在读取设备标签…</p>}
          {grouping.error && <ReadFailure read={grouping} label="设备标签"/>}
          {grouping.data && !labels.length && !tags.length && <p className="dd-muted">当前设备尚无标签。</p>}
          {!!labels.length && <ul className="dd-tags" aria-label="受控标签">{labels.map(item =>
            <li key={item.key}><span>{item.key} = </span><strong>{item.value}</strong>
              {item.locked === true && <span className="dd-lock">已锁定</span>}</li>)}</ul>}
          {!!tags.length && <ul className="dd-tags" aria-label="自由标签">{tags.map(item => <li key={item.tag}>{item.tag}</li>)}</ul>}
        </dd></div>
      </dl>
      {canEdit && grouping.data && <div className="dd-actions"><button type="button" onClick={() => setEditing(true)}>
        <Pencil size={14} aria-hidden="true"/>编辑单设备受控标签
      </button></div>}
      {editing && canEdit && <EditLabels deviceID={device.id} labels={labels} close={() => setEditing(false)} onFailure={onFailure}
        saved={() => { setEditing(false); grouping.retry(); onSaved(); }}/>}
    </section>
    <section className="dd-panel dd-feature-panel" aria-labelledby="dd-capability-title">
      <div className="dd-section-title">
        <h2 id="dd-capability-title">能力清单</h2>
        <div className="dd-capability-tags">
          <span className="dd-capability-phase">Phase 1 · 能力清单</span>
          {sample && <span className="dd-capability-phase dd-capability-sample">原型合成数据</span>}
        </div>
      </div>
      <p className="dd-muted">终端启动后自动上报本机支持的功能与系统权限状态，用于操作前预检。</p>
      {!sample && (capability?.proto_version || capability?.firmware_version) && <dl className="dd-manifest">
        <div><dt>协议版本</dt><dd>{capability.proto_version || missing}</dd></div>
        <div><dt>固件版本</dt><dd>{capability.firmware_version || missing}</dd></div>
      </dl>}
      <DataTable name="设备能力清单" rows={features.slice((page - 1) * pageSize, page * pageSize)}
        columns={featureColumns} empty="当前设备未上报能力清单。"/>
      {features.length > 10 && <Pagination listKey="能力清单" numbered {...paging} total={features.length} onChange={setPaging}/>}
    </section>
  </div>;
}

function DeviceDetailSurface({ deviceID, tab, session, onRemoteDesktop, changeURL, reportAccessFailure, preview }) {
  const [revision, setRevision] = useState(0);
  const [unavailable, setUnavailable] = useState(false);
  const [recovering, setRecovering] = useState(false);
  const [rebooting, setRebooting] = useState(false);
  const handleFailure = useCallback(error => {
    if (isAccessFailure(error)) reportAccessFailure?.(error.status);
    if (error?.status === 404) setUnavailable(true);
  }, [reportAccessFailure]);
  const key = !unavailable ? `${deviceID}:${revision}` : null;
  const detail = useReading(key, signal => readDeviceDetail(deviceID, signal), handleFailure);
  const device = detail.data;
  const ready = device ? key : null;
  const running = tab === "running" && ready;
  const syntheticTelemetry = preview?.running === true && deviceID === "AND-BUS-018";
  const moleAccess = molePermissions({ actions: device?.allowed_actions });
  const moleReadKey = running && !syntheticTelemetry && moleAccess.read ? running : null;
  const mole = useReading(moleReadKey, signal => readMoleTelemetry(deviceID, moleScopeSignal(signal, session)), error => {
    if (error?.status === 401) reportAccessFailure?.(401);
  });
  const path = useReading(ready, signal => findOrganization(deviceID, signal), error => {
    if (isAccessFailure(error)) handleFailure(error);
  });
  const terminal = useReading(running || null, signal => readDeviceTerminal(deviceID, signal), handleFailure);
  const stats = useReading(hasDeviceAction(session.identity, device, "device.monitor.read") ? running || null : null, signal => readDeviceStats(deviceID, signal), handleFailure);
  const network = useReading(running || null, signal => readDeviceNetwork(deviceID, signal), handleFailure);
  const refresh = () => setRevision(value => value + 1);
  const snapshot = deviceObservability(device, terminal.data, stats.data, network.data);
  if (unavailable || !device) return <section className="dd-panel" aria-labelledby="dd-loading-title">
    <a href={consoleHref("devices")} className="dd-back"><ArrowLeft size={16} aria-hidden="true"/>返回设备列表</a>
    <h1 id="dd-loading-title">设备详情</h1>
    {unavailable ? <p role="status" className="dd-muted">设备不可见或已不存在。</p> : detail.error
      ? <ReadFailure read={detail} label="设备详情"/> : <p role="status" className="dd-muted">正在读取设备详情…</p>}
  </section>;
  const canReboot = hasDeviceAction(session.identity, device, "device.reboot") &&
    hasDeviceAction(session.identity, device, operationDraftAction("reboot"));
  const canRemote = desktopCompiled && hasDeviceAction(session.identity, device, "remote_desktop.session.manage");
  const canPull = session.modules.terminalFilePull && hasDeviceAction(session.identity, device, "terminal_file.create") &&
    hasDeviceAction(session.identity, device, "terminal_file.listing.read") && hasDeviceAction(session.identity, device, "terminal_file.read");
  const canEdit = hasDeviceAction(session.identity, device, "catalog.write") && hasDeviceAction(session.identity, device, "device.label.read");
  const canRecover = hasDeviceAction(session.identity, device, "governance.recovery.write") &&
    session.capabilities?.recovery === true && session.modules.businessJarvis;
  const tabs = consoleTabs("devices", session, { device_id: deviceID });
  return <section className="dd-detail">
    <DetailHeader {...{ device, snapshot, tab, canRemote, canPull, canRecover, canReboot, onRemoteDesktop, syntheticTelemetry }} organization={path}
      onReboot={() => setRebooting(true)} onRecover={() => setRecovering(true)} onRefresh={refresh}
      refreshing={terminal.loading || stats.loading || network.loading || mole.loading}/>
    <nav className="organization-tabs" aria-label="设备管理页签">
      {tabs.map(item => <a key={item.href} href={item.href} aria-current={item.tab === tab ? "page" : undefined}>{item.label}</a>)}
    </nav>
    {tab === "running" && <DeviceRunning {...{ device, snapshot, terminal, stats, network, mole, moleAccess, session,
      revision, reportAccessFailure }} preview={preview?.running}/>}
    {tab === "batches" && <DeviceBatches deviceID={deviceID} scope={session.version} onFailure={handleFailure}/>}
    {tab === "activity" && <DeviceActivity identity={session.identity} device={device} deviceID={deviceID} scope={session.version} onFailure={handleFailure}/>}
    {tab === "capabilities" && <CapabilityTab {...{ device, canEdit }} organization={path} onFailure={handleFailure}
      onSaved={path.retry} preview={preview?.capabilities}/>}
    {tab === "terminal-files" && <DeviceTerminalFiles {...{ device, session, reportAccessFailure }} canWrite={canPull} preview={preview?.files}/>}
    {rebooting && canReboot && <OperationActionDialog title="重启设备" close={() => setRebooting(false)}
      candidate={operationDraftCandidate("reboot.device", { devices: [deviceID], input: { force: false } })}/>}
    {recovering && canRecover && <CreateProposal {...{ session, reportAccessFailure }} initialDevice={path.data?.device ?? { ...device, organization_path: [] }}
      onClose={() => setRecovering(false)} reconcile={refresh} onDone={record => {
        setRecovering(false);
        changeURL(consoleHref("recovery", null, { id: record.id }));
      }}/>}
  </section>;
}

export function DeviceDetail({ deviceID, tab = "running", ...props }) {
  return <DeviceDetailSurface key={JSON.stringify([deviceID, props.session.version])} {...{ deviceID, tab, ...props }}/>;
}
