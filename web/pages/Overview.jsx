import { desktop as desktopCompiled } from "../extensions/builtin.mjs";
import { hasAction } from "../shell/capabilities.mjs";
import React, { useCallback, useEffect, useState } from "react";
import {
  Activity, ArchiveArrowUp, ArrowRight, Bell, CircleAlert, ClipboardCheck, Eye, KeyRound,
  ListTodo, Monitor, Plus, Wifi, WifiOff, Wrench,
} from "lucide-react";
import { AtomicText } from "../shared/AtomicText.jsx";
import { StatusBadge } from "../shared/StatusBadge.jsx";
import { usePagedCollection } from "../shared/usePagedCollection.mjs";
import { canAccessConsoleRoute, consoleHref, parseConsoleRoute } from "../shell/route.mjs";
import { alertHref, alertTitle } from "./alerts-logs-data.mjs";
import { components } from "../extensions/components.jsx";
const { CreateProposal } = components;
import { ReleaseWizard } from "./releases/ReleaseWizard.jsx";
import { SetupCodePreview } from "./SetupCodePreview.jsx";
import {
  loadHighAlerts, loadOverviewAttendance, loadOverviewCanary, loadOverviewHealth, loadOverviewRecovery,
  loadOverviewShadow, loadPendingEnrollments, loadRunningReleases, releaseProgress,
} from "./overview-data.mjs";
import "./overview.css";

const healthMetrics = [
  ["total", "设备总数", Monitor],
  ["online", "在线", Wifi],
  ["offline", "离线", WifiOff],
  ["error", "异常", CircleAlert],
  ["maintenance", "维护中", Wrench],
];

const number = value => value.toLocaleString("zh-CN");
const date = new Intl.DateTimeFormat("zh-CN", { dateStyle: "short", timeStyle: "medium", hour12: false });

function useOverviewRead(load, { scopeGeneration, enabled = true, reportAccessFailure }) {
  const source = useCallback((_, signal) => load(signal), [load]);
  const state = usePagedCollection({ scopeGeneration, source, enabled });
  const error = state.error;
  useEffect(() => {
    if (error?.status === 401) reportAccessFailure?.(401);
  }, [error, reportAccessFailure]);
  return state;
}

function ReadSection({ state, children }) {
  if (state.loading) return <p className="shared-notice" role="status">正在加载…</p>;
  if (state.error) return <div className="shared-notice shared-notice--error" role="alert">
    暂不可用 <button className="ops-quiet-button" type="button" onClick={state.retry}>重试</button>
  </div>;
  return state.data ? children(state.data) : null;
}

function LinkButton({ href, children }) {
  return href && <a className="overview-link" href={href}>{children}<ArrowRight aria-hidden="true" size={15}/></a>;
}

function HealthBand({ state, showDevices }) {
  return <section className="panel overview-card" aria-labelledby="overview-health">
    <header className="overview-card-heading">
      <h2 id="overview-health"><Activity aria-hidden="true" size={19}/>设备健康</h2>
      {state.data && <div className="overview-rate">
        <span>整体在线率</span>
        <strong>{state.data.onlineRate === null ? "暂无" : state.data.onlineRate.toFixed(1) + "%"}</strong>
      </div>}
    </header>
    <ReadSection state={state}>{data => <>
      {data.onlineRate !== null && <progress max="100" value={data.onlineRate} aria-label="整体在线率"/>}
      <div className="overview-health-metrics">
        {healthMetrics.map(([key, label, Icon]) => {
          const metric = <><Icon size={18} aria-hidden="true"/><span>{label}</span><strong title={number(data[key])}>{number(data[key])}</strong></>;
          const href = showDevices && consoleHref("devices", null, key === "total" ? {} : { status: key });
          return href ? <a key={key} href={href} className="overview-health-metric" data-state={key} aria-label={label + " " + number(data[key])}>
            {metric}
          </a> : <div key={key} className="overview-health-metric" data-state={key}>{metric}</div>;
        })}
      </div>
    </>}</ReadSection>
  </section>;
}

function WorkQueues({ queues }) {
  const work = queues.flatMap(({ label, Icon, state, summarize }) => {
    if (!state.data || state.loading || state.error) return [];
    const item = summarize(state.data);
    return item.count > 0 ? [{ label, Icon, ...item }] : [];
  });
  const total = work.reduce((sum, item) => sum + item.count, 0);
  const failures = queues.filter(({ state }) => state.error);
  const loading = queues.some(({ state }) => state.loading || !state.error && !state.data);
  const sampled = queues.some(({ state }) => !state.loading && !state.error && state.data?.truncated);
  return <section className="panel overview-card" aria-labelledby="overview-work">
    <header className="overview-card-heading">
      <h2 id="overview-work" tabIndex={-1}><ListTodo size={18} aria-hidden="true"/>当前待处置</h2>
      <span className="overview-work-count" data-active={total > 0}>{number(total)} 项待处置</span>
    </header>
    {work.length > 0 && <ul className="work-list">{work.map(({ label, Icon, detail, domain, status, href }) =>
      <li className="work-item" key={label}>
        <span className="tile-icon"><Icon size={16} aria-hidden="true"/></span>
        <div className="overview-work-copy"><h3>{label}</h3><p className="overview-secondary">{detail}</p></div>
        <StatusBadge domain={domain} status={status}/>
        <a className="overview-action overview-work-link" href={href}>前往处理<ArrowRight size={14} aria-hidden="true"/></a>
      </li>)}</ul>}
    {loading && <p className="overview-secondary" role="status">正在读取待处置队列…</p>}
    {failures.map(({ label, state }) => <div className="shared-notice shared-notice--error" role="alert" key={label}>
      <span>{label}暂不可用</span>
      <button className="overview-action" type="button" aria-label={`重试 ${label}`} onClick={state.retry}>重试</button>
    </div>)}
    {!loading && failures.length === 0 && total === 0 && <p className="overview-work-empty">当前视角暂无可处置事项</p>}
    {sampled && <p className="overview-secondary">部分队列仅统计已核对的记录。</p>}
  </section>;
}

export function Overview({ session, changeURL, reportAccessFailure, openRemotePicker }) {
  const { identity, capabilities, version: scopeGeneration } = session;
  const [action, setAction] = useState("");
  const allowed = (view, tab) => canAccessConsoleRoute(parseConsoleRoute(consoleHref(view, tab)), session);
  const canListDevices = allowed("devices");
  const canReadReleases = allowed("release");
  const canReadEnrollment = allowed("enrollment", "register");
  const canReadRecovery = capabilities?.recovery === true && allowed("recovery");
  const canReadShadow = capabilities?.shadow_oncall === true && allowed("shadow");
  const canReadCanary = capabilities?.canary === true && allowed("canary");
  const canReadMonitor = hasAction(identity, "device.monitor.read");
  const options = { scopeGeneration, reportAccessFailure };
  const health = useOverviewRead(loadOverviewHealth, { ...options, enabled: canReadMonitor });
  const enrollments = useOverviewRead(loadPendingEnrollments, { ...options, enabled: canReadEnrollment });
  const attendance = useOverviewRead(loadOverviewAttendance, { ...options, enabled: canReadReleases });
  const recovery = useOverviewRead(loadOverviewRecovery, { ...options, enabled: canReadRecovery });
  const shadow = useOverviewRead(loadOverviewShadow, { ...options, enabled: canReadShadow });
  const canary = useOverviewRead(loadOverviewCanary, { ...options, enabled: canReadCanary });
  const alerts = useOverviewRead(loadHighAlerts, { ...options, enabled: canReadMonitor });
  const releases = useOverviewRead(loadRunningReleases, { ...options, enabled: canReadReleases });
  const canCreateRelease = hasAction(identity, "release.create") && canReadReleases && releases.data?.canWrite === true && !releases.error;
  const canCreateRecovery = hasAction(identity, "governance.recovery.write") && canReadRecovery;
  const canOpenRecovery = canCreateRecovery && canListDevices;
  const canRemote = desktopCompiled && hasAction(identity, "remote_desktop.session.manage") && canListDevices && openRemotePicker;
  const canOpenCode = hasAction(identity, "setup.issue") && allowed("enrollment", "fast");
  const closeAction = () => setAction("");
  const closeRelease = () => { closeAction(); releases.retry(); };
  const queues = [
    canReadEnrollment && { label: "待审批注册", Icon: ClipboardCheck, state: enrollments, summarize: data => ({
      count: data.pending, detail: `${number(data.pending)} 条待审批`, domain: "enrollment", status: "pending",
      href: consoleHref("enrollment", "register", { status: "pending" }),
    }) },
    canReadReleases && { label: "安装值守", Icon: Wrench, state: attendance, summarize: data => ({
      count: data.waiting + data.attending, detail: `${number(data.waiting)} 条待接管 · ${number(data.attending)} 条接管中或待对账`,
      domain: "releaseBatchDevice", status: data.waiting ? "needs_attended" : "attending",
      href: data.target ? consoleHref("release", "software", { task_id: data.target.task_id, batch_id: data.target.batch_id,
        attendance: data.waiting ? "needs_attended" : "attending" }) : consoleHref("release", "software"),
    }) },
    canReadRecovery && { label: "恢复提案", Icon: Activity, state: recovery, summarize: data => ({
      count: data.approval + data.reconciliation, detail: `${number(data.approval)} 条待审批 · ${number(data.reconciliation)} 条待对账`,
      domain: data.approval ? "recoveryProposal" : "recoveryExecution", status: data.approval ? "proposed" : "effect_unknown",
      href: consoleHref("recovery", null, { id: data.approvalId ?? data.reconciliationId }),
    }) },
    canReadShadow && { label: "影子待研判告警", Icon: Bell, state: shadow, summarize: data => ({
      count: data.count, detail: `${number(data.count)} 条未完成研判`, domain: "shadow", status: "actionable",
      href: consoleHref("shadow", "events", { id: data.id }),
    }) },
    canReadCanary && { label: "Canary 观察中", Icon: Eye, state: canary, summarize: data => ({
      count: data.count, detail: `${number(data.count)} 项观察中`, domain: "canary", status: "observing",
      href: consoleHref("canary", null, { id: data.id }),
    }) },
  ].filter(Boolean);

  return <section className="operations-overview" aria-labelledby="overview-title">
    <header className="overview-heading">
      <div>
        <h1 id="overview-title">运维总览</h1>
        <p>设备健康、待处置队列与发布动态</p>
      </div>
      {(canCreateRelease || canOpenRecovery || canOpenCode || canRemote) && <div className="overview-actions" aria-label="快捷操作">
        {canCreateRelease && <button type="button" className="overview-action" onClick={() => setAction("release")}>
          <Plus size={17} aria-hidden="true"/>新建升级任务</button>}
        {canOpenCode && <button type="button" className="overview-action" onClick={() => setAction("setup")}>
          <KeyRound size={17} aria-hidden="true"/>生成装机安全码</button>}
        {canOpenRecovery && <button type="button" className="overview-action" onClick={() => setAction("recovery")}>
          <Activity size={17} aria-hidden="true"/>发起故障恢复</button>}
        {canRemote && <button type="button" className="overview-action" onClick={() => openRemotePicker()}>
          <Monitor size={17} aria-hidden="true"/>快速连接远程桌面
        </button>}
      </div>}
    </header>

    {canReadMonitor && <HealthBand state={health} showDevices={canListDevices}/>}

    {queues.length > 0 && <WorkQueues queues={queues}/>}

    <div className="overview-streams">
      {canReadMonitor && <section className="panel overview-card" aria-labelledby="overview-alerts">
        <header className="overview-card-heading">
          <h2 id="overview-alerts"><Bell size={18} aria-hidden="true"/>最近高危告警 Top 5</h2>
          {allowed("alerts", "alerts") && <LinkButton href={consoleHref("alerts", "alerts")}>告警中心</LinkButton>}
        </header>
        <ReadSection state={alerts}>{data => data.rows.length ? <ul className="overview-event-list">{data.rows.map(row =>
          <li key={row.id}>
            <div>
              <strong>{allowed("alerts", "alerts") ? <a href={alertHref(row.id)}>{alertTitle(row)}</a> : alertTitle(row)}</strong>
              <span className="overview-alert-level">{row.severity === "critical" ? "严重" : "高危"}</span>
            </div>
            <p className="overview-event-meta">
              <AtomicText value={row.device_id} copyable={false}/>
              <time dateTime={row.timestamp}>{date.format(new Date(row.timestamp))}</time>
            </p>
          </li>)}</ul> : <p className="shared-notice">当前范围暂无高危告警。</p>}</ReadSection>
      </section>}

      {canReadReleases && <section className="panel overview-card" aria-labelledby="overview-releases">
        <header className="overview-card-heading">
          <h2 id="overview-releases"><ArchiveArrowUp size={18} aria-hidden="true"/>活跃升级任务进度</h2>
          <LinkButton href={consoleHref("release", "software", { status: "running" })}>升级与下发</LinkButton>
        </header>
        <ReadSection state={releases}>{data => data.rows.length ? <>
          <ul className="overview-event-list">{data.rows.map(task => {
            const progress = releaseProgress(task);
            return <li key={task.task_id}>
              <div><a href={consoleHref("release", "software", { task_id: task.task_id })}>{task.name || "升级任务"}</a>
                <StatusBadge domain="releaseTask" status={task.status}/></div>
              <div className="overview-event-meta">
                <AtomicText value={task.task_id} copyable={false}/>
                <span>{!progress ? "进度暂不可用" : progress.total === 0 ? "暂无设备" :
                  `${number(progress.terminal)} / ${number(progress.total)} 台已结束`}</span>
              </div>
              {progress?.percent != null && <progress value={progress.percent} max="100" aria-label="任务设备进度"/>}
            </li>;
          })}</ul>
          {data.total > data.rows.length && <p className="overview-secondary">显示最近 {data.rows.length} 项，共 {number(data.total)} 项活跃任务</p>}
        </> : <p className="shared-notice">当前范围暂无进行中的任务。</p>}</ReadSection>
      </section>}
    </div>
    {action === "release" && canCreateRelease && <ReleaseWizard {...{ session, reportAccessFailure }}
      close={closeRelease} lookup={closeRelease} created={receipt => {
        closeAction();
        changeURL(consoleHref("release", "software", { task_id: receipt.task_id }));
      }}/>}
    {action === "recovery" && canOpenRecovery && <CreateProposal {...{ session, reportAccessFailure }} canSubmit={canCreateRecovery}
      onClose={closeAction} reconcile={recovery.retry} onDone={record => {
        closeAction();
        changeURL(consoleHref("recovery", null, { id: record.id }));
      }}/>}
    {action === "setup" && canOpenCode && <SetupCodePreview key={scopeGeneration} {...{ session, reportAccessFailure }}
      close={closeAction} showCredentials={allowed("enrollment", "credentials")}/>}
  </section>;
}
