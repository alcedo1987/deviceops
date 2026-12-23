import { hasAction } from "../../shell/capabilities.mjs";
import React, { useCallback, useEffect, useState } from "react";
import { Plus } from "lucide-react";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { RoundSelect, selectOptions } from "../../shared/RoundSelect.jsx";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { usePagedCollection } from "../../shared/usePagedCollection.mjs";
import { consoleTabs } from "../../shell/navigation.mjs";
import { consoleHref } from "../../shell/route.mjs";
import { ConfigDeploymentBoundary, ConfigDeploymentWorkspace } from "./ConfigDeploymentWorkspace.jsx";
import { DeferredReleaseWorkspace } from "./DeferredReleaseWorkspace.jsx";
import { OTAWorkspace } from "./OTAWorkspace.jsx";
import { ReleaseDetail, ReleaseTable, useReleaseAccess } from "./ReleaseDetail.jsx";
import { ReleaseWizard } from "./ReleaseWizard.jsx";
import { TaskDeviceProgress } from "./TaskDeviceProgress.jsx";
import { readReleaseListWindow, releaseKinds } from "./release-client.mjs";
import "./releases.css";
import "./release-list.css";

const statuses = {
  "": "全部状态", draft: "草稿", running: "执行中", paused: "已暂停", completed: "已完成", cancelled: "已取消",
};
const href = (params = {}) => consoleHref("release", "software", params);
const isCount = value => Number.isSafeInteger(value) && value >= 0;
const calendar = new Intl.DateTimeFormat("zh-CN", { dateStyle: "short" });
const clock = new Intl.DateTimeFormat("zh-CN", { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });

function ReleaseHeading({ children }) {
  return <header className="rp-release-heading">
    <div>
      <h1 id="rp-title">升级与下发</h1>
      <p>管理软件、配置与系统制品的分发任务。</p>
    </div>
    {children}
  </header>;
}

function ReleaseTabs({ session, activeTab }) {
  const tabs = consoleTabs("release", session);
  return tabs.length > 1 && <nav className="rp-release-tabs" aria-label="升级与下发页签">
    {tabs.map(tab => <a key={tab.href} href={tab.href} aria-current={tab.tab === activeTab ? "page" : undefined}>{tab.label}</a>)}
  </nav>;
}

function ReleaseUpdated({ value }) {
  if (typeof value !== "string" || value.startsWith("0001-") || !Number.isFinite(Date.parse(value))) return "—";
  const date = new Date(value);
  const day = calendar.format(date);
  const time = clock.format(date);
  const yesterday = new Date();
  yesterday.setDate(yesterday.getDate() - 1);
  const relative = day === calendar.format(new Date()) ? "今天" : day === calendar.format(yesterday) ? "昨天" : day;
  return <time className="rp-release-updated" dateTime={value} title={day + " " + time}>
    <span>{relative}</span><span>{time}</span>
  </time>;
}

function ReleaseList({ params, session, changeURL, reportAccessFailure }) {
  const collection = usePagedCollection({ listKey: "release-tasks", source: readReleaseListWindow,
    scopeGeneration: session.version, filters: { status: params.status, q: params.q, org_node_id: params.org_node_id } });
  const appliedQuery = params.q || "";
  const [search, setSearch] = useState({ applied: appliedQuery, value: appliedQuery });
  if (search.applied !== appliedQuery) setSearch({ applied: appliedQuery, value: appliedQuery });
  const query = search.applied === appliedQuery ? search.value : appliedQuery;
  const keyword = query.trim();
  const [wizard, setWizard] = useState(false);
  const filter = useCallback((key, value, replace = false) => {
    const next = { ...params };
    if (value) next[key] = value;
    else delete next[key];
    const destination = href(next);
    if (destination) changeURL?.(destination, replace);
  }, [params, changeURL]);
  useEffect(() => {
    if (keyword === appliedQuery) return;
    const timer = setTimeout(() => filter("q", keyword, true), 260);
    return () => clearTimeout(timer);
  }, [appliedQuery, filter, keyword]);
  useReleaseAccess(collection.error, reportAccessFailure);
  const canWrite = hasAction(session.identity, "release.create") && collection.data?.canWrite === true;

  function close() {
    setWizard(false);
    collection.retry();
  }

  const columns = [
    { key: "name", header: "任务名称", renderCell: task => <div className="rp-release-name">
      <a href={href({ task_id: task.task_id })}>{task.name || task.task_id}</a>
      <AtomicText value={task.task_id} copyable={false}/>
    </div> },
    { key: "file_name", header: "软件包与升级类型", renderCell: row => {
      const name = row.file_name || "文件名称未登记";
      const kind = Object.hasOwn(releaseKinds, row.upgrade_kind) ? row.upgrade_kind : "";
      return <div className="rp-release-file">
        <span className="rp-release-file-name" title={name}>{name}</span>
        <div className="rp-release-file-meta">
          <span className="rp-release-kind" data-kind={kind}>
            {kind === "device_agent" ? "DeviceAgent 自升级" : releaseKinds[kind] || "类型未登记"}
          </span>
          <code title={row.artifact_version || undefined}>{row.artifact_version || "版本未登记"}</code>
        </div>
      </div>;
    } },
    { key: "scope", header: "覆盖范围", atomic: true, renderCell: row => isCount(row.total_devices) ?
      <span>{row.total_devices.toLocaleString("zh-CN")} 台设备</span> : "—" },
    { key: "status", header: "状态", renderCell: row => <StatusBadge domain="releaseTask" status={row.status}/> },
    { key: "progress", header: "安装进度", renderCell: task => <TaskDeviceProgress task={task}/> },
    { key: "updated_at", header: "更新时间", renderCell: row => <ReleaseUpdated value={row.updated_at}/> },
    { key: "actions", header: "操作", renderCell: task => <a className="rp-release-details-link"
      href={href({ task_id: task.task_id })}>查看详情</a> },
  ];

  return <section className="rp-release-list-page" aria-labelledby="rp-title">
    <ReleaseHeading>{canWrite && <button type="button" className="rp-release-create" onClick={() => setWizard(true)}>
      <Plus size={15} aria-hidden="true"/>新建升级任务
    </button>}</ReleaseHeading>
    <div className="rp-release-help">
      <span>软件升级类型</span>
      <details>
        <summary aria-label="软件升级类型说明">?</summary>
        <p>业务软件用于更新终端应用。DeviceAgent 自升级会更新终端管理代理，可能短暂断连。
          草稿进度为 0%。百分比按已结束设备（成功、失败或取消）占目标总数计算。</p>
      </details>
    </div>
    <ReleaseTabs session={session} activeTab="software"/>
    <section className="panel rp-release-list" aria-labelledby="rp-release-list-title">
      <h2 id="rp-release-list-title">升级任务列表</h2>
      <form className="rp-release-filters" role="search" onSubmit={event => {
        event.preventDefault();
        filter("q", keyword);
      }}>
        <RoundSelect className="rp-release-status-filter" label="筛选发布状态" value={params.status || ""}
          onChange={value => filter("status", value)} options={selectOptions(statuses)}/>
        <label className="rp-release-search">
          <span className="shared-sr-only">搜索升级任务</span>
          <input type="search" placeholder="搜索任务名称、制品或编号" value={query} maxLength={80}
            onChange={event => setSearch({ applied: appliedQuery, value: event.target.value })}/>
        </label>
      </form>
      {params.org_node_id && <p className="rp-note">发布列表按账号授权范围显示。此入口的组织条件未应用到列表。</p>}
      {collection.capped && <p className="rp-note">关键词仅搜索最近 500 项已授权任务。可先选择任务状态缩小范围。</p>}
      <ReleaseTable name="升级任务" collection={collection} columns={columns} idKey="task_id" empty="当前范围暂无符合筛选条件的升级任务。"/>
    </section>
    {wizard && canWrite && <ReleaseWizard {...{ session, reportAccessFailure }} close={close} lookup={close}
      created={receipt => { setWizard(false); changeURL?.(href({ task_id: receipt.task_id })); }}/>}
  </section>;
}

export function ReleasePage({ tab = "software", params = {}, session, onRemoteDesktop, changeURL, reportAccessFailure }) {
  if (tab === "config") return <div className="rp-release-list-page">
    <ReleaseHeading/>
    <ReleaseTabs session={session} activeTab={tab}/>
    <ConfigDeploymentBoundary key={JSON.stringify([session.version, params.config_task_id])}>
      <ConfigDeploymentWorkspace live={session.modules?.terminalConfig === true} {...{ params, session, changeURL, reportAccessFailure }}/>
    </ConfigDeploymentBoundary>
  </div>;
  if (tab === "ota") return <div className="rp-release-list-page">
    <ReleaseHeading/>
    <ReleaseTabs session={session} activeTab={tab}/>
    {session.modules?.ota ? <OTAWorkspace key={JSON.stringify([session.version, params.ota_task_id])}
      {...{ params, session, changeURL, reportAccessFailure }}/> : <DeferredReleaseWorkspace session={session}/>}
  </div>;
  if (params.task_id) return <div className="rp-release-list-page">
    <ReleaseDetail key={JSON.stringify([session.version, params.task_id, params.batch_id])}
      {...{ params, session, reportAccessFailure, onRemoteDesktop }}
      tabs={<ReleaseTabs session={session} activeTab={tab}/>}/>
  </div>;
  return <ReleaseList key={session.version} {...{ params, session, changeURL, reportAccessFailure }}/>;
}
