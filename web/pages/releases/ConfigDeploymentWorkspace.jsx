import { hasAction, operationStartAction } from "../../shell/capabilities.mjs";
import React, { useEffect, useState } from "react";
import { FileCog, SlidersHorizontal } from "lucide-react";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { consoleHref } from "../../shell/route.mjs";
import { ConfigDeploymentDetail } from "./ConfigDeploymentDetail.jsx";
import { ConfigDeploymentWizard } from "./ConfigDeploymentWizard.jsx";
import { ReleaseTable, useReleaseAccess } from "./ReleaseDetail.jsx";
import { configKinds, readConfigList } from "./config-deployment-client.mjs";
import "./config-deployment.css";

const href = params => consoleHref("release", "config", params);
const configCatalog = consoleHref("files", "published", { purpose: "business_config" });
const cards = [
  { kind: "runtime_parameters", icon: SlidersHorizontal, description: "从参数字典或模板选择下发项，按设备核对当前值与目标值。" },
  { kind: "business_config", icon: FileCog, description: "按档案登记路径选择制品或编辑内容，核对摘要与可见差异。" },
];

function ConfigTaskList({ params, session, changeURL, reportAccessFailure }) {
  const kind = params.config_kind || "";
  const page = Number(params.config_page || 1);
  const [pageSize, setPageSize] = useState(10);
  const [result, setResult] = useState(null);
  const [refresh, setRefresh] = useState(0);
  const [wizard, setWizard] = useState(null);
  const identity = JSON.stringify([session.version, kind, page, pageSize, refresh]);
  useEffect(() => {
    const controller = new AbortController();
    readConfigList({ page, pageSize, filters: { kind } }, controller.signal).then(data => {
      if (!controller.signal.aborted) setResult({ identity, data });
    }).catch(error => {
      if (!controller.signal.aborted) setResult({ identity, error });
    });
    return () => controller.abort();
  }, [identity, kind, page, pageSize]);
  const current = result?.identity === identity ? result : null;
  useReleaseAccess(current?.error, reportAccessFailure);
  const data = current?.data;
  const canCreate = hasAction(session.identity, "config.preview") && hasAction(session.identity, "config.preview.read") && data?.canWrite && data?.allowPreviews;
  const canCreateKind = kind => canCreate && (kind !== "business_config" ||
    hasAction(session.identity, "config.confirm") && hasAction(session.identity, operationStartAction("config_file_deploy")));
  const collection = { page, pageSize, total: data?.total, items: data?.items ?? [], error: current?.error,
    loading: !current, retry: () => setRefresh(value => value + 1), changePage: next => {
      setPageSize(next.pageSize);
      changeURL(href({ ...(kind ? { config_kind: kind } : {}), ...(next.page > 1 ? { config_page: next.page } : {}) }));
    } };
  const details = id => href({ ...(kind ? { config_kind: kind } : {}), config_task_id: id });
  const columns = [
    { key: "task_id", header: "任务编号", renderCell: row => <a href={details(row.task_id)}><AtomicText value={row.task_id} copyable={false}/></a> },
    { key: "kind", header: "类型", renderCell: row => configKinds[row.kind] },
    { key: "reason", header: "下发原因" },
    { key: "counts", header: "可见设备", renderCell: row => Object.values(row.counts).reduce((sum, value) => sum + value, 0) },
    { key: "created_at", header: "创建时间", renderCell: row => Number.isFinite(Date.parse(row.created_at)) ?
      <time dateTime={row.created_at}>{new Date(row.created_at).toLocaleString("zh-CN", { hour12: false })}</time> : "—" },
  ];
  return <section className="rp-config-workspace" aria-labelledby="rp-config-title">
    <h2 id="rp-config-title">配置下发任务</h2>
    <div className="rp-config-cards">
      {cards.map(({ kind: cardKind, icon: Icon, description }) => <article className="panel rp-config-card" key={cardKind}>
        <div className="rp-config-card-heading"><Icon size={19} aria-hidden="true"/><h3>{configKinds[cardKind]}</h3></div>
        <p>{description}</p>
        {canCreateKind(cardKind) && <button type="button" className="rp-config-button" onClick={() => setWizard(cardKind)}>新建{configKinds[cardKind]}任务</button>}
      </article>)}
    </div>
    <section className="panel rp-release-list rp-config-table" aria-labelledby="rp-config-task-list-title">
      <div className="rp-config-list-heading"><h3 id="rp-config-task-list-title">任务列表</h3>
        <label>任务类型<select value={kind} onChange={event => changeURL(href(event.target.value ? { config_kind: event.target.value } : {}))}>
          <option value="">全部类型</option>{Object.entries(configKinds).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
        </select></label>
      </div>
      <ReleaseTable name="配置下发任务" {...{ collection, columns }} idKey="task_id" empty="当前范围暂无配置下发任务。"/>
    </section>
    {wizard && canCreateKind(wizard) && <ConfigDeploymentWizard kind={wizard} close={() => setWizard(null)} {...{ reportAccessFailure, session }}
      created={id => { setWizard(null); changeURL(details(id)); }}/>}
  </section>;
}

export function ConfigDeploymentWorkspace({ live, params, session, changeURL, reportAccessFailure }) {
  if (!live) return <section className="panel rp-config-workspace rp-config-disabled" aria-labelledby="rp-config-title">
    <h2 id="rp-config-title">配置下发任务</h2><p>当前工作台未启用配置下发。</p><a href={configCatalog}>查看配置制品</a>
  </section>;
  return params.config_task_id ? <ConfigDeploymentDetail key={params.config_task_id} {...{ params, session, reportAccessFailure }}/> :
    <ConfigTaskList {...{ params, session, changeURL, reportAccessFailure }}/>;
}

export class ConfigDeploymentBoundary extends React.Component {
  state = { unavailable: false };
  static getDerivedStateFromError() { return { unavailable: true }; }
  render() {
    return this.state.unavailable ? <section className="panel rp-config-disabled" role="alert">
      <h2>配置下发暂不可用</h2><a href={href({})}>返回配置任务列表</a>
    </section> : this.props.children;
  }
}
