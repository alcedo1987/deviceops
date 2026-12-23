import React from "react";
import { Activity, ArrowRight, Eye, Monitor, Pencil, Plus, ShieldCheck } from "lucide-react";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { consoleHref } from "../../shell/route.mjs";
import { formatObservationTime } from "../devices/observability.mjs";
import { incidentSource } from "./incident-data.mjs";
import "./incident-detail.css";

const associations = [
  { key: "recovery_id", label: "恢复提案", projection: "recovery", view: "recovery", domain: "recoveryProposal", Icon: Activity },
  { key: "canary_id", label: "Canary 评审", projection: "canary", view: "canary", domain: "canary", Icon: ShieldCheck },
  { key: "shadow_id", label: "影子值守", projection: "shadow_oncall", view: "shadow", tab: "events", domain: "shadow", Icon: Eye },
];

function AssociationCard({ association, record, context, onAssociate, canOpenAssociated }) {
  const { key, label, view, tab, domain, Icon } = association;
  const href = record && consoleHref(view, tab, { id: record.id }, context);
  const actionLabel = `${record ? "修改" : "关联"}${key === "canary_id" ? " " : ""}${label}${record ? "关联" : ""}`;
  return <article className="incident-association">
    <h4><Icon size={15} aria-hidden="true"/>{label}</h4>
    {record ? <>
      <strong>{record.title || <AtomicText value={record.id} copyable={false}/>}</strong>
      <StatusBadge domain={domain} status={record.state}/>
      {href && canOpenAssociated?.(href) !== false &&
        <a href={href} className="incident-detail-link" aria-label={record.state + " · " + record.id}>
          查看详情<ArrowRight size={14} aria-hidden="true"/>
        </a>}
    </> : <p className="incident-detail-muted">待关联</p>}
    {onAssociate && <button type="button" className="incident-association-action"
      aria-label={actionLabel} onClick={() => onAssociate(key)}>
      {record ? <Pencil size={14} aria-hidden="true"/> : <Plus size={14} aria-hidden="true"/>}
      {record ? "更改关联" : "关联"}
    </button>}
  </article>;
}

function DiagnosticLogs({ rows }) {
  return <section className="panel incident-detail-card">
    <header className="incident-detail-row">
      <h3>诊断日志</h3>
      <span className="incident-detail-count">{rows.length} 条</span>
    </header>
    <p className="incident-detail-muted">最近 7 天，最多 20 条。</p>
    {rows.length ? <ol className="incident-detail-logs" aria-label="诊断日志">
      {rows.map(log => {
        const timestamp = formatObservationTime(log.timestamp);
        return <li key={log.id}>
          <time dateTime={timestamp ? log.timestamp : undefined}>{timestamp || "—"}</time>
          <StatusBadge domain="deviceLog" status={log.severity}/>
          <div className="incident-detail-log-content">
            {log.type && <span className="incident-detail-muted">{log.type}</span>}
            <span>{log.message || "—"}</span>
          </div>
        </li>;
      })}
    </ol> : <p className="incident-detail-empty">当前设备暂无诊断日志。</p>}
  </section>;
}

export function IncidentDetail({ detail, canWrite, onAssociate, onRemoteDesktop, canOpenAssociated }) {
  const { incident, device, diagnostic_logs: logs, agentSource } = detail;
  const context = "#incident-" + incident.id;
  const deviceDestination = consoleHref("devices", "running", { device_id: device.id }, context);
  const deviceHref = deviceDestination && canOpenAssociated?.(deviceDestination) !== false ? deviceDestination : undefined;
  const activity = formatObservationTime(device.last_device_activity);
  const updated = formatObservationTime(incident.updated_at);
  const online = device.status === "online";
  return <div className="incident-detail-stack">
    <article className="panel incident-detail-card">
      <header className="incident-detail-header">
        <div className="incident-detail-overline">
          <AtomicText value={incident.id} copyable={false}/>
          <span>{agentSource?.label ?? incidentSource(incident)}</span>
          {agentSource?.href && canOpenAssociated?.(agentSource.href) === true &&
            <a href={agentSource.href} className="incident-detail-link">返回 Agent 调查</a>}
        </div>
        <div className="incident-detail-row">
          <h2>{incident.title}</h2>
          <span className="incident-detail-count">修订 {incident.revision}</span>
        </div>
        <div className="incident-detail-meta">
          <Monitor size={15} aria-hidden="true"/>
          <AtomicText value={device.id} href={deviceHref} copyable={false}/>
          {updated && <span className="incident-detail-muted">更新于 <time dateTime={incident.updated_at}>{updated}</time></span>}
        </div>
      </header>
      {incident.summary && <p className="incident-detail-summary">{incident.summary}</p>}
      <div className="incident-detail-device">
        <div className="incident-detail-device-info">
          <p className="incident-detail-muted">关联设备实时状态</p>
          <div className="incident-detail-meta">
            <AtomicText value={device.id} href={deviceHref} copyable={false}/>
            <StatusBadge domain="device" status={device.status}/>
          </div>
          {activity && <p className="incident-detail-muted">最近设备活动 <time dateTime={device.last_device_activity}>{activity}</time></p>}
        </div>
        {canWrite && onRemoteDesktop && <button type="button" className="ops-quiet-button incident-detail-remote"
          disabled={!online} title={!online ? "当前设备不在线" : undefined} onClick={() => onRemoteDesktop(device)}>
          <Monitor size={15} aria-hidden="true"/>远程桌面
        </button>}
      </div>
    </article>
    <section className="panel incident-detail-card">
      <h3>关联业务记录</h3>
      <div className="incident-associations">
        {associations.map(association => <AssociationCard key={association.key} {...{ association, context, canOpenAssociated }}
          record={detail[association.projection]} onAssociate={canWrite ? onAssociate : undefined}/>)}
      </div>
    </section>
    <DiagnosticLogs rows={logs}/>
  </div>;
}
