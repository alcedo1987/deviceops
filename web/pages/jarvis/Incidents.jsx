import { hasAction } from "../../shell/capabilities.mjs";
import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { ArrowLeft, Plus, RefreshCw, Search } from "lucide-react";
import { jarvisPageSize } from "../../jarvis-business-client.mjs";
import { useJarvisRead, value } from "../../jarvis-business-forms.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { RoundSelect } from "../../shared/RoundSelect.jsx";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { canAccessConsoleRoute, consoleHref, parseConsoleRoute } from "../../shell/route.mjs";
import { formatObservationTime } from "../devices/observability.mjs";
import { IncidentDetail } from "./IncidentDetail.jsx";
import { IncidentDialogs } from "./IncidentDialogs.jsx";
import { incidentSource, readIncident, readIncidents } from "./incident-data.mjs";
import "./incidents.css";

const maxOffset = 10000;
const associationOptions = [
  { value: "", label: "全部关联" },
  { value: "linked", label: "已关联" },
  { value: "unlinked", label: "待关联" },
];

const linked = row => Boolean(row.recovery_id || row.canary_id || row.shadow_id);

function QueueRow({ row, selected, onSelect }) {
  const time = formatObservationTime(row.updated_at || row.created_at);
  const id = row.id;
  return <li>
    <button className="incident-queue-row" type="button" aria-pressed={selected} onClick={() => onSelect(id)}>
      <span className="incident-queue-meta"><code title={id}>{id}</code>
        {time && <time dateTime={row.updated_at || row.created_at}>{time}</time>}</span>
      <strong>{row.title}</strong>
      <span className="incident-queue-meta">
        <span>{row.device_id} · {incidentSource(row)}</span>
        <StatusBadge domain="incidentAssociation" status={linked(row) ? "linked" : "unlinked"}/>
      </span>
    </button>
  </li>;
}

function IncidentEmpty({ children }) {
  return <div className="incident-empty" role="status"><Search size={19} aria-hidden="true"/><p>{children}</p></div>;
}

function ReadFailure({ error, refresh }) {
  return <div className="shared-notice shared-notice--error" role="alert">
    <span>{error.message || "事件暂不可用。"}</span>
    <button type="button" onClick={refresh}>重试</button>
  </div>;
}

function IncidentSurface({ params, session, changeURL, reportAccessFailure, onRemoteDesktop }) {
  const [epoch, setEpoch] = useState(0);
  const [intent, setIntent] = useState(null);
  const [notice, setNotice] = useState("");
  const [association, setAssociation] = useState("");
  const queueHeading = useRef(null);
  const backButton = useRef(null);
  const previousSelection = useRef(null);
  const offset = Math.floor(Number(params.offset || 0) / jarvisPageSize) * jarvisPageSize;
  const query = params.q || "";
  const list = useJarvisRead(JSON.stringify([offset, query]), signal => readIncidents({ offset, query }, signal), epoch);
  const rows = (list.data || []).filter(row => !association || (association === "linked") === linked(row));
  const selectedId = params.id || rows[0]?.id;
  const detail = useJarvisRead(selectedId, signal => readIncident(selectedId, signal), epoch);
  const write = hasAction(session.identity, "governance.incident.write");

  useEffect(() => {
    const failure = [list.error, detail.error].find(error => error?.status === 401 || error?.status === 403);
    if (failure) reportAccessFailure?.(failure.status);
  }, [list.error, detail.error, reportAccessFailure]);
  useEffect(() => { setIntent(null); }, [params.id]);
  useLayoutEffect(() => {
    if (matchMedia("(max-width: 767px)").matches) {
      if (params.id) backButton.current?.focus({ preventScroll: true });
      else if (previousSelection.current) queueHeading.current?.focus({ preventScroll: true });
    }
    previousSelection.current = params.id;
  }, [params.id]);

  function update(next) {
    const href = consoleHref("events", null, next);
    if (href) changeURL(href);
  }
  function refresh() {
    setNotice("");
    setEpoch(count => count + 1);
  }
  function backToQueue() {
    const { id, ...queueParams } = params;
    update(queueParams);
  }
  function search(event) {
    event.preventDefault();
    const q = value(new FormData(event.currentTarget), "q");
    if (new TextEncoder().encode(q).byteLength > 200) {
      setNotice("搜索词最多 200 字节。");
      return;
    }
    setNotice("");
    update(q ? { q } : {});
  }
  const intentRecord = intent?.incident || null;

  return <section className="incidents-page" aria-labelledby="incidents-heading">
    <header className="incidents-heading">
      <div>
        <p className="incidents-eyebrow">Jarvis 智能运维</p>
        <h1 id="incidents-heading">多入口事件中心</h1>
        <p>集中查看运维事件、关联处置记录和设备诊断日志。</p>
      </div>
      <div className="incidents-actions">
        <span className="incidents-phase">Phase 1 · 接入现有接口</span>
        <button className="ops-quiet-button" type="button" onClick={refresh}><RefreshCw size={14} aria-hidden="true"/>刷新</button>
        {write && <button className="ops-quiet-button" type="button" onClick={() => setIntent({})}>
          <Plus size={15} aria-hidden="true"/>创建事件
        </button>}
      </div>
    </header>
    {notice && <p className="shared-notice" role="status">{notice}</p>}
    <div className="incidents-split" data-has-selection={Boolean(params.id) || undefined}>
      <section className="panel incident-queue" aria-label="事件列表">
        <header><h2 ref={queueHeading} tabIndex={-1}>处理队列</h2>{list.data && <span className="incidents-count">{rows.length} 条</span>}</header>
        <div className="incident-queue-filters">
          <form className="incident-search" key={query} onSubmit={search}>
            <button type="submit" aria-label="查找" title="查找"><Search size={15} aria-hidden="true"/></button>
            <input name="q" aria-label="搜索标题或摘要" placeholder="搜索标题或摘要"
              defaultValue={query} maxLength={200} type="search"/>
          </form>
          <RoundSelect label="筛选本页关联状态" value={association} options={associationOptions}
            onChange={next => {
              setAssociation(next);
              if (params.id) backToQueue();
            }}/>
        </div>
        {list.error ? <ReadFailure error={list.error} refresh={refresh}/> : !list.data ? <IncidentEmpty>正在加载处理队列…</IncidentEmpty> :
          rows.length ? <ul className="incident-queue-list">
            {rows.map(row => <QueueRow key={row.id} row={row} selected={row.id === selectedId}
              onSelect={id => update({ ...params, id })}/>)}
          </ul> : <IncidentEmpty>没有匹配的记录</IncidentEmpty>}
        {list.data && (offset > 0 || list.data.length === jarvisPageSize) &&
          <Pagination listKey="事件列表" compact page={offset / jarvisPageSize + 1} pageSize={jarvisPageSize}
            hasNext={offset < maxOffset && list.data.length === jarvisPageSize}
            capped={offset === maxOffset && list.data.length === jarvisPageSize}
            onChange={({ page }) => update({ ...(query && { q: query }), offset: (page - 1) * jarvisPageSize })}/>}
      </section>
      <section className="incident-detail-region" aria-label="事件详情">
        <button ref={backButton} className="ops-quiet-button incident-back" type="button" onClick={backToQueue}>
          <ArrowLeft size={15} aria-hidden="true"/>返回队列
        </button>
        {detail.data ? <IncidentDetail detail={detail.data} canWrite={write}
          onAssociate={key => setIntent({ incident: detail.data.incident, linkKey: key })}
          onRemoteDesktop={hasAction(session.identity, "remote_desktop.session.manage") ? onRemoteDesktop : undefined}
          canOpenAssociated={href => canAccessConsoleRoute(parseConsoleRoute(href), session)}/> :
          detail.error ? <ReadFailure error={detail.error} refresh={refresh}/> :
            <IncidentEmpty>{selectedId ? "正在读取事件详情…" : "从处理队列选择一条记录"}</IncidentEmpty>}
      </section>
    </div>
    {write && intent && (!intentRecord || intentRecord.id === selectedId) &&
      <IncidentDialogs key={intentRecord ? `${intentRecord.id}:${intent.linkKey}` : "new"} incident={intentRecord} linkKey={intent.linkKey}
        session={session} reportAccessFailure={reportAccessFailure}
        onClose={reload => { setIntent(null); if (reload) refresh(); }} onChange={(row, message) => {
          setIntent(null);
          refresh();
          setNotice(message);
          if (!intentRecord) {
            setAssociation("");
            update({ id: row.id });
          }
        }}/>}
  </section>;
}

export function Incidents(props) {
  return <IncidentSurface key={props.session.version} {...props}/>;
}
