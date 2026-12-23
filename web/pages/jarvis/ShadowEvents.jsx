import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { ArrowLeft, ExternalLink, Monitor, Plus, Search } from "lucide-react";
import { jarvisPageSize } from "../../jarvis-business-client.mjs";
import { useJarvisRead } from "../../jarvis-business-forms.jsx";
import { consoleHref } from "../../shell/route.mjs";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { RoundSelect } from "../../shared/RoundSelect.jsx";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { formatObservationTime } from "../devices/observability.mjs";
import { readShadowEvent, readShadowEvents, shadowEventID, shadowOffsetLimit, shadowPredicates, shadowStates } from "./shadow-data.mjs";
import "./shadow-events.css";

const eventStates = ["ACTIONABLE", "NEEDS_EVIDENCE", "RESOLVED"];
const stateOptions = [{ value: "", label: "全部状态" }, ...eventStates.map(value => ({ value, label: shadowStates[value] }))];

function eventTitle(row) {
  const { title, predicate, summary } = row.evidence ?? {};
  if (typeof title === "string" && title.trim()) return title.trim();
  if (Object.hasOwn(shadowPredicates, predicate)) return shadowPredicates[predicate];
  return typeof summary === "string" && summary.trim() ? summary.trim() : "设备观测事件";
}

function ShadowEventDetail({ row, canWrite, open }) {
  const evidence = row.evidence;
  const title = eventTitle(row);
  const summary = typeof evidence?.summary === "string" ? evidence.summary.trim() : "";
  const deviceHref = consoleHref("devices", "running", { device_id: row.device_id });
  const recoveryHref = shadowEventID(row.recovery_id) && consoleHref("recovery", null, { id: row.recovery_id });
  const updated = formatObservationTime(row.updated_at);
  const predicate = evidence?.predicate;
  const facts = [
    ["触发条件", Object.hasOwn(shadowPredicates, predicate) ? shadowPredicates[predicate] : "—"],
    ["最近设备活动", formatObservationTime(evidence?.last_device_activity) ?? "—"],
    ["未解决高危告警", Number.isSafeInteger(evidence?.open_alerts) ? evidence.open_alerts : "—"],
    ["目标设备", <a href={deviceHref}>{row.device_id}</a>],
    ["设备状态", evidence?.device_status ? <StatusBadge domain="device" status={evidence.device_status}/> : "—"],
    ["观测时间", formatObservationTime(evidence?.observed_at) ?? "—"],
    ["规则 ID", <AtomicText value={row.rule_id}/>],
    ["修订 / 状态代码", <>{row.revision} · <code>{row.state}</code></>],
  ];
  return <>
    <article className="panel shadow-event-card">
      <header className="shadow-event-title">
        <div className="shadow-event-overline">
          <AtomicText value={row.id}/>
          {evidence?.predicate && <span>规则命中</span>}
        </div>
        <div className="shadow-event-card-heading">
          <h2>{title}</h2><StatusBadge domain="shadow" status={row.state}/>
        </div>
        <div className="shadow-event-device">
          <Monitor size={15} aria-hidden="true"/><a href={deviceHref}>{row.device_id}</a>
          {updated && <time dateTime={row.updated_at}>更新于 {updated}</time>}
        </div>
      </header>
      {summary && summary !== title && <p className="shadow-event-summary">{summary}</p>}
      {canWrite && row.state !== "RESOLVED" && <div className="shadow-event-actions">
        <button type="button" className="ops-quiet-button" onClick={() => open("state", row)}>更新处置状态</button>
        {row.state === "ACTIONABLE" && !row.recovery_id && <button type="button" className="ops-quiet-button shadow-primary"
          onClick={() => open("proposal", row)}><Plus size={14} aria-hidden="true"/>生成关联恢复提案</button>}
      </div>}
    </article>
    <section className="panel shadow-event-card" aria-label="观测证据">
      <div className="shadow-event-card-heading">
        <h3>观测证据</h3>{evidence && <span className="shadow-event-evidence-badge">规则采集</span>}
      </div>
      <dl className="shadow-event-facts">{facts.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
    </section>
    <section className="panel shadow-event-card" aria-label="关联处置">
      <div className="shadow-event-card-heading"><h3>关联处置</h3></div>
      {recoveryHref ? <div className="shadow-event-recovery">
        <div><strong>恢复提案</strong><AtomicText value={row.recovery_id}/></div>
        <a className="ops-quiet-button" href={recoveryHref}><ExternalLink size={14} aria-hidden="true"/>打开恢复提案</a>
      </div> : <p className="shadow-event-muted">暂无关联恢复提案。</p>}
    </section>
  </>;
}

export function ShadowEvents({ params, offset, revision, canWrite, open, refresh, changeURL, reportAccessFailure }) {
  const id = shadowEventID(params.id) ? params.id : null;
  const [query, setQuery] = useState("");
  const [state, setState] = useState("");
  const back = useRef(null);
  const queueHeading = useRef(null);
  const previousId = useRef(null);
  const queue = useJarvisRead(`offset:${offset}`, signal => readShadowEvents(offset, signal), revision);
  const keyword = query.trim().toLowerCase();
  const rows = queue.data?.items ?? [];
  const counts = { ACTIONABLE: 0, NEEDS_EVIDENCE: 0, RESOLVED: 0 };
  for (const row of rows) {
    if (Object.hasOwn(counts, row.state)) counts[row.state]++;
  }
  const matches = rows.filter(row => (!state || row.state === state) && (!keyword ||
    [eventTitle(row), row.device_id, row.rule_id, row.id, row.evidence?.summary]
      .some(text => typeof text === "string" && text.toLowerCase().includes(keyword))));
  const selectedId = id ?? matches[0]?.id;
  const detail = useJarvisRead(selectedId, signal => readShadowEvent(selectedId, signal), revision);
  const paged = offset > 0 || queue.data?.hasNext;
  const page = Math.ceil(offset / jarvisPageSize) + 1;

  useEffect(() => {
    for (const status of new Set([queue.error?.status, detail.error?.status])) {
      if (status === 401 || status === 403) reportAccessFailure?.(status);
    }
  }, [queue.error, detail.error, reportAccessFailure]);

  useLayoutEffect(() => {
    if (id !== previousId.current && window.matchMedia("(max-width: 767px)").matches) {
      (id ? back : queueHeading).current?.focus();
    }
    previousId.current = id;
  }, [id]);

  const showEvents = (eventId, nextOffset = offset) => changeURL(consoleHref("shadow", "events", {
    ...(eventId && { id: eventId }), ...(nextOffset > 0 && { offset: String(nextOffset) }),
  }));
  function filterState(value) {
    setState(value);
    if (id) showEvents();
  }

  return <div className="shadow-events" data-picked={id ? "true" : undefined}>
    <div className="shadow-event-chips" role="group" aria-label="筛选本页观测事件状态">
      {eventStates.map(value => <button key={value} type="button" aria-pressed={state === value}
        onClick={() => filterState(state === value ? "" : value)}>
        <StatusBadge domain="shadow" status={value}/><strong>{queue.data ? counts[value] : "—"}</strong>
      </button>)}
      {paged && <span className="shadow-event-muted">仅筛选本页</span>}
    </div>
    <div className="shadow-event-split">
      <section className="panel shadow-event-queue" aria-label="观测事件队列">
        <header className="shadow-event-card-heading">
          <h2 ref={queueHeading} tabIndex={-1}>处理队列</h2>
          {queue.data && <span className="shadow-event-count">{matches.length} 条</span>}
        </header>
        <div className="shadow-event-filters">
          <label className="shadow-event-search"><Search size={14} aria-hidden="true"/>
            <input type="search" placeholder="搜索设备或事件" aria-label="搜索设备或事件" value={query} onChange={event => {
              setQuery(event.target.value);
              if (id) showEvents();
            }}/>
          </label>
          <RoundSelect label="筛选本页状态" value={state} options={stateOptions} onChange={filterState}/>
        </div>
        {queue.error ? <div className="shadow-event-empty" role="alert">
          <p>观测事件队列暂不可用。</p><button type="button" className="ops-quiet-button" onClick={refresh}>重试</button>
        </div> : !queue.data ? <p className="shadow-event-empty" role="status">正在读取观测事件…</p> : matches.length ?
          <ul className="shadow-event-items">{matches.map(row => <li key={row.id}>
            <button type="button" aria-pressed={row.id === selectedId} onClick={() => showEvents(row.id)}>
              <span className="shadow-event-meta"><code title={row.id}>{row.id}</code>
                <time dateTime={row.updated_at}>{formatObservationTime(row.updated_at) ?? "—"}</time>
              </span>
              <strong>{eventTitle(row)}</strong>
              <span className="shadow-event-meta"><span>{row.device_id}</span><StatusBadge domain="shadow" status={row.state}/></span>
            </button>
          </li>)}</ul> : <div className="shadow-event-empty"><Search size={19} aria-hidden="true"/>
            <p>{query.trim() || state ? "本页没有匹配的观测事件。" : "当前页暂无观测事件。"}</p>
          </div>}
        {queue.data && paged && <Pagination compact listKey="观测事件" page={page} pageSize={jarvisPageSize}
          hasNext={queue.data.hasNext} capped={offset >= shadowOffsetLimit} onChange={({ page: next }) => {
            const nextOffset = next > page ? Math.min(shadowOffsetLimit, offset + jarvisPageSize) : Math.max(0, offset - jarvisPageSize);
            showEvents(null, nextOffset);
          }}/>}
      </section>
      <section className="shadow-event-detail" aria-label="观测事件详情">
        <button type="button" className="ops-quiet-button shadow-event-back" ref={back} onClick={() => showEvents()}>
          <ArrowLeft size={14} aria-hidden="true"/>返回队列
        </button>
        {!selectedId ? <div className="shadow-event-empty"><Search size={19} aria-hidden="true"/><p>从处理队列选择一条观测事件</p></div> :
          detail.error ? <div className="panel shadow-event-empty" role="alert">
            <p>{detail.error.status === 404 ? "该观测事件不可见或已不存在。" : "观测事件详情暂不可用。"}</p>
            <button type="button" className="ops-quiet-button" onClick={refresh}>重试</button>
          </div> : detail.data ? <ShadowEventDetail row={detail.data} {...{ canWrite, open }}/> :
            <p className="panel shadow-event-empty" role="status">正在读取观测事件详情…</p>}
      </section>
    </div>
  </div>;
}
