import { hasAction } from "../../shell/capabilities.mjs";
import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ArrowLeft, Plus, RefreshCw, Search } from "lucide-react";
import { Pagination } from "../../shared/Pagination.jsx";
import { RoundSelect, selectOptions } from "../../shared/RoundSelect.jsx";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { PAGE_SIZES } from "../../shared/pagination.mjs";
import { usePagedCollection } from "../../shared/usePagedCollection.mjs";
import { consoleHref } from "../../shell/route.mjs";
import { formatObservationTime } from "../devices/observability.mjs";
import { RecoveryDetail } from "./RecoveryDetail.jsx";
import { CreateProposal } from "./RecoveryDialogs.jsx";
import { loadRecoveryQueue, loadRecoveryRecord, normalizeRecoveryOffset } from "./recovery-data.mjs";
import "./recovery.css";

export { CreateProposal } from "./RecoveryDialogs.jsx";

const proposalStates = { PROPOSED: "待具名审批", APPROVED: "已审批", EXPIRED: "已过期" };
const statusOptions = selectOptions({ "": "全部状态", ...proposalStates });

function useAccessError(error, reportAccessFailure) {
  useEffect(() => {
    if (error?.status === 401 || error?.status === 403) reportAccessFailure?.(error.status);
  }, [error, reportAccessFailure]);
}

function ReadError({ error, retry }) {
  return <div className="shared-notice shared-notice--error recovery-read-error" role="alert">
    <span>{error.status === 404 ? "当前记录不可见或已不存在。" : error.message}</span>
    <button type="button" className="ops-quiet-button" onClick={retry}>重试读取</button>
  </div>;
}

function proposalTitle(job) {
  return `${job.device_id} · 受控重启`;
}

function RecoveryQueue({ list, rows, selected, status, query, offset, size, heading, targetLink, changeURL, onQuery, onSize }) {
  const currentPage = Math.floor(offset / size) + 1;
  const filtered = !!status || !!query.trim();
  return <section className="panel recovery-queue" aria-label="恢复提案队列">
    <div className="recovery-queue-heading">
      <h2 ref={heading} tabIndex={-1}>处理队列</h2>
      {list.data && <span className="recovery-queue-count">{rows.length} 条</span>}
    </div>
    <div className="recovery-queue-filters">
      <label className="recovery-queue-search"><Search size={14} aria-hidden="true"/>
        <input type="search" aria-label="搜索提案或设备" placeholder="搜索提案或设备" value={query} onChange={onQuery}/>
      </label>
      <RoundSelect label="提案状态" value={status} options={statusOptions}
        onChange={state => changeURL(targetLink({ state, id: "", offset: "" }))}/>
    </div>
    {list.loading ? <p className="recovery-queue-empty" role="status">正在读取恢复提案…</p> :
      list.error ? <ReadError error={list.error} retry={list.retry}/> :
      rows.length ? <ul className="recovery-queue-items">
        {rows.map(job => <li key={job.id}>
          <a href={targetLink({ id: job.id })} aria-current={job.id === selected ? "true" : undefined}
            onClick={event => {
              if (event.button !== 0 || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
              event.preventDefault();
              changeURL(targetLink({ id: job.id }));
            }}>
            <span className="recovery-queue-meta">
              <code title={job.id}>{job.id}</code>
              <time dateTime={job.created_at}>{formatObservationTime(job.created_at) ?? "—"}</time>
            </span>
            <strong>{proposalTitle(job)}</strong>
            <span className="recovery-queue-meta"><span>{job.device_id}</span>
              <StatusBadge domain="recoveryProposal" status={job.state}/></span>
          </a>
        </li>)}
      </ul> : <div className="recovery-queue-empty"><Search size={18} aria-hidden="true"/>
        <p>{filtered ? "本页没有匹配的恢复提案。" : "当前范围暂无恢复提案。"}</p>
      </div>}
    {filtered && (offset > 0 || list.hasNext) && <p className="recovery-queue-hint">仅筛选当前页</p>}
    {list.data && <Pagination listKey="恢复提案" page={currentPage} pageSize={size}
      hasNext={list.hasNext} capped={list.capped} onChange={next => {
        if (next.pageSize !== size) onSize(next.pageSize);
        else changeURL(targetLink({ offset: Math.max(0, offset + (next.page - currentPage) * size) || "", id: "" }));
      }}/>}
  </section>;
}

export function Recovery({ params = {}, session, changeURL, reportAccessFailure }) {
  const { identity, capabilities, version } = session;
  const canWrite = hasAction(identity, "governance.recovery.write");
  const offset = normalizeRecoveryOffset(params.offset);
  const status = Object.hasOwn(proposalStates, params.state) ? params.state : "";
  const [size, setSize] = useState(PAGE_SIZES[0]);
  const [query, setQuery] = useState("");
  const [creating, setCreating] = useState(false);
  const [notice, setNotice] = useState("");
  const back = useRef(null);
  const heading = useRef(null);
  const previousId = useRef(null);
  const list = usePagedCollection({
    scopeGeneration: version, source: loadRecoveryQueue, filters: { offset, size, state: status },
  });
  const keyword = query.trim().toLowerCase();
  const rows = list.items.filter(job => !keyword || [job.id, proposalTitle(job)].some(value => value.toLowerCase().includes(keyword)));
  const selected = params.id || rows[0]?.id;
  const recordSource = useCallback(({ targetId }, signal) => loadRecoveryRecord(targetId, signal), []);
  const detail = usePagedCollection({ scopeGeneration: version, source: recordSource, targetId: selected, enabled: !!selected });
  useAccessError(list.error, reportAccessFailure);
  useAccessError(detail.error, reportAccessFailure);

  useLayoutEffect(() => {
    const id = params.id || null;
    if (id !== previousId.current && window.matchMedia("(max-width: 767px)").matches) (id ? back : heading).current?.focus();
    previousId.current = id;
  }, [params.id]);

  function refresh() {
    list.retry();
    detail.retry();
  }

  function targetLink(patch = {}) {
    const next = { ...params, ...patch };
    return consoleHref("recovery", null, Object.fromEntries(Object.entries(next).filter(([, value]) => value)));
  }

  const activeState = detail.data?.record.state;
  const promoteCreate = !["PROPOSED", "APPROVED"].includes(activeState);
  return <section className="recovery-page" aria-labelledby="recovery-title">
    <header className="recovery-heading">
      <div>
        <p className="recovery-eyebrow">Jarvis 智能运维</p>
        <h1 id="recovery-title">恢复事件中心</h1>
        <p>复核提案、派发单设备重启并记录独立健康证据。</p>
      </div>
      <div className="recovery-heading-actions">
        <span className="recovery-phase">Phase 1 · 接入现有接口</span>
        <button type="button" className="ops-quiet-button" onClick={refresh}><RefreshCw size={14} aria-hidden="true"/>刷新</button>
        {canWrite && <button type="button" className={`ops-quiet-button${promoteCreate ? " recovery-primary" : ""}`}
          onClick={() => { setNotice(""); setCreating(true); }}><Plus size={14} aria-hidden="true"/>创建恢复提案</button>}
      </div>
    </header>
    {canWrite && capabilities?.recovery_dispatch !== true && <p className="recovery-channel-note">
      未开启受控重启通道。网关尚未配置独立 mTLS 恢复通道。
    </p>}
    {notice && <p className="shared-notice" role="status">{notice}</p>}
    <div className="recovery-workspace" data-picked={params.id ? "true" : undefined}>
      <RecoveryQueue {...{ list, rows, selected, status, query, offset, size, heading, targetLink, changeURL }}
        onQuery={event => {
          setQuery(event.target.value);
          if (params.id) changeURL(targetLink({ id: "" }));
        }}
        onSize={value => { setSize(value); changeURL(targetLink({ offset: "", id: "" })); }}/>
      <div className="recovery-detail-pane">
        <button type="button" className="ops-quiet-button recovery-back" ref={back} onClick={() => changeURL(targetLink({ id: "" }))}>
          <ArrowLeft size={14} aria-hidden="true"/>返回队列
        </button>
        {detail.data ? <RecoveryDetail key={`${version}:${selected}:${detail.data.record.proposal_sha256}`} data={detail.data}
          {...{ session, canWrite, refresh, reportAccessFailure }} notify={setNotice}/> :
          <section className="panel recovery-detail-empty" aria-label="恢复提案详情">
            {selected ? detail.error ? <ReadError error={detail.error} retry={detail.retry}/> :
              <p className="recovery-queue-empty" role="status">正在读取详情…</p> :
              <div className="recovery-queue-empty"><Search size={18} aria-hidden="true"/><p>从处理队列选择一条恢复提案</p></div>}
          </section>}
      </div>
    </div>
    {creating && canWrite && <CreateProposal session={session} reportAccessFailure={reportAccessFailure} onClose={() => setCreating(false)}
      reconcile={refresh} onDone={record => {
        setCreating(false);
        setQuery("");
        setNotice("恢复提案已创建。");
        refresh();
        changeURL(targetLink({ id: record.id, offset: "", state: "" }));
      }}/>}
  </section>;
}
