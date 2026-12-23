import React, { useState } from "react";
import { ChevronRight, Plus, Search } from "lucide-react";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { DataTable } from "../../shared/DataTable.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { RoundSelect, selectOptions } from "../../shared/RoundSelect.jsx";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { usePagedCollection } from "../../shared/usePagedCollection.mjs";
import { consoleHref } from "../../shell/route.mjs";
import { canGovern, useReviewAccess } from "./GovernanceReviewUI.jsx";
import { CreatePlan } from "./CanaryCreate.jsx";
import { batchHref, CanaryDetail } from "./CanaryDetail.jsx";
import { canaryPlanTitle, healthPercent, reviewPage, validUUID } from "./governance-review.mjs";
import "./canary.css";

const source = reviewPage("/canary", "plans", row => validUUID(row?.id));
const states = { DRAFT: "草稿", OBSERVING: "观察中", PASSED: "通过", REJECTED: "已拒绝" };
const stateOptions = selectOptions({ "": "全部状态", ...states });
const canaryHref = (id, offset) => consoleHref("canary", null, { ...(id && { id }), ...(offset && { offset }) });

export function Canary({ params = {}, session, changeURL, reportAccessFailure, returnLink }) {
  const [creating, setCreating] = useState(false);
  const [reference, setReference] = useState(null);
  const [query, setQuery] = useState("");
  const [state, setState] = useState("");
  const collection = usePagedCollection({ listKey: "jarvis-canary-plans", source, scopeGeneration: session.version, filters: { offset: params.offset } });
  useReviewAccess(collection.error, reportAccessFailure);

  const keyword = query.trim().toLowerCase();
  const filtered = !!state || !!keyword;
  const rows = collection.items.filter(row => (!state || row.state === state) && (!keyword ||
    [row.id, canaryPlanTitle(row), row.track, row.task_id, row.batch_id].some(value => typeof value === "string" && value.toLowerCase().includes(keyword))));
  const counts = Object.create(null);
  for (const row of collection.items) counts[row.state] = (counts[row.state] ?? 0) + 1;
  const openDetail = row => changeURL(canaryHref(row.id, params.offset));
  const columns = [
    { key: "id", header: "评审计划", renderCell: row => <div className="canary-plan-name">
      <button type="button" className="canary-plan-link" onClick={() => openDetail(row)}>{canaryPlanTitle(row)}</button>
      <AtomicText value={row.id}/>
    </div> },
    { key: "track", header: "发布轨道", renderCell: row => <AtomicText value={row.track} copyable={false}/> },
    { key: "batch_id", header: "批次", atomic: true, renderCell: row => <AtomicText value={row.batch_id}
      href={batchHref(row, true)} copyable={false}/> },
    { key: "health", header: "健康占比", atomic: true, renderCell: row => {
      const health = healthPercent(row.evidence);
      return <strong title={health === null ? undefined : `签名健康证据 · ${row.evidence.healthy} / ${row.evidence.targets} 台`}>
        {health === null ? "—" : `${Math.floor(health * 10) / 10}%`}
      </strong>;
    } },
    { key: "min_success_percent", header: "最低门槛", atomic: true, renderCell: row => `${row.min_success_percent}%` },
    { key: "state", header: "状态", renderCell: row => <StatusBadge domain="canary" status={row.state}/> },
    { key: "actions", header: "操作", renderCell: row => <button type="button" className="canary-plan-link"
      aria-label="查看详情" onClick={() => openDetail(row)}>详情<ChevronRight size={14} aria-hidden="true"/></button> },
  ];
  const firstCompletePage = !Number(params.offset) && collection.page === 1 && collection.hasNext === false && !collection.capped;
  return <section className="canary-page" aria-labelledby="canary-heading">
    <header className="canary-page-heading">
      <div>
        <p className="canary-eyebrow">Jarvis 智能运维</p>
        <h1 id="canary-heading">Canary 评审</h1>
        <p>跟踪灰度健康门槛，核对正向与回退制品。</p>
      </div>
      <div className="canary-page-actions">
        <span className="canary-phase">Phase 1 · 接入现有接口</span>
        {canGovern(session, "canary") && <button type="button" className="ops-quiet-button canary-create-button" onClick={() => setCreating(true)}>
          <Plus size={14} aria-hidden="true"/>创建评审计划
        </button>}
      </div>
    </header>
    <div className="canary-chips" role="group" aria-label="评审状态快捷筛选">
      {Object.keys(states).map(value => <button key={value} type="button" aria-pressed={state === value}
        onClick={() => setState(state === value ? "" : value)}>
        <StatusBadge domain="canary" status={value}/><strong>{collection.data ? counts[value] ?? 0 : "—"}</strong>
      </button>)}
    </div>
    <section className="panel canary-list" aria-labelledby="canary-list-heading">
      <h2 id="canary-list-heading" className="shared-sr-only">评审计划列表</h2>
      <div className="canary-filters">
        <label className="canary-search"><Search size={14} aria-hidden="true"/>
          <input type="search" aria-label="搜索评审计划或编号" placeholder="搜索评审计划或编号"
            value={query} onChange={event => setQuery(event.target.value)}/>
        </label>
        <RoundSelect label="筛选状态" value={state} options={stateOptions} onChange={setState}/>
        {(collection.hasNext || collection.page > 1 || Number(params.offset) > 0) &&
          <span className="canary-filter-hint">状态统计与筛选仅限当前页</span>}
      </div>
      <DataTable name="评审计划" rows={rows} columns={columns} selectedKey={params.id} onRowClick={openDetail}
        loading={collection.loading} error={collection.error && { message: "评审计划暂不可读取。" }} onRetry={collection.retry}
        empty={filtered ? "本页没有匹配的评审计划。" : "当前范围暂无评审计划。"} showEmptyTable/>
      {collection.data && <Pagination listKey="评审计划" page={collection.page} pageSize={collection.pageSize}
        total={firstCompletePage ? rows.length : undefined} hasNext={collection.hasNext} capped={collection.capped}
        numbered onChange={collection.changePage}/>}
    </section>
    {params.id && validUUID(params.id) && <CanaryDetail key={`${session.version}:${params.id}`} id={params.id}
      {...{ session, reportAccessFailure, returnLink }} reference={reference?.id === params.id && reference.device}
      close={() => changeURL(canaryHref(null, params.offset))} onChanged={collection.retry}/>}
    {creating && canGovern(session, "canary") && <CreatePlan {...{ session, reportAccessFailure }} close={() => setCreating(false)}
      reload={collection.retry} done={({ plan, reference: device }) => {
        setCreating(false);
        setReference(device ? { id: plan.id, device } : null);
        setQuery("");
        setState("");
        collection.changePage({ page: 1, pageSize: collection.pageSize });
        changeURL(canaryHref(plan.id));
      }}/>}
  </section>;
}
