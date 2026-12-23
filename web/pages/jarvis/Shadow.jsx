import { hasAction, hasGlobalAction } from "../../shell/capabilities.mjs";
import React, { useEffect, useState } from "react";
import { Play, Plus, RefreshCw } from "lucide-react";
import { consoleTabs } from "../../shell/navigation.mjs";
import { consoleHref } from "../../shell/route.mjs";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { DataTable } from "../../shared/DataTable.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { usePagedCollection } from "../../shared/usePagedCollection.mjs";
import { ShadowDialogs, useReportShadowAccess } from "./ShadowDialogs.jsx";
import { ShadowEvents } from "./ShadowEvents.jsx";
import { readShadowRules, shadowOffsetLimit, shadowPredicates } from "./shadow-data.mjs";
import "./shadow.css";

function ruleScope(row) {
  if (!row.project_id) return "全域";
  return row.label_key ? `${row.project_id} / ${row.label_key}=${row.label_value}` : `${row.project_id} / 项目根`;
}

function ShadowRules({ session, revision, canManage, open, reportAccessFailure }) {
  const rules = usePagedCollection({ listKey: "shadow-rules", source: readShadowRules, scopeGeneration: session.version, filters: { revision } });
  useReportShadowAccess(rules.error, reportAccessFailure);

  const columns = [
    { key: "name", header: "规则", renderCell: row => <strong className="shadow-rule-name">{row.name}</strong> },
    { key: "predicate", header: "触发条件", renderCell: row => Object.hasOwn(shadowPredicates, row.predicate) ? shadowPredicates[row.predicate] : "—" },
    { key: "window_seconds", header: "观测窗口", atomic: true, renderCell: row => <code>{row.window_seconds} 秒</code> },
    { key: "project_id", header: "适用范围", renderCell: row => <AtomicText value={ruleScope(row)} copyable={false}/> },
    { key: "enabled", header: "状态", atomic: true, renderCell: row => <StatusBadge domain="shadow" status={row.enabled ? "enabled" : "disabled"}/> },
    ...(canManage ? [{
      key: "toggle", header: "操作", atomic: true, renderCell: row => <button type="button" className="shadow-rule-action"
        aria-label={row.enabled ? "停用规则" : "启用规则"} onClick={() => open("toggle", row)}>{row.enabled ? "停用" : "启用"}</button>,
    }] : []),
  ];
  return <section className="panel shadow-rules" aria-labelledby="shadow-rules-heading">
    <h2 id="shadow-rules-heading">观测规则</h2>
    <DataTable name="观测规则" rows={rules.items} columns={columns} loading={rules.loading} error={rules.error} onRetry={rules.retry}
      empty="当前暂无观测规则。"/>
    {rules.data && <Pagination listKey="观测规则" numbered {...rules} onChange={rules.changePage}/>}
  </section>;
}

function ShadowPage({ tab, params, session, changeURL, reportAccessFailure }) {
  const [revision, setRevision] = useState(0);
  const [intent, setIntent] = useState(null);
  const [notice, setNotice] = useState("");
  const isRules = tab === "rules";
  const canWrite = hasAction(session.identity, "governance.shadow.write");
  const canManage = hasGlobalAction(session.identity, "governance.shadow.write");
  const canReadRules = hasGlobalAction(session.identity, "governance.read") && session.capabilities?.shadow_rules === true;
  const offset = Math.max(0, Math.min(shadowOffsetLimit, Math.trunc(Number(params.offset)) || 0));
  const tabs = consoleTabs("shadow", session);
  const refresh = () => setRevision(old => old + 1);
  const close = () => setIntent(null);
  const open = (type, row) => { setNotice(""); setIntent({ type, row }); };

  useEffect(() => { setIntent(null); }, [params.id, params.offset]);

  function onResult({ id, text }) {
    close();
    setNotice(text);
    refresh();
    if (id) changeURL(consoleHref("shadow", "events", { id }));
  }

  return <section className="shadow-page" aria-labelledby="shadow-heading">
    <header className="shadow-page-heading">
      <div>
        <p className="shadow-eyebrow">Jarvis 智能运维</p>
        <h1 id="shadow-heading">影子值守</h1>
        <p>研判异常观察、补齐证据，并关联处置提案。</p>
      </div>
      <div className="shadow-page-actions">
        <span className="shadow-phase">Phase 1 · 接入现有接口</span>
        <button type="button" className="ops-quiet-button" onClick={refresh}><RefreshCw size={14} aria-hidden="true"/>刷新</button>
        {isRules && canManage && canReadRules && <button type="button" className="ops-quiet-button shadow-primary" onClick={() => open("rule")}>
          <Plus size={15} aria-hidden="true"/>创建观测规则
        </button>}
        {!isRules && canWrite && <button type="button" className="ops-quiet-button" onClick={() => open("evaluate")}>
          <Play size={14} aria-hidden="true"/>触发规则评估
        </button>}
      </div>
    </header>
    {tabs.length > 1 && <nav className="shadow-tabs" aria-label="影子值守页签">
      {tabs.map(item => <a key={item.tab} href={item.href} aria-current={item.tab === tab ? "page" : undefined}>{item.label}</a>)}
    </nav>}
    {notice && <p role="status" className="shared-notice">{notice}</p>}
    {isRules ? canReadRules ? <ShadowRules {...{ session, revision, canManage, open, reportAccessFailure }}/>
      : <p className="shared-notice" role="alert">需要全范围规则读取权限。</p> :
      <ShadowEvents {...{ params, offset, revision, canWrite, open, refresh, changeURL, reportAccessFailure }}/>}
    <ShadowDialogs {...{ intent, session, canManage, canReadRules, canWrite, close, onResult, refresh, reportAccessFailure }}/>
  </section>;
}

export function Shadow({ tab = "events", params = {}, session, changeURL, reportAccessFailure }) {
  return <ShadowPage key={JSON.stringify([session.version, tab])} {...{ tab, params, session, changeURL, reportAccessFailure }}/>;
}
