import { hasAction, hasGlobalAction } from "../../shell/capabilities.mjs";
import React, { useEffect, useState } from "react";
import { consoleTabs } from "../../shell/navigation.mjs";
import { RoundSelect } from "../../shared/RoundSelect.jsx";
import { changeTerminalPolicy, readTerminalPolicy } from "../../terminal-policy-client.mjs";
import { AppPolicies } from "./AppPolicies.jsx";
import { ParameterPolicies } from "./ParameterPolicies.jsx";
import { PullPolicies } from "./PullPolicies.jsx";
import { PolicyTable, usePolicyCollection } from "./policy-workspace.jsx";
import "./terminal-policy.css";

const listLabels = { pull: "文件拉取白名单", apps: "业务应用配置档案", params: "参数字典", templates: "参数模板" };
const auditFilters = [{ value: "", label: "全部模块" }, ...Object.entries(listLabels).map(([value, label]) => ({ value, label }))];
const actions = { create: "新增", update: "编辑", enable: "启用", disable: "停用", delete: "删除", seed: "初始化" };
const auditColumns = [
  { key: "actor", header: "操作人" },
  { key: "time", header: "时间", renderCell: record => <time title={record.time}
    className="terminal-policy-cell terminal-policy-mono">{record.time.includes("T") ? new Date(record.time).toLocaleString("zh-CN", { hour12: false }) : record.time}</time> },
  { key: "module", header: "变更模块", renderCell: record => listLabels[record.module] },
  { key: "action", header: "操作", renderCell: record => actions[record.action] || "变更" },
  { key: "summary", header: "变更摘要" },
  { key: "reason", header: "修改原因" },
].map(column => column.renderCell ? column : {
  ...column, renderCell: record => <span className="terminal-policy-cell" title={record[column.key]}>{record[column.key]}</span>,
});

export function useTerminalPolicyPreview(initial) {
  const [preview, setPreview] = useState(initial);
  if (!preview) return null;

  function changeRecord(module, { previous, record, reason, summary }) {
    const idKey = module === "params" ? "key" : "id";
    const id = (record ?? previous)[idKey];
    const entry = {
      id: crypto.randomUUID(),
      actor: "原型管理员",
      time: new Date().toLocaleTimeString("zh-CN", { hour12: false }),
      module, summary, reason,
    };
    setPreview(current => {
      const rows = current[module];
      const next = !record ? rows.filter(item => item[idKey] !== id) :
        rows.some(item => item[idKey] === id) ? rows.map(item => item[idKey] === id ? record : item) : [record, ...rows];
      return { ...current, [module]: next, audits: [entry, ...current.audits], lastChange: entry };
    });
  }

  return { ...preview, changeRecord, saveRecord: (module, record, audit) => changeRecord(module, { ...audit, record }) };
}

function PolicyAudit({ collection, module, setModule, available }) {
  return <section className="panel terminal-policy-card terminal-policy-audit" aria-labelledby="terminal-policy-audit-title">
    <header className="terminal-policy-card-heading">
      <h2 id="terminal-policy-audit-title">策略变更审计日志</h2>
      {available && <RoundSelect value={module} label="按变更模块筛选审计" options={auditFilters} onChange={setModule}/>}
    </header>
    <PolicyTable name="策略变更审计日志" {...{ collection }} columns={auditColumns}
      empty={available ? "暂无策略变更审计记录。" : "策略审计服务尚未启用。"}/>
  </section>;
}

function PolicyFeedback({ change }) {
  const [visible, setVisible] = useState(false);
  useEffect(() => {
    if (!change) return;
    setVisible(true);
    const timer = setTimeout(() => setVisible(false), 3600);
    return () => clearTimeout(timer);
  }, [change]);
  return visible && change ? <p className="terminal-policy-feedback" role="status">{change.summary}</p> : null;
}

export function TerminalPolicy({ tab = "pull", session, preview: demo, reportAccessFailure }) {
  const isGlobal = hasGlobalAction(session.identity, "terminal_policy.read");
  const live = !demo && isGlobal && session.modules?.terminalPolicy === true;
  const canEdit = (live || Boolean(demo)) && hasAction(session.identity, "terminal_policy.write");
  const [latest, setLatest] = useState(null);
  const [module, setModule] = useState("");
  const config = { live, generation: session.version, reportAccessFailure };
  const previewAudits = demo?.audits ?? [];
  const audit = usePolicyCollection("audit", config, module ? previewAudits.filter(row => row.module === module) : previewAudits,
    { module });

  function relay(failure) {
    if ([401, 403].includes(failure.status) && failure.code !== "CROSS_ORIGIN") reportAccessFailure?.(failure.status);
    throw failure;
  }

  async function save(kind, change, signal) {
    if (demo) {
      demo.changeRecord(kind, change);
      return;
    }
    await changeTerminalPolicy(kind, change, signal).catch(relay);
    if (signal.aborted) return;
    audit.retry();
    setLatest({ summary: change.record ? "策略变更已保存并写入审计。" : "策略已删除，审计记录已保留。" });
  }

  function loadLatest(kind, row, signal) {
    return readTerminalPolicy(kind, row.id ?? row.key, signal).catch(relay);
  }

  return <section className="terminal-policy-workspace organization-workspace-page" aria-labelledby="terminal-policy-title">
    <header className="organization-page-heading terminal-policy-heading">
      <div>
        <h1 id="terminal-policy-title">终端策略与白名单</h1>
        <p>集中管理终端文件拉取、业务应用配置和运行参数规范。</p>
      </div>
      <div className="terminal-policy-tags">
        <span title="策略治理中心">Phase 2 · C-5</span>
        {demo && <span>原型合成数据</span>}
      </div>
    </header>
    <nav className="organization-tabs" aria-label="终端策略与白名单页签">
      {consoleTabs("terminal-policy", session).map(item => <a key={item.tab} href={item.href}
        aria-current={item.tab === tab ? "page" : undefined}>{item.label}</a>)}
    </nav>
    {!demo && <p className="terminal-policy-notice">{!live ? "策略服务尚未启用。" : canEdit ?
      "策略变更须填写原因，并写入审计。" : "当前为只读。仅全局管理员可维护策略。"}</p>}
    {tab === "pull" && <PullPolicies rows={demo?.pull} organizationNodes={demo?.organizations} {...{ config, canEdit, loadLatest }}
      onChange={(change, signal) => save("pull", change, signal)}/>}
    {tab === "apps" && <AppPolicies records={demo?.apps} organizations={demo?.organizations} devices={demo?.devices}
      {...{ config, canEdit, loadLatest }} onChange={(change, signal) => save("apps", change, signal)}/>}
    {tab === "params" && <ParameterPolicies preview={demo} {...{ config, canEdit, loadLatest }} onChange={save}/>}
    <PolicyAudit collection={audit} {...{ module, setModule }} available={live || Boolean(demo)}/>
    <PolicyFeedback change={demo?.lastChange ?? latest}/>
  </section>;
}
