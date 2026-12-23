import React, { useId, useMemo, useState } from "react";
import { Plus } from "lucide-react";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { RoundSelect } from "../../shared/RoundSelect.jsx";
import { indexPolicyOrganizations, policyScopeLabel, PolicyScopeField } from "./PolicyScopePicker.jsx";
import { PolicyFormIssue, PolicySearch, PolicyTable, usePolicyCollection, usePolicyForm, usePolicySearch } from "./policy-workspace.jsx";
import { platforms, validatePullPolicy } from "./pull-policies-data.mjs";
import "./pull-policies.css";

const title = "文件拉取白名单";
const platformOptions = platforms.map(value => ({ value, label: value }));
const noRows = [];
const emptyRule = { name: "", platform: "Windows", nodeId: "", path: "", maxMB: 100, retentionHours: 24, extensionText: "" };
const textCell = (value, className = "") => <span className={`terminal-policy-cell ${className}`} title={value}>{value}</span>;
const mono = value => textCell(value, "terminal-policy-pull-mono");

function PullDialog({ title, subtitle, close, confirm, onCommit, onReload, wide = false, danger = false, children }) {
  const form = usePolicyForm({ onCommit, onClose: close, onReload });
  const errorID = useId();
  return <Overlay open title={title} subtitle={subtitle} onClose={form.close}
    className={`terminal-policy-pull-overlay${wide ? " terminal-policy-pull-overlay-wide" : ""}`}>
    <form className="terminal-policy-pull-form" noValidate onSubmit={form.submit} aria-busy={form.pending}>
      {children}
      <label className="terminal-policy-pull-field">修改原因
        <textarea aria-label="修改原因" rows={3} maxLength={560} value={form.reason} aria-describedby={form.issue ? errorID : undefined}
          onChange={event => form.setReason(event.target.value)}/>
        {wide && <small>本次变更会写入策略审计。</small>}
      </label>
      <PolicyFormIssue id={errorID} className="terminal-policy-pull-error" {...{ form }}/>
      <footer className="terminal-policy-pull-footer">
        <button type="button" className="terminal-policy-secondary" onClick={form.close} disabled={form.pending}>取消</button>
        <button type="submit" disabled={form.pending} className={danger ? "terminal-policy-pull-danger" : "terminal-policy-primary"}>{confirm}</button>
      </footer>
    </form>
  </Overlay>;
}

function PullEditor({ previous, close, rows, nodes, orgPaths, save, config, onReload }) {
  const [draft, setDraft] = useState(() => previous ? { ...previous, extensionText: previous.extensions.join(", ") } : emptyRule);
  const hintID = useId();
  function setField(key, value) {
    setDraft(current => ({ ...current, [key]: value }));
  }
  const field = (label, key, options = {}, hint) =>
    <label className="terminal-policy-pull-field">{label}
      <input aria-label={label} aria-describedby={hint ? `${hintID}-${key}` : undefined}
        value={draft[key]} {...options} onChange={event => setField(key, event.target.value)}/>
      {hint && <small id={`${hintID}-${key}`}>{hint}</small>}
    </label>;

  return <PullDialog title={previous ? "编辑拉取白名单目录" : "新增拉取白名单目录"}
    subtitle="为指定平台和设备组织设置可拉取的业务目录。" confirm="保存规则" close={close} wide
    onReload={onReload} onCommit={(reason, signal) => {
      const { error, record, summary } = validatePullPolicy(draft, rows, previous, orgPaths, config);
      if (error) return error;
      return save({ previous, record, reason, summary }, signal);
    }}>
    <div className="terminal-policy-pull-grid">
      {field("规则名称", "name", { maxLength: 60 }, "规则名称对有权访问匹配设备的运维人员可见。")}
      <label className="terminal-policy-pull-field">适用平台
        <RoundSelect label="适用平台" value={draft.platform} options={platformOptions} onChange={value => setField("platform", value)}/>
      </label>
    </div>
    <PolicyScopeField nodes={nodes} nodeId={draft.nodeId} onChange={value => setField("nodeId", value)} allowGlobal {...{ config }}/>
    {field("白名单目录路径", "path", { maxLength: 180 }, "填写本地业务目录的绝对路径。")}
    <div className="terminal-policy-pull-grid">
      {field("单次体积上限（MB）", "maxMB", { type: "number", min: 1, max: 100, step: 1 })}
      {field("留存时长（小时）", "retentionHours", { type: "number", min: 1, max: 168, step: 1 })}
    </div>
    {field("允许扩展名", "extensionText", { maxLength: 512 }, "用逗号分隔，例如 *.log, *.txt, *.dmp。")}
  </PullDialog>;
}

function PullRuleAction({ previous, action, close, save, onReload }) {
  const removing = action === "delete";
  const verb = previous.enabled ? "停用" : "启用";
  return <PullDialog title={removing ? "删除规则" : verb} subtitle={previous.name}
    confirm={removing ? "确认删除" : "确认" + verb} close={close} danger={removing} onReload={onReload}
    onCommit={(reason, signal) => {
      const record = removing ? null : { ...previous, enabled: !previous.enabled };
      const summary = `${removing ? "已删除规则" : "已" + verb} · ${previous.name} · ${previous.platform}`;
      return save({ previous, record, reason, summary }, signal);
    }}>
    <p className="shared-notice terminal-policy-pull-context">{removing ? "删除后此目录将不再用于新拉取任务。" :
      previous.enabled ? "停用后，下游向导将不再提供该项。" : "启用后，下游向导将提供该项。"}</p>
  </PullDialog>;
}

function RuleState({ enabled }) {
  return <span className={`shared-status shared-status--${enabled ? "success" : "neutral"}`}>
    <span className="shared-status-dot" aria-hidden="true"/>{enabled ? "已启用" : "已停用"}
  </span>;
}

export function PullPolicies({ rows = noRows, canEdit = false, organizationNodes = noRows, onChange, config = {}, loadLatest }) {
  const search = usePolicySearch();
  const collection = usePolicyCollection("pull", config, rows, { q: search.q });
  const [dialog, setDialog] = useState(null);
  const orgPaths = useMemo(() => indexPolicyOrganizations(organizationNodes), [organizationNodes]);
  const editable = canEdit && typeof onChange === "function";
  const close = () => setDialog(null);
  async function save(change, signal) {
    if (!editable) return;
    await onChange(change, signal);
    if (signal.aborted) return;
    if (!change.previous || !change.record && collection.page > 1 && collection.items.length === 1) {
      collection.changePage({ page: 1, pageSize: collection.pageSize });
    } else {
      collection.retry();
    }
    close();
  }
  const onReload = config.live && dialog?.row ? async signal => {
    const row = await loadLatest("pull", dialog.row, signal);
    if (!signal.aborted) {
      collection.retry();
      setDialog({ ...dialog, row });
    }
  } : null;
  const columns = [
    { key: "name", header: "规则名称", renderCell: row => textCell(row.name, "terminal-policy-pull-title") },
    { key: "platform", header: "平台", renderCell: row => textCell(row.platform) },
    { key: "organization", header: "适用组织", renderCell: row => config.live ?
      <span className="terminal-policy-cell" title={row.nodeId}>{policyScopeLabel(row.nodeId)}</span> : textCell(row.nodeId
      ? orgPaths.get(row.nodeId)?.path.join(" / ") ?? "未登记的设备组织" : "全部设备组织") },
    { key: "path", header: "目录路径", renderCell: row => mono(row.path) },
    { key: "size", header: "体积上限", renderCell: row => mono(row.maxMB + " MB") },
    { key: "extension", header: "允许扩展名", renderCell: row => mono(row.extensions.join(", ")) },
    { key: "retention", header: "留存时长", renderCell: row => mono(row.retentionHours + " 小时") },
    { key: "enabled", header: "状态", renderCell: row => <RuleState enabled={row.enabled}/> },
    { key: "actions", header: "操作", renderCell: row => editable ? <div className="terminal-policy-pull-actions">
      <button type="button" className="terminal-policy-action" onClick={() => setDialog({ action: "edit", row })}>编辑</button>
      <button type="button" className="terminal-policy-action" onClick={() => setDialog({ action: "toggle", row })}>{row.enabled ? "停用" : "启用"}</button>
      <button type="button" className="terminal-policy-action" onClick={() => setDialog({ action: "delete", row })}>删除</button>
    </div> : <span className="terminal-policy-pull-note">只读</span> },
  ];
  return <section className="panel terminal-policy-card terminal-policy-pull-list" aria-label={title}>
    <header className="terminal-policy-card-heading">
      <div><h2>{title}</h2><p>按设备平台和组织维护可拉取目录、文件范围与暂存期限。</p></div>
      <div className="terminal-policy-actions">
        {config.live && <PolicySearch label="搜索白名单规则" {...{ search }}/>}
        {editable && <button type="button" className="terminal-policy-primary" onClick={() => setDialog({ action: "edit", row: null })}>
          <Plus size={15} aria-hidden="true"/>新增拉取白名单目录
        </button>}
      </div>
    </header>
    <PolicyTable name={title} {...{ collection, columns }} empty={config.live || editable ? "暂无文件拉取白名单。" : "文件拉取白名单服务尚未启用。"} />
    {editable && dialog?.action === "edit" && <PullEditor key={dialog.row?.revision}
      previous={dialog.row} nodes={organizationNodes} rows={config.live ? collection.items : rows}
      {...{ close, orgPaths, save, config, onReload }}/>}
    {editable && dialog && dialog.action !== "edit" && <PullRuleAction key={dialog.row.revision}
      previous={dialog.row} action={dialog.action} {...{ close, save, onReload }}/>}
  </section>;
}
