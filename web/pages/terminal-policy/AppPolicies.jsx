import React, { useEffect, useId, useRef, useState } from "react";
import { Monitor, Plus } from "lucide-react";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { RoundSelect } from "../../shared/RoundSelect.jsx";
import { indexPolicyOrganizations, policyScopeLabel, PolicyScopeField } from "./PolicyScopePicker.jsx";
import { PolicyFormIssue, PolicySearch, PolicyTable, usePolicyCollection, usePolicyForm, usePolicySearch } from "./policy-workspace.jsx";
import { appPolicyFields, eligibleReportedServices, isProtectedService, serviceNameError, validateAppPolicy } from "./app-policies-data.mjs";
import { comparablePolicyPath, platforms } from "./pull-policies-data.mjs";
import "./app-policies.css";

const title = "业务应用配置档案";
const newTitle = "新建业务应用配置档案";
const editTitle = "编辑业务应用配置档案";
const platformOptions = platforms.map(value => ({ value, label: value }));
function AppPolicyDialog({ title: dialogTitle, subtitle, drawer = false, confirmLabel, onClose, onConfirm, onReload, children }) {
  const form = usePolicyForm({ onCommit: onConfirm, onClose, onReload });
  const formBody = useRef(null);
  const reasonHint = useId();
  useEffect(() => {
    if (form.issue && formBody.current) formBody.current.scrollTop = formBody.current.scrollHeight;
  }, [form.issue]);

  return <Overlay open kind={drawer ? "right-drawer" : "dialog"} title={dialogTitle} subtitle={subtitle}
    onClose={form.close} className={`terminal-app-overlay ${drawer ? "terminal-app-drawer" : "terminal-app-confirm"}`}>
    <form className="terminal-app-form" onSubmit={form.submit} aria-busy={form.pending}>
      <div className="terminal-app-form-body" ref={formBody}>
        {children}
        <label className="terminal-app-field">修改原因
          <textarea aria-label="修改原因" aria-describedby={drawer ? reasonHint : undefined} rows={3} value={form.reason}
            maxLength={560} onChange={event => form.setReason(event.target.value)}/>
          {drawer && <small id={reasonHint}>本次变更会写入策略审计。</small>}
        </label>
        <PolicyFormIssue className="terminal-app-error" {...{ form }}/>
      </div>
      <footer className="terminal-app-dialog-actions">
        <button type="button" className="terminal-policy-secondary" onClick={form.close} disabled={form.pending}>取消</button>
        <button type="submit" className="terminal-policy-primary" disabled={form.pending}>{confirmLabel}</button>
      </footer>
    </form>
  </Overlay>;
}

function ReportedServicePicker({ catalog, selected, platform, onApply, onClose }) {
  const serviceKey = name => comparablePolicyPath(name, platform);
  const [picked, setPicked] = useState(() => new Map(selected.map(name => [serviceKey(name), name])));

  function choose(name, checked) {
    setPicked(current => {
      const next = new Map(current);
      if (checked) next.set(serviceKey(name), name);
      else next.delete(serviceKey(name));
      return next;
    });
  }

  return <Overlay open title="从终端服务列表选择" onClose={onClose} className="terminal-app-service-picker"
    subtitle="仅展示与档案平台、组织范围匹配的合成终端所上报的服务。">
    {catalog.length ? <ul className="terminal-app-services" aria-label="上报服务">
      {catalog.map(({ name, deviceIds }) => {
        const protectedService = isProtectedService(name);
        return <li className="terminal-app-service-option" key={name}>
          <div>
            <label className="terminal-app-service-check">
              <input type="checkbox" checked={!protectedService && picked.has(serviceKey(name))}
                disabled={Boolean(serviceNameError(name))} onChange={event => choose(name, event.target.checked)}/>
              <span>{name}</span>
            </label>
            <small className="terminal-app-sources">来源 {deviceIds.join(" / ")}</small>
          </div>
          {protectedService && <span className="shared-status">系统核心保护</span>}
        </li>;
      })}
    </ul> : <p className="shared-notice">该平台和组织尚无终端上报服务。可返回档案手动维护。</p>}
    <footer className="terminal-app-dialog-actions">
      <button type="button" className="terminal-policy-secondary" onClick={onClose}>取消</button>
      <button type="button" className="terminal-policy-primary" disabled={!catalog.length}
        onClick={() => onApply([...picked.values()].filter(name => !serviceNameError(name)))}>加入白名单</button>
    </footer>
  </Overlay>;
}

function ConfigPaths({ paths, onChange }) {
  return <section className="terminal-app-editor-section" aria-label="配置文件路径清单">
    <h3>配置文件路径清单</h3>
    {paths.map((path, index) => <div className="terminal-app-editor-line" key={index}>
      <label className="terminal-app-field">配置文件相对路径 {index + 1}
        <input value={path} maxLength={180} onChange={event => onChange(paths.map((value, row) => row === index ? event.target.value : value))}/>
      </label>
      <button type="button" className="terminal-policy-action" disabled={paths.length === 1}
        aria-label={`移除路径 ${index + 1}`} onClick={() => onChange(paths.filter((_, row) => row !== index))}>移除</button>
    </div>)}
    <button type="button" className="terminal-policy-action" onClick={() => onChange([...paths, ""])}>
      <Plus size={14} aria-hidden="true"/>添加配置文件路径
    </button>
  </section>;
}

function ServiceList({ services, platform, nodeId, onChange, onBrowse }) {
  const [pending, setPending] = useState("");
  const [error, setError] = useState("");

  function append() {
    const name = pending.trim();
    const problem = serviceNameError(name);
    if (problem) { setError(problem); return; }
    const key = comparablePolicyPath(name, platform);
    if (services.some(service => comparablePolicyPath(service, platform) === key)) {
      setError("该服务已在白名单。");
      return;
    }
    onChange([...services, name]);
    setPending("");
    setError("");
  }

  return <section className="terminal-app-editor-section" aria-label="白名单业务服务">
    <h3>白名单业务服务</h3>
    <div className="terminal-app-editor-line">
      <label className="terminal-app-field">手动输入服务名
        <input value={pending} maxLength={80} onChange={event => { setPending(event.target.value); setError(""); }}
          onKeyDown={event => { if (event.key === "Enter" && !event.nativeEvent.isComposing) { event.preventDefault(); append(); } }}/>
      </label>
      <button type="button" className="terminal-policy-secondary" onClick={append}>加入白名单</button>
    </div>
    {error && <p role="status" className="terminal-app-error">{error}</p>}
    <button type="button" className="terminal-policy-secondary" disabled={!nodeId || !onBrowse} onClick={onBrowse}>
      <Monitor size={15} aria-hidden="true"/>从终端服务列表选择
    </button>
    {!onBrowse && <small>终端服务自动发现尚未开放，当前可手动维护白名单。</small>}
    {services.length ? <ul className="terminal-app-services" aria-label="已选白名单服务">
      {services.map((name, index) => <li className="terminal-app-service-option" key={name}>
        <AtomicText value={name} copyable={false}/>
        <button type="button" className="terminal-policy-action" aria-label={`移除服务 ${name}`}
          onClick={() => onChange(services.filter((_, row) => row !== index))}>移除</button>
      </li>)}
    </ul> : <small>当前档案尚未允许重启业务服务。</small>}
  </section>;
}

function AppPolicyEditor({ previous, organizations, scopeIndex, devices, onSave, onClose, onReload, config }) {
  const [draft, setDraft] = useState(() => previous ?? {
    name: "", platform: "Windows", nodeId: "", root: "", paths: [""], services: [], enabled: true,
  });
  const [reportedOpen, setReportedOpen] = useState(false);
  const rootHint = useId();
  const update = (key, value) => setDraft(current => ({ ...current, [key]: value }));

  function save(reason, signal) {
    const { record, error } = validateAppPolicy(draft, config.live ? /^[a-f0-9]{64}$/.test(draft.nodeId) : scopeIndex.has(draft.nodeId));
    if (error) return error;
    const changes = previous ? Object.entries(appPolicyFields).filter(([key]) =>
      JSON.stringify(record[key]) !== JSON.stringify(previous[key])).map(([, label]) => label) : [];
    if (previous && !changes.length) return "尚未修改任何策略字段。";
    const message = previous ? "已修改业务应用配置档案" : "已新建业务应用配置档案";
    const summary = [message, record.name, record.platform, ...(previous ? ["修改 " + changes.join("、")] : [])].join(" · ");
    return onSave({ record: { ...record, id: previous?.id ?? (config.live ? undefined : "app-custom-" + crypto.randomUUID()) },
      previous, reason, summary }, signal);
  }

  return <>
    <AppPolicyDialog drawer title={previous ? editTitle : newTitle}
      subtitle="登记适用组织、业务配置文件和可受控重启的服务。"
      {...{ onClose, onReload }} onConfirm={save} confirmLabel="保存档案">
      <div className="terminal-app-grid">
        <label className="terminal-app-field">应用名称
          <input value={draft.name} maxLength={60} onChange={event => update("name", event.target.value)}/>
        </label>
        <div className="terminal-app-field"><span>适用平台</span>
          <RoundSelect label="适用平台" value={draft.platform} options={platformOptions} onChange={value => update("platform", value)}/>
        </div>
      </div>
      <PolicyScopeField nodes={organizations} nodeId={draft.nodeId} onChange={value => update("nodeId", value)} {...{ config }}/>
      <label className="terminal-app-field">允许落盘的业务根目录
        <input aria-label="允许落盘的业务根目录" aria-describedby={rootHint} value={draft.root} maxLength={180} onChange={event => update("root", event.target.value)}/>
        <small id={rootHint}>配置文件只能写入该业务目录。</small>
      </label>
      <ConfigPaths paths={draft.paths} onChange={value => update("paths", value)}/>
      <ServiceList services={draft.services} platform={draft.platform} nodeId={draft.nodeId}
        onChange={value => update("services", value)} onBrowse={config.live ? undefined : () => setReportedOpen(true)}/>
    </AppPolicyDialog>
    {reportedOpen && <ReportedServicePicker platform={draft.platform} selected={draft.services}
      catalog={eligibleReportedServices(devices, draft.platform, nodeId => nodeId === draft.nodeId || scopeIndex.get(nodeId)?.ancestors.includes(draft.nodeId))}
      onClose={() => setReportedOpen(false)} onApply={services => { update("services", services); setReportedOpen(false); }}/>}
  </>;
}

function PolicyStatusDialog({ previous, onSave, onClose, onReload, removing }) {
  const action = removing ? "删除" : previous.enabled ? "停用" : "启用";
  const message = "已" + action;
  function save(reason, signal) {
    const record = removing ? null : { ...previous, enabled: !previous.enabled };
    return onSave({ record, previous, reason, summary: [message, previous.name, previous.platform].join(" · ") }, signal);
  }
  return <AppPolicyDialog title={removing ? "删除配置档案" : action} subtitle={previous.name} {...{ onClose, onReload }}
    onConfirm={save} confirmLabel={`确认${action}`}>
    <p className="shared-notice">{removing ? "删除后，配置档案不再可用，审计记录继续保留。" :
      previous.enabled ? "停用后，下游向导将不再提供该项。" : "启用后，下游向导可使用该项。"}</p>
  </AppPolicyDialog>;
}

function PolicyCell({ value }) {
  return <span className="terminal-policy-cell" title={value}>{value}</span>;
}

function PolicyCodeList({ values }) {
  return values.length ? <div className="terminal-app-code-list">
    {values.map(value => <AtomicText key={value} value={value} copyable={false}/>)}
  </div> : "—";
}

export function AppPolicies({ records = [], canEdit, organizations = [], devices = [], onChange, config = {}, loadLatest }) {
  const search = usePolicySearch();
  const collection = usePolicyCollection("apps", config, records, { q: search.q });
  const [intent, setIntent] = useState(null);
  const scopeIndex = indexPolicyOrganizations(organizations);
  const scopeLabel = id => config.live ? policyScopeLabel(id) :
    id ? scopeIndex.get(id)?.path.join(" / ") ?? "设备组织未登记" : "全部设备组织";
  const begin = (action, previous) => setIntent({ action, previous });
  const close = () => setIntent(null);
  async function save(change, signal) {
    if (!canEdit) return;
    await onChange(change, signal);
    if (signal.aborted) return;
    if (!change.previous || !change.record && collection.page > 1 && collection.items.length === 1) {
      collection.changePage({ page: 1, pageSize: collection.pageSize });
    } else {
      collection.retry();
    }
    close();
  }
  const onReload = config.live && intent?.previous ? async signal => {
    const previous = await loadLatest("apps", intent.previous, signal);
    if (!signal.aborted) {
      collection.retry();
      setIntent({ ...intent, previous });
    }
  } : null;
  const columns = [
    { key: "name", header: "应用名称", renderCell: record => <strong className="terminal-policy-cell terminal-policy-cell-primary" title={record.name}>{record.name}</strong> },
    { key: "organization", header: "适用平台 / 组织", renderCell: record => <>
      <PolicyCell value={record.platform}/><PolicyCell value={scopeLabel(record.nodeId)}/>
    </> },
    { key: "root", header: "配置根目录", renderCell: record => <AtomicText value={record.root} copyable={false}/> },
    { key: "paths", header: "配置文件", renderCell: record => <PolicyCodeList values={record.paths}/> },
    { key: "services", header: "白名单业务服务", renderCell: record => <PolicyCodeList values={record.services}/> },
    { key: "enabled", header: "状态", renderCell: record => <span className={`shared-status${record.enabled ? " shared-status--success" : ""}`}>
      <span className="shared-status-dot" aria-hidden="true"/>{record.enabled ? "已启用" : "已停用"}</span> },
    { key: "actions", header: "操作", renderCell: record => canEdit ? <div className="terminal-policy-actions">
      <button type="button" className="terminal-policy-action" onClick={() => begin("edit", record)}>编辑</button>
      <button type="button" className="terminal-policy-action" onClick={() => begin("status", record)}>{record.enabled ? "停用" : "启用"}</button>
      <button type="button" className="terminal-policy-action" onClick={() => begin("delete", record)}>删除</button>
    </div> : <small className="terminal-app-readonly">只读</small> },
  ];
  return <section className="panel terminal-policy-card terminal-app-card" aria-label={title}>
    <header className="terminal-policy-card-heading">
      <div><h2>{title}</h2><p>维护业务目录、配置文件和可重启服务的档案。配置下发将在后续阶段开放。</p></div>
      <div className="terminal-policy-actions">
        {config.live && <PolicySearch label="搜索配置档案" {...{ search }}/>}
        {canEdit && <button type="button" className="terminal-policy-primary" onClick={() => begin("new")}>
          <Plus size={15} aria-hidden="true"/>{newTitle}
        </button>}
      </div>
    </header>
    <div className="terminal-app-table">
      <PolicyTable name={title} {...{ collection, columns }}
        empty={config.live || canEdit ? "暂无业务应用配置档案。" : "配置档案服务尚未启用。"}/>
    </div>
    {intent && canEdit && (["status", "delete"].includes(intent.action) ?
      <PolicyStatusDialog key={intent.previous.revision} previous={intent.previous} onSave={save} onClose={close}
        removing={intent.action === "delete"} {...{ onReload }}/> :
      <AppPolicyEditor key={intent.previous?.revision} previous={intent.previous}
        {...{ organizations, scopeIndex, devices, config, onReload }} onSave={save} onClose={close}/>)}
  </section>;
}
