import React, { useEffect, useId, useState } from "react";
import { Plus } from "lucide-react";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { RoundSelect, selectOptions } from "../../shared/RoundSelect.jsx";
import { readTerminalPolicy } from "../../terminal-policy-client.mjs";
import { PolicyFormIssue, PolicySearch, PolicyTable, usePolicyCollection, usePolicyForm, usePolicySearch } from "./policy-workspace.jsx";
import {
  commonParameterPlatforms, initialParameterValue, numericParameter, parameterControlTypes, parameterPlatforms, parameterValueText,
  splitParameterOptions, validateParameter, validateParameterValue,
} from "./parameter-policies-data.mjs";
import "./parameter-policies.css";

const emptyRows = [];
const parameterFields = {
  name: "参数中文名", type: "控件类型", min: "最小值", max: "最大值", options: "下拉选项",
  defaultValue: "默认值", platforms: "适用平台", minVersion: "最低 Agent 版本",
};
const templateFields = { name: "模板名称", values: "包含的参数和值" };
const controlOptions = selectOptions(parameterControlTypes);
const booleanOptions = [{ value: "true", label: "开启" }, { value: "false", label: "关闭" }];

function Cell({ value, mono = false, primary = false, secondary = false }) {
  const className = ["terminal-policy-cell", mono && "mono",
    primary && "terminal-policy-cell-primary", secondary && "terminal-parameter-key"].filter(Boolean).join(" ");
  return <span className={className} title={value}>{value}</span>;
}

function PolicyStatus({ enabled }) {
  return <span className={"shared-status shared-status--" + (enabled ? "success" : "neutral")}>
    <span className="shared-status-dot" aria-hidden="true"/>{enabled ? "已启用" : "已停用"}
  </span>;
}

function TextField({ label, hint, children }) {
  const hintId = useId();
  return <div className="terminal-parameter-field">
    <label><span>{label}</span>{hint ? React.cloneElement(children, { "aria-describedby": hintId }) : children}</label>
    {hint && <small id={hintId}>{hint}</small>}
  </div>;
}

function NumberInput({ value, onChange }) {
  return <input type="number" step="any" value={Number.isFinite(value) ? value : ""}
    onChange={event => onChange(event.target.valueAsNumber)}/>;
}

function ParameterValue({ label, definition, value, onChange }) {
  let control;
  if (definition.type === "boolean") {
    control = <RoundSelect label={label} options={booleanOptions} value={String(value)} onChange={next => onChange(next === "true")}/>;
  } else if (definition.type === "select") {
    control = <RoundSelect label={label} options={definition.options.map(option => ({ value: option, label: option }))}
      value={value} onChange={onChange}/>;
  } else if (numericParameter(definition.type)) {
    control = <NumberInput value={value} onChange={onChange}/>;
  } else {
    control = <input type={definition.type === "time" ? "time" : "text"} maxLength={120}
      value={value} onChange={event => onChange(event.target.value)}/>;
  }
  return <TextField label={label}>{control}</TextField>;
}

function samePolicyField(key, before, after) {
  if (key !== "values") return JSON.stringify(before) === JSON.stringify(after);
  const keys = Object.keys(before);
  return keys.length === Object.keys(after).length &&
    keys.every(name => Object.hasOwn(after, name) && Object.is(before[name], after[name]));
}

function commitEdit({ save, module, previous, record, fields, reason, message, signal }) {
  const changed = previous ? Object.entries(fields).filter(([key]) =>
    !samePolicyField(key, previous[key], record[key])).map(([, label]) => label) : [];
  if (previous && !changed.length) return "尚未修改任何策略字段。";
  const summary = `${message} · ${record.name}${changed.length ? " · 修改 " + changed.join("、") : ""}`;
  return save(module, { previous, record, reason, summary }, signal);
}

function ParameterDialog({ title, subtitle, submitText, onSubmit, onClose, onReload, drawer, disabled = false, children }) {
  const form = usePolicyForm({ onCommit: onSubmit, onClose, onReload });

  return <Overlay open title={title} subtitle={subtitle} onClose={form.close}
    kind={drawer ? "right-drawer" : "dialog"}
    className={"terminal-parameter-overlay" + (drawer ? " terminal-parameter-drawer" : "")}>
    <form noValidate className="terminal-parameter-form" onSubmit={form.submit} aria-busy={form.pending}>
      <div className="terminal-parameter-form-body">
        {children}
        <TextField label="修改原因" hint={drawer ? "本次变更会写入策略审计。" : undefined}>
          <textarea value={form.reason} rows={3} maxLength={560} onChange={event => form.setReason(event.target.value)}/>
        </TextField>
        <PolicyFormIssue className="shared-notice shared-notice--error" {...{ form }}/>
      </div>
      <footer className="terminal-parameter-dialog-actions">
        <button type="button" onClick={form.close} disabled={form.pending}>取消</button>
        <button type="submit" disabled={disabled || form.pending}>{submitText}</button>
      </footer>
    </form>
  </Overlay>;
}

function ParameterEditor({ previous, definitions, save, close, onReload }) {
  const [draft, setDraft] = useState(() => previous ?? {
    key: "", name: "", type: "number", min: 0, max: 100, options: ["默认"], defaultValue: 0,
    platforms: parameterPlatforms, minVersion: "1.21.0", enabled: true,
  });
  const [optionText, setOptionText] = useState(() => draft.options.join(", "));
  const update = patch => setDraft(current => ({ ...current, ...patch }));

  function changeOptions(text) {
    const options = splitParameterOptions(text);
    setOptionText(text);
    update({ options, defaultValue: options.includes(draft.defaultValue) ? draft.defaultValue : options[0] ?? "" });
  }

  function submit(reason, signal) {
    const record = { ...draft, key: draft.key.trim(), name: draft.name.trim(), minVersion: draft.minVersion.trim() };
    const issue = validateParameter(record, definitions, previous);
    if (issue) return issue;
    const message = previous ? "已修改参数定义" : "已注册参数定义";
    return commitEdit({ save, module: "params", previous, record, fields: parameterFields, reason, message, signal });
  }

  return <ParameterDialog drawer title={previous ? "编辑参数定义" : "注册新参数定义"}
    subtitle="定义向导控件、取值及支持此参数的终端。" submitText="保存参数定义" onSubmit={submit} onClose={close} {...{ onReload }}>
    <div className="terminal-parameter-form-grid">
      <TextField label="参数中文名">
        <input maxLength={60} value={draft.name} onChange={event => update({ name: event.target.value })}/>
      </TextField>
      <TextField label="参数 Key">
        <input maxLength={64} readOnly={Boolean(previous)} value={draft.key} onChange={event => update({ key: event.target.value })}/>
      </TextField>
      <TextField label="控件类型">
        <RoundSelect label="控件类型" value={draft.type} options={controlOptions}
          onChange={type => update({ type, defaultValue: initialParameterValue(type, draft.min, draft.options) })}/>
      </TextField>
      <TextField label="最低 Agent 版本">
        <input maxLength={24} value={draft.minVersion} onChange={event => update({ minVersion: event.target.value })}/>
      </TextField>
    </div>
    {numericParameter(draft.type) && <div className="terminal-parameter-form-grid">
      <TextField label="最小值"><NumberInput value={draft.min} onChange={min => update({ min })}/></TextField>
      <TextField label="最大值"><NumberInput value={draft.max} onChange={max => update({ max })}/></TextField>
    </div>}
    {draft.type === "select" && <TextField label="下拉选项" hint="用逗号分隔，例如 debug, info, warn, error。">
      <input maxLength={180} value={optionText} onChange={event => changeOptions(event.target.value)}/>
    </TextField>}
    <ParameterValue label="默认值" definition={draft} value={draft.defaultValue} onChange={defaultValue => update({ defaultValue })}/>
    <fieldset className="terminal-parameter-platforms"><legend>适用平台</legend>
      {parameterPlatforms.map(platform => <label key={platform} className="terminal-parameter-check">
        <input type="checkbox" checked={draft.platforms.includes(platform)} onChange={event => {
          const selected = event.target.checked;
          update({ platforms: parameterPlatforms.filter(item => item === platform ? selected : draft.platforms.includes(item)) });
        }}/>{platform}
      </label>)}
    </fieldset>
  </ParameterDialog>;
}

function TemplateEditor({ previous, definitions, save, close, onReload, config }) {
  const [name, setName] = useState(previous?.name ?? "");
  const [values, setValues] = useState(() => previous?.values ?? {});
  const [included, setIncluded] = useState(() => new Set(Object.keys(previous?.values ?? {})));
  const [selected, setSelected] = useState(() => new Map(definitions.filter(item => included.has(item.key)).map(item => [item.key, item])));
  const [hydrate, setHydrate] = useState(() => ({ pending: Boolean(config.live && previous), error: null, version: 0 }));
  const query = usePolicyCollection("params", config, definitions, { enabled: true });
  const listed = config.live ? query.items : definitions;
  const active = [...new Map([...selected.values(), ...listed].filter(item => item.enabled).map(item => [item.key, item])).values()];
  const setValue = (key, value) => setValues(current => ({ ...current, [key]: value }));

  useEffect(() => {
    if (!config.live || !previous) return;
    const controller = new AbortController();
    const signal = controller.signal;
    async function load() {
      try {
        const keys = Object.keys(previous.values);
        const ready = new Map();
        for (let index = 0; index < keys.length; index += 6) {
          const batch = await Promise.all(keys.slice(index, index + 6).map(key => readTerminalPolicy("params", key, signal)));
          if (signal.aborted) return;
          for (const row of batch) ready.set(row.key, row);
        }
        setSelected(ready);
        setHydrate(state => ({ ...state, pending: false }));
      } catch (error) {
        if (signal.aborted) return;
        if ([401, 403].includes(error.status) && error.code !== "CROSS_ORIGIN") config.reportAccessFailure?.(error.status);
        setHydrate(state => ({ ...state, pending: false, error }));
      }
    }
    void load();
    return () => controller.abort();
  }, [config.live, config.reportAccessFailure, previous, hydrate.version]);

  function toggle(definition, checked) {
    const { key, defaultValue } = definition;
    setIncluded(current => {
      const next = new Set(current);
      if (checked) next.add(key);
      else next.delete(key);
      return next;
    });
    setSelected(current => {
      const next = new Map(current);
      if (checked) next.set(key, definition);
      else next.delete(key);
      return next;
    });
    if (checked && !Object.hasOwn(values, key)) setValue(key, defaultValue);
  }

  function submit(reason, signal) {
    const trimmed = name.trim();
    if (!trimmed) return "请填写模板名称。";
    if (!included.size) return "请至少选择一项模板参数。";
    const entries = [];
    const participating = [];
    for (const key of included) {
      const definition = active.find(item => item.key === key);
      if (!definition) return "模板中的参数已停用，请重新选择。";
      const value = values[key];
      const issue = validateParameterValue(definition, value);
      if (issue) return definition.name + "：" + issue;
      entries.push([key, value]);
      participating.push(definition);
    }
    if (!commonParameterPlatforms(participating).length) return "模板中的参数至少须共享一个适用平台。";
    const record = { id: previous?.id ?? (config.live ? undefined : "template-" + crypto.randomUUID()), name: trimmed,
      values: Object.fromEntries(entries), enabled: previous?.enabled ?? true };
    const message = previous ? "已修改参数模板" : "已新建参数模板";
    return commitEdit({ save, module: "templates", previous, record, fields: templateFields, reason, message, signal });
  }

  return <ParameterDialog drawer title={previous ? "编辑参数模板" : "新建参数模板"}
    subtitle="选择模板包含的参数与预置值。" submitText="保存模板" onSubmit={submit} onClose={close}
    disabled={hydrate.pending || Boolean(hydrate.error)} {...{ onReload }}>
    <TextField label="模板名称"><input maxLength={60} value={name} onChange={event => setName(event.target.value)}/></TextField>
    {(query.loading || hydrate.pending) && <p className="shared-notice" role="status">正在读取参数定义…</p>}
    {(query.error || hydrate.error) && <div className="shared-notice shared-notice--error" role="alert">
      参数定义暂不可用。 <button className="terminal-policy-secondary" type="button" onClick={() => {
        if (query.error) query.retry();
        if (hydrate.error) setHydrate(state => ({ pending: true, error: null, version: state.version + 1 }));
      }}>重试</button>
    </div>}
    {!hydrate.pending && !hydrate.error && (active.length ? <div className="terminal-parameter-form-grid terminal-template-picks">
      {active.map(definition => <div className="terminal-template-item" key={definition.key}>
        <label className="terminal-parameter-check">
          <input type="checkbox" checked={included.has(definition.key)}
            onChange={event => toggle(definition, event.target.checked)}/>{definition.name}
        </label>
        {included.has(definition.key) && <ParameterValue label={definition.name + " 模板值"} definition={definition}
          value={values[definition.key]} onChange={value => setValue(definition.key, value)}/>}
      </div>)}
    </div> : !query.loading && !query.error && <p className="shared-notice">暂无已启用参数。请先注册或启用参数定义。</p>)}
    {config.live && (query.page > 1 || query.total > query.pageSize) && <Pagination compact listKey="启用参数定义"
      page={query.page} pageSize={query.pageSize} total={query.total} onChange={query.changePage}/>}
  </ParameterDialog>;
}

function StatusDialog({ record, module, save, close, onReload, removing }) {
  const action = removing ? "删除" : record.enabled ? "停用" : "启用";
  const title = removing ? "删除" + (module === "params" ? "参数定义" : "参数模板") : action;
  return <ParameterDialog {...{ title, onReload }} subtitle={record.name} submitText={"确认" + action}
    onSubmit={(reason, signal) => save(module, { previous: record, record: removing ? null : { ...record, enabled: !record.enabled },
      reason, summary: "已" + action + " · " + record.name }, signal)} onClose={close}>
    <p className="shared-notice">{removing ? "删除后，该项将从列表移除，审计记录继续保留。" :
      record.enabled ? "停用后，下游向导将不再提供该项。" : "启用后，下游向导可使用该项。"}</p>
  </ParameterDialog>;
}

function ParameterTable({ name, description, collection, columns, idKey, canEdit, addText, onAdd, empty, search }) {
  const id = useId();
  return <section className={`panel terminal-policy-card terminal-parameter-table terminal-parameter-table--${idKey === "key" ? "definitions" : "templates"}`} aria-labelledby={id}>
    <header className="terminal-policy-card-heading">
      <div><h2 id={id}>{name}</h2><p>{description}</p></div>
      <div className="terminal-policy-actions">
        {search && <PolicySearch label={"搜索" + name} {...{ search }}/>}
        {canEdit && <button type="button" className="terminal-policy-primary" onClick={onAdd}>
          <Plus size={15} aria-hidden="true"/>{addText}
        </button>}
      </div>
    </header>
    <PolicyTable {...{ name, collection, columns, idKey, empty }}/>
  </section>;
}

export function ParameterPolicies({ preview, config = {}, canEdit, onChange, loadLatest }) {
  const [intent, setIntent] = useState(null);
  const definitionSearch = usePolicySearch();
  const templateSearch = usePolicySearch();
  const definitionList = usePolicyCollection("params", config, preview?.params ?? emptyRows, { q: definitionSearch.q });
  const templateList = usePolicyCollection("templates", config, preview?.templates ?? emptyRows, { q: templateSearch.q });
  const definitions = definitionList.items;
  const open = (module, kind, record) => setIntent({ module, kind, record });
  const close = () => setIntent(null);
  async function save(module, change, signal) {
    await onChange(module, change, signal);
    if (signal.aborted) return;
    const collection = module === "params" ? definitionList : templateList;
    if (!change.previous || !change.record && collection.page > 1 && collection.items.length === 1) {
      collection.changePage({ page: 1, pageSize: collection.pageSize });
    } else {
      collection.retry();
    }
    close();
  }
  const onReload = config.live && intent?.record ? async signal => {
    const record = await loadLatest(intent.module, intent.record, signal);
    if (!signal.aborted) {
      (intent.module === "params" ? definitionList : templateList).retry();
      setIntent({ ...intent, record });
    }
  } : null;
  const actions = module => ({
    key: "actions", header: "操作", renderCell: record => canEdit ? <div className="terminal-policy-actions">
      <button type="button" className="terminal-policy-action" onClick={() => open(module, "edit", record)}>编辑</button>
      <button type="button" className="terminal-policy-action" onClick={() => open(module, "status", record)}>{record.enabled ? "停用" : "启用"}</button>
      <button type="button" className="terminal-policy-action" onClick={() => open(module, "delete", record)}>删除</button>
    </div> : <span className="terminal-parameter-key">只读</span>,
  });
  const status = { key: "enabled", header: "状态", renderCell: row => <PolicyStatus enabled={row.enabled}/> };
  const definitionColumns = [
    { key: "name", header: "参数定义", renderCell: row => <div className="terminal-parameter-identity"><Cell value={row.name} primary/><Cell value={row.key} mono secondary/></div> },
    { key: "type", header: "控件", renderCell: row => <Cell value={parameterControlTypes[row.type]}/> },
    { key: "defaultValue", header: "默认值", renderCell: row => <Cell value={parameterValueText(row.defaultValue)} mono/> },
    { key: "range", header: "范围或选项", renderCell: row => <Cell value={numericParameter(row.type) ? `${row.min} – ${row.max}` :
      row.type === "select" ? row.options.join(" / ") : "—"} mono/> },
    { key: "platforms", header: "适用平台", renderCell: row => <Cell value={row.platforms.join(" / ")}/> },
    { key: "minVersion", header: "最低 Agent", renderCell: row => <Cell value={row.minVersion} mono/> },
    status, actions("params"),
  ];
  const names = new Map(definitions.map(definition => [definition.key, definition.name]));
  const templateColumns = [
    { key: "name", header: "模板名称", renderCell: row => <Cell value={row.name} primary/> },
    { key: "count", header: "参数数", renderCell: row => <Cell value={Object.keys(row.values).length + " 项"} mono/> },
    { key: "values", header: "参数与预设值", renderCell: row => <Cell value={Object.entries(row.values)
      .map(([key, value]) => (names.get(key) ?? key) + " " + parameterValueText(value)).join(" · ")}/> },
    status, actions("templates"),
  ];

  return <>
    <ParameterTable name="参数字典" description="终端运行参数向导从已启用的定义读取控件、范围和版本要求。"
      collection={definitionList} columns={definitionColumns} idKey="key" canEdit={canEdit} addText="注册新参数定义"
      search={config.live && definitionSearch} onAdd={() => open("params", "edit")}
      empty={preview || config.live ? "暂无参数定义。" : "参数定义服务尚未启用。"}/>
    <ParameterTable name="参数模板" description="维护常用参数组合，参数下发将在后续阶段开放。"
      collection={templateList} columns={templateColumns} idKey="id" canEdit={canEdit} addText="新建参数模板"
      search={config.live && templateSearch} onAdd={() => open("templates", "edit")}
      empty={preview || config.live ? "暂无参数模板。" : "参数模板服务尚未启用。"}/>
    {canEdit && ["status", "delete"].includes(intent?.kind) && <StatusDialog key={intent.record.revision}
      record={intent.record} module={intent.module} removing={intent.kind === "delete"} {...{ save, close, onReload }}/>}
    {canEdit && intent?.kind === "edit" && (intent.module === "params" ?
      <ParameterEditor key={intent.record?.revision} previous={intent.record} {...{ definitions, save, close, onReload }}/> :
      <TemplateEditor key={intent.record?.revision} previous={intent.record} definitions={preview?.params ?? emptyRows}
        {...{ save, close, onReload, config }}/>)}
  </>;
}
