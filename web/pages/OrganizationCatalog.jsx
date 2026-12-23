import React, { useRef, useState } from "react";
import { ChevronRight, Folder, Pencil, Plus, Trash2 } from "lucide-react";
import { listLabelValues } from "../management-client.mjs";
import { AtomicText } from "../shared/AtomicText.jsx";
import { DataTable } from "../shared/DataTable.jsx";
import { loadOrganizationNodes } from "../shared/organization-client.mjs";
import { Overlay } from "../shared/OverlayHost.jsx";
import { Pagination } from "../shared/Pagination.jsx";
import { RoundSelect, selectOptions } from "../shared/RoundSelect.jsx";
import { consoleHref } from "../shell/route.mjs";
import { ReadNotice, ReviewMutation, useReviewRead } from "./jarvis/GovernanceReviewUI.jsx";
import {
  buildLabelKeyPayload, buildProjectPayload, canWriteOrganization, deleteLabelKey, deleteLabelValue, deleteProject, LABEL_KINDS,
  loadLabelKeys, loadProjects, organizationDimensionLabel, saveLabelKey, saveLabelValue, saveProject,
} from "./organization-data.mjs";
import "./organization-catalog-workspace.css";

const LABEL_CATEGORIES = { ...LABEL_KINDS, dimension: "维度标签" };
const PROJECT_FORM = { kind: "right-drawer", className: "org-catalog-dialog org-project-editor" };
const CATALOG_DIALOG = "org-catalog-dialog";
const DELETE_DIALOG = "org-catalog-dialog org-catalog-confirm-delete";
const labelName = row => row.kind === "dimension" ? organizationDimensionLabel(row.key, row.description) : row.key;

function TextField({ label, ...props }) {
  return <label className="org-catalog-field"><span>{label}</span><input {...props}/></label>;
}

function ProjectEditor({ row, projectIDs, keys, dimensionNames, reportAccessFailure, ...dialog }) {
  const [id, setId] = useState(row?.id ?? "");
  const [name, setName] = useState(row?.display_name ?? "");
  const [draft, setDraft] = useState(row?.dimensions ?? []);
  const [dictionaryHelp, setDictionaryHelp] = useState(false);
  const dimensionFields = useRef(null);
  const [confirmed, setConfirmed] = useState(false);
  const [removing, setRemoving] = useState(null);
  const known = keys.data?.filter(item => item.kind === "dimension") ?? [];
  const registered = new Set(known.map(item => item.key));
  const unused = known.some(item => !draft.includes(item.key));
  const duplicates = !row && projectIDs.has(id.trim());
  const invalid = keys.data && draft.some(key => key && !registered.has(key));

  function updateDimensions(next) {
    setDraft(next);
    setConfirmed(false);
    setDictionaryHelp(false);
  }

  function move(index, step) {
    const next = [...draft];
    [next[index], next[index + step]] = [next[index + step], next[index]];
    updateDimensions(next);
  }

  function addDimension() {
    if (!keys.data) return;
    if (!unused) {
      setDictionaryHelp(true);
      return;
    }
    const blank = draft.indexOf("");
    if (blank < 0) updateDimensions([...draft, ""]);
    else dimensionFields.current?.querySelectorAll('[role="combobox"]')[blank]?.focus();
  }

  return <ReviewMutation title={row ? "编辑项目与维度" : "新增项目"}
    subtitle="维度顺序会更新组织树层级，现有设备标签保留。"
    {...PROJECT_FORM} confirmLabel="保存维度" {...dialog} reportAccessFailure={reportAccessFailure}
    disabled={!keys.data || duplicates || invalid || draft.includes("") || !id.trim() || !name.trim() || !!row && !confirmed}
    confirm={(_, signal) => saveProject(buildProjectPayload({ id: row ? id : id.trim(), display_name: name, dimensions: draft }, keys.data), signal)}>
    <TextField label="项目名称" value={name} maxLength={128} required onChange={event => { setName(event.target.value); setConfirmed(false); }}/>
    {!row && <TextField label="项目 ID" value={id} maxLength={64} required onChange={event => setId(event.target.value)}/>}
    {duplicates && <p role="alert" className="jv-note">项目 ID 已存在，请从项目卡片进入编辑。</p>}
    <ReadNotice read={keys} name="维度定义"/>
    <div ref={dimensionFields} className="org-catalog-field">
      <span>有序维度列表</span>
      {draft.length > 0 && <ol className="org-catalog-dimension-rows" aria-label="有序维度列表">
        {draft.map((key, index) => <li key={index}>
          <span className="org-catalog-index" aria-hidden="true">{index + 1}</span>
          <RoundSelect label={`第 ${index + 1} 层维度`} value={key} onChange={value =>
            updateDimensions(draft.map((previous, position) => position === index ? value : previous))}
            options={[{ value: "", label: "选择标签字典中的维度" }, ...known.filter(item => item.key === key || !draft.includes(item.key))
              .map(item => ({ value: item.key, label: dimensionNames.get(item.key) })),
              ...(key && !registered.has(key) ? [{ value: key, label: organizationDimensionLabel(key), disabled: true }] : [])]}/>
          <div className="org-catalog-actions">
            <button type="button" className="org-catalog-button org-catalog-ghost" disabled={index === 0} onClick={() => move(index, -1)}>上移</button>
            <button type="button" className="org-catalog-button org-catalog-ghost" disabled={index === draft.length - 1} onClick={() => move(index, 1)}>下移</button>
            <button type="button" className="org-catalog-button org-catalog-remove" onClick={() => setRemoving(index)}>删除</button>
          </div>
        </li>)}
      </ol>}
      <button type="button" className="org-catalog-button org-catalog-ghost org-catalog-add"
        onClick={addDimension}><Plus size={15} aria-hidden="true"/>新增维度</button>
      {dictionaryHelp && keys.data && !unused && <div className="org-catalog-dimension-help">
        <p role="status">没有可添加的维度。请先在标签字典新增维度标签。</p>
        <div className="org-catalog-actions">
          <a href={consoleHref("organization", "labels")} target="_blank" rel="noreferrer">前往标签字典</a>
          <button type="button" className="org-catalog-button org-catalog-ghost" onClick={keys.retry}>刷新可选维度</button>
        </div>
      </div>}
    </div>
    {invalid && <p role="alert" className="jv-note">请替换或移除未登记的维度。</p>}
    {row && <>
      <p className="jv-note">新增、删除或重排维度会改变组织路径。部分预建节点可能不再显示，设备现有标签保留。</p>
      <label className="org-catalog-check"><input type="checkbox" checked={confirmed} onChange={event => setConfirmed(event.target.checked)}/>
        我已核对项目维度调整的影响
      </label>
    </>}
    {removing !== null && <Overlay open title="删除维度" className={DELETE_DIALOG} onClose={() => setRemoving(null)}>
      <p className="org-catalog-delete-copy">从待保存的维度列表中删除「{(dimensionNames.get(draft[removing]) ?? draft[removing]) || "空白维度"}」。已记录的设备标签会保留。</p>
      <div className="org-catalog-footer">
        <button type="button" className="org-catalog-button" onClick={() => setRemoving(null)}>取消</button>
        <button type="button" className="org-catalog-button org-catalog-remove" onClick={() => {
          updateDimensions(draft.filter((_, position) => position !== removing));
          setRemoving(null);
        }}>删除维度</button>
      </div>
    </Overlay>}
  </ReviewMutation>;
}

function ProjectCard({ row, count, loadingCount, dimensionNames, writable, setIntent }) {
  return <article className="panel org-catalog-project">
    <header className="org-catalog-card-bar">
      <span className="org-catalog-project-icon"><Folder size={17} aria-hidden="true"/></span>
      <span className="org-catalog-badge org-catalog-blue">{row.dimensions.length} 层维度</span>
    </header>
    <div className="org-catalog-project-title">
      <h2>{row.display_name}</h2>
      <AtomicText value={row.id}/>
    </div>
    <div className="org-catalog-dimension-chain" aria-label="项目维度">
      {row.dimensions.length ? row.dimensions.map((key, index) => <React.Fragment key={index + ":" + key}>
        {index > 0 && <ChevronRight size={13} aria-hidden="true"/>}
        <span title={key}>{dimensionNames.get(key) ?? organizationDimensionLabel(key)}</span>
      </React.Fragment>) : <span className="org-catalog-muted">未设置维度</span>}
    </div>
    <footer className="org-catalog-card-bar org-catalog-card-foot">
      <span className="org-catalog-muted">{loadingCount ? "正在读取终端数…" : count == null ? "设备数暂不可用" : `${count} 台终端`}</span>
      {writable && <div className="org-catalog-actions">
        <button type="button" className="org-catalog-button" onClick={() => setIntent({ row, kind: "edit" })}>编辑维度</button>
        <button type="button" className="org-catalog-button org-catalog-icon org-catalog-ghost" aria-label="删除项目" title="删除项目"
          onClick={() => setIntent({ row, kind: "remove" })}><Trash2 size={15} aria-hidden="true"/></button>
      </div>}
    </footer>
  </article>;
}

async function projectCounts(signal) {
  const pageSize = 50;
  const counts = new Map();
  for (let page = 1; ; page++) {
    const result = await loadOrganizationNodes({ page, pageSize }, signal);
    for (const node of result.items) if (node.kind === "project") counts.set(node.project_id, node.device_count);
    if (result.total <= page * pageSize || result.items.length < pageSize) return counts;
  }
}

export function OrganizationProjects({ session, reportAccessFailure }) {
  const projects = useReviewRead("projects:" + session.version, loadProjects, reportAccessFailure);
  const keys = useReviewRead("project-dimensions:" + session.version, loadLabelKeys, reportAccessFailure);
  const dimensionNames = new Map((keys.data ?? []).filter(row => row.kind === "dimension").map(row => [row.key, labelName(row)]));
  const counts = useReviewRead(projects.data ? JSON.stringify([session.version, projects.data.map(row => [row.id, row.dimensions])]) : null,
    projectCounts, reportAccessFailure);
  const [intent, setIntent] = useState(null);
  const writable = canWriteOrganization(session);
  const close = () => setIntent(null);
  const done = () => { close(); projects.retry(); };
  const dialog = { close, done, reload: projects.retry, reportAccessFailure };

  return <section className="org-catalog-workspace" aria-label="项目分组">
    <div className="org-catalog-intro">
      <p>项目通过自身的有序维度定义组织层级，终端按标签匹配归入对应节点。</p>
      {writable && projects.data && <button type="button" className="org-catalog-button org-catalog-primary" onClick={() => setIntent({ kind: "edit" })}>
        <Plus size={15} aria-hidden="true"/>新增项目
      </button>}
    </div>
    <ReadNotice read={projects} name="项目维度定义"/>
    {projects.data?.length === 0 && <p className="panel org-catalog-empty">暂无项目维度定义。</p>}
    {projects.data?.length > 0 && <div className="org-catalog-project-grid">
      {projects.data.map(row => <ProjectCard key={row.id} row={row} {...{ dimensionNames, writable, setIntent }}
        count={counts.data?.get(row.id)} loadingCount={counts.loading}/>)}
    </div>}
    {intent?.kind === "edit" && writable && <ProjectEditor {...{ keys, dimensionNames }} {...dialog} row={intent.row}
      projectIDs={new Set((projects.data ?? []).map(row => row.id))}/>}
    {intent?.kind === "remove" && writable && <ReviewMutation title="删除项目" className={DELETE_DIALOG} confirmLabel="删除项目" {...dialog}
      confirm={(_, signal) => deleteProject(intent.row.id, signal)}>
      <p>项目 <strong>{intent.row.display_name}</strong></p>
      <p className="jv-note">删除后该项目及其预建组织节点不再显示。现有设备标签保留，依赖此项目的组织筛选可能发生变化。</p>
    </ReviewMutation>}
  </section>;
}

function LabelKeyEditor({ row, registered, ...dialog }) {
  const [key, setKey] = useState(row?.key ?? "");
  const [kind, setKind] = useState(row?.kind ?? "dimension");
  const [controlled, setControlled] = useState(row?.controlled ?? false);
  const [description, setDescription] = useState(row?.description ?? "");
  const exists = !row && registered.has(key.trim());
  return <ReviewMutation title={row ? "编辑标签键" : "新增标签键"} className={CATALOG_DIALOG} {...dialog}
    disabled={!key.trim() || exists}
    confirm={(_, signal) => saveLabelKey(buildLabelKeyPayload({ key: row ? key : key.trim(), kind, controlled, description }), signal)}>
    <TextField label="标签键" value={key} readOnly={!!row} maxLength={64} required onChange={event => setKey(event.target.value)}/>
    {exists && <p className="jv-note" role="alert">标签键已登记，请从标签行进入编辑。</p>}
    <div className="org-catalog-field"><span>类别</span>
      <RoundSelect label="标签类型" value={kind} onChange={setKind} options={selectOptions(LABEL_CATEGORIES)}/>
    </div>
    <label className="org-catalog-check"><input type="checkbox" checked={controlled} onChange={event => setControlled(event.target.checked)}/>
      启用受控词表
    </label>
    <TextField label="说明" value={description} maxLength={200} onChange={event => setDescription(event.target.value)}/>
    {row && <p className="jv-note">变更类别或取值约束会影响后续校验，以及引用该标签的组织层级与分区。</p>}
  </ReviewMutation>;
}

function AllowedValueSummary({ row, session, revision, reportAccessFailure }) {
  const read = useReviewRead(JSON.stringify([session.version, row.key, revision]),
    signal => listLabelValues(row.key, signal), reportAccessFailure);
  if (read.error) return <span className="org-catalog-muted">暂不可读</span>;
  if (!read.data) return <span className="org-catalog-muted">正在读取…</span>;
  if (read.data.length === 0) return <span className="org-catalog-muted">{row.controlled ? "暂无限定值" : "开放值"}</span>;
  return <span title={row.description || undefined}>{read.data.slice(0, 3).join("、")}{read.data.length > 3 && ` 等 ${read.data.length} 项`}</span>;
}

function LabelValues({ row, close, session, reportAccessFailure, saved, valuesChanged }) {
  const [intent, setIntent] = useState(null);
  const [nextValue, setNextValue] = useState("");
  const [controlled, setControlled] = useState(row.controlled);
  const data = useReviewRead(JSON.stringify([session.version, row.key]),
    signal => listLabelValues(row.key, signal), reportAccessFailure);
  const writable = canWriteOrganization(session);
  const name = labelName(row);
  const title = `${writable ? "管理" : "查看"}允许值 · ${name}`;
  const closeMutation = () => setIntent(null);
  const done = () => {
    if (intent?.kind === "create") setNextValue("");
    closeMutation();
    data.retry();
    valuesChanged(row.key);
  };
  const dialog = { close: closeMutation, done, reload: data.retry, reportAccessFailure };
  const exists = data.data?.includes(nextValue.trim());
  const canAdd = !!nextValue.trim() && !exists;
  const contents = <>
    {name !== row.key && <p className="org-catalog-label-reference">标签键 <code className="org-catalog-label-key">{row.key}</code></p>}
    {writable && <label className="org-catalog-check">
      <input type="checkbox" checked={controlled} onChange={event => setControlled(event.target.checked)}/>启用受控词表
    </label>}
    <ReadNotice read={data} name="允许值"/>
    {data.data?.length === 0 && <p className="org-catalog-muted">暂无限定值</p>}
    {data.data?.length > 0 && <ul className="org-catalog-values" aria-label="允许值">
      {data.data.map(value => <li key={value}>
        <span>{value}</span>
        {writable && <button type="button" className="org-catalog-button org-catalog-remove" onClick={() => setIntent({ kind: "remove", value })}>移除</button>}
      </li>)}
    </ul>}
    {writable && data.data && <div className="org-catalog-add-value">
      <input aria-label="添加允许值" placeholder="添加允许值" value={nextValue} maxLength={128} onChange={event => setNextValue(event.target.value)}
        onKeyDown={event => {
          if (event.key !== "Enter" || event.nativeEvent.isComposing) return;
          event.preventDefault();
          if (canAdd) setIntent({ kind: "create" });
        }}/>
      <button type="button" className="org-catalog-button" disabled={!canAdd} onClick={() => setIntent({ kind: "create" })}>添加</button>
    </div>}
    {writable && exists && <p className="org-catalog-muted" role="status">这个允许值已登记。</p>}
    {writable && intent?.kind === "create" && <ReviewMutation title="新增允许值" className={CATALOG_DIALOG} {...dialog}
      disabled={!canAdd} confirm={(_, signal) => saveLabelValue(row.key, nextValue, signal)}>
      <TextField label="允许值" value={nextValue} maxLength={128} required onChange={event => setNextValue(event.target.value)}/>
    </ReviewMutation>}
    {writable && intent?.kind === "remove" && <ReviewMutation title="移除允许值" className={DELETE_DIALOG} confirmLabel="移除允许值" {...dialog}
      confirm={(_, signal) => deleteLabelValue(row.key, intent.value, signal)}>
      <p>将不再允许录入「{intent.value}」。</p>
      <p className="jv-note">移除允许值可能影响受控维度路径和标签值校验。</p>
    </ReviewMutation>}
  </>;

  if (writable) return <ReviewMutation title={title} subtitle="受控词表限制录入的标签值，允许值逐项确认保存。"
    className={CATALOG_DIALOG} confirmLabel="保存词表" close={close} done={saved} reload={saved} reportAccessFailure={reportAccessFailure}
    disabled={controlled === row.controlled} confirm={(_, signal) => saveLabelKey(buildLabelKeyPayload({ ...row, controlled }), signal)}>
    {contents}
  </ReviewMutation>;
  return <Overlay open title={title} subtitle="查看这个标签键已登记的允许值。" className={CATALOG_DIALOG} onClose={close}>
    <div className="org-catalog-readonly">{contents}</div>
    <div className="org-catalog-footer"><button type="button" className="org-catalog-button org-catalog-primary" onClick={close}>完成</button></div>
  </Overlay>;
}

export function OrganizationLabels({ session, reportAccessFailure }) {
  const keys = useReviewRead("label-keys:" + session.version, loadLabelKeys, reportAccessFailure);
  const [intent, setIntent] = useState(null);
  const [position, setPosition] = useState({ page: 1, pageSize: 10 });
  const [revisions, setRevisions] = useState(() => new Map());
  const writable = canWriteOrganization(session);
  const close = () => setIntent(null);
  const done = () => { close(); keys.retry(); };
  const dialog = { close, done, reload: keys.retry, reportAccessFailure };
  const items = keys.data ?? [];
  const { pageSize } = position;
  const page = Math.min(position.page, Math.max(1, Math.ceil(items.length / pageSize)));
  const columns = [
    { key: "key", header: "名称 / 标签键", renderCell: row => {
      const name = labelName(row);
      return <div className="org-catalog-label-name" title={row.description || undefined}>
        <strong>{name}</strong>
        {name !== row.key && <code className="org-catalog-label-key">{row.key}</code>}
      </div>;
    } },
    { key: "kind", header: "类别", renderCell: row => LABEL_CATEGORIES[row.kind] },
    { key: "controlled", header: "词表状态", renderCell: row =>
      <span className={`org-catalog-badge ${row.controlled ? "org-catalog-green" : "org-catalog-gray"}`}>{row.controlled ? "受控词表" : "开放录入"}</span> },
    { key: "values", header: "允许值", renderCell: row =>
      <AllowedValueSummary {...{ row, session, reportAccessFailure }} revision={revisions.get(row.key)}/> },
    { key: "actions", header: "操作", renderCell: row => <div className="org-catalog-actions">
      <button type="button" className="org-catalog-button org-catalog-ghost" onClick={() => setIntent({ row, kind: "values" })}>{writable ? "管理" : "查看"}</button>
      {writable && <>
        <button type="button" className="org-catalog-button org-catalog-icon org-catalog-ghost" aria-label="编辑标签键" title="编辑标签键"
          onClick={() => setIntent({ row, kind: "edit" })}><Pencil size={15} aria-hidden="true"/></button>
        <button type="button" className="org-catalog-button org-catalog-icon org-catalog-ghost" aria-label="删除标签键" title="删除标签键"
          onClick={() => setIntent({ row, kind: "remove" })}><Trash2 size={15} aria-hidden="true"/></button>
      </>}
    </div> },
  ];

  return <section className="panel org-catalog-workspace org-catalog-dictionary" aria-labelledby="org-dictionary-title">
    <header className="org-catalog-card-bar">
      <h2 id="org-dictionary-title">标签键与词表</h2>
      {writable && keys.data && <button type="button" className="org-catalog-button org-catalog-primary" onClick={() => setIntent({ kind: "edit" })}>
        <Plus size={15} aria-hidden="true"/>新增标签键
      </button>}
    </header>
    <DataTable name="标签字典" rows={items.slice((page - 1) * pageSize, page * pageSize)} {...{ columns }} idKey="key"
      empty="暂无已登记的标签键。" showEmptyTable loading={keys.loading} error={keys.error ? { message: "标签字典暂不可读取。" } : undefined} onRetry={keys.retry}/>
    {keys.data && <Pagination listKey="标签字典" {...{ page, pageSize }} total={items.length} numbered onChange={setPosition}/>}
    {intent?.kind === "values" && <LabelValues {...{ session, close, reportAccessFailure }} row={intent.row} saved={done}
      valuesChanged={key => setRevisions(previous => new Map(previous).set(key, (previous.get(key) ?? 0) + 1))}/>}
    {intent?.kind === "edit" && writable && <LabelKeyEditor {...dialog} row={intent.row}
      registered={new Set(items.map(row => row.key))}/>}
    {intent?.kind === "remove" && writable && <ReviewMutation title="删除标签键" className={DELETE_DIALOG} confirmLabel="删除标签键" {...dialog}
      confirm={(_, signal) => deleteLabelKey(intent.row.key, signal)}>
      <AtomicText value={intent.row.key} copyable={false}/>
      <p className="jv-note">删除标签键会影响引用该键的允许值、组织路径、分区和设备归组。请先核对依赖。</p>
    </ReviewMutation>}
  </section>;
}
