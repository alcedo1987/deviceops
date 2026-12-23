import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { ArrowRight, Layers, Plus } from "lucide-react";
import { listLabelValues } from "../management-client.mjs";
import { AtomicText } from "../shared/AtomicText.jsx";
import { DataTable } from "../shared/DataTable.jsx";
import { DevicePicker } from "../shared/DevicePicker.jsx";
import { OrganizationTree } from "../shared/OrganizationTree.jsx";
import { Pagination } from "../shared/Pagination.jsx";
import { RoundSelect } from "../shared/RoundSelect.jsx";
import { StatusBadge } from "../shared/StatusBadge.jsx";
import { deviceOrganizationCandidates, deviceOrganizationText, devicePlatformLabel, loadOrganizationDevices } from "../shared/organization-client.mjs";
import { useDebouncedValue } from "../shared/useDebouncedValue.mjs";
import { usePagedCollection } from "../shared/usePagedCollection.mjs";
import { consoleHref } from "../shell/route.mjs";
import { consoleTabs } from "../shell/navigation.mjs";
import { ReadNotice, ReviewMutation, useReviewAccess, useReviewRead } from "./jarvis/GovernanceReviewUI.jsx";
import { OrganizationLabels, OrganizationProjects } from "./OrganizationCatalog.jsx";
import {
  batchLabelDevices, buildBatchLabelPayload, buildOrganizationPath, canReadOrganization, canWriteOrganization,
  loadLabelKeys, loadOrganizationMembers, organizationDimensionLabel, organizationNodeName, organizationQuery, registerOrganizationPath,
} from "./organization-data.mjs";
import "./organization.css";
import "./organization-tree-workspace.css";

const organizationLabel = node => node?.path?.length ? node.path.map(pair => pair.value).join(" / ") : node?.name;
const canAddChild = node => !!node?.dimensions?.length && (node.path?.length ?? 0) < node.dimensions.length;

function SelectValue({ label, values, value, onChange, disabled }) {
  return <label className="shared-picker-field">{label}
    <RoundSelect {...{ label, value, onChange, disabled }}
      options={[{ value: "", label: "请选择" }, ...values.map(value => ({ value, label: value }))]}/>
  </label>;
}

function useValues(key, session, reportAccessFailure) {
  return useReviewRead(key ? JSON.stringify([session.version, key]) : "",
    signal => listLabelValues(key, signal), reportAccessFailure);
}

function PrebuildNode({ session, close, done, reload, reportAccessFailure, initialParent }) {
  const [parent, setParent] = useState(initialParent);
  const [editingParent, setEditingParent] = useState(!initialParent);
  const parentTrigger = useRef(null);
  const [value, setValue] = useState("");
  const keys = useReviewRead("organization-keys:" + session.version, loadLabelKeys, reportAccessFailure);
  const basePath = parent?.path ?? [];
  const baseValues = useReviewRead(basePath.length ? JSON.stringify([session.version, parent.id]) : "",
    signal => Promise.all(basePath.map(async pair => [pair.key, await listLabelValues(pair.key, signal)])), reportAccessFailure);
  const nextKey = parent?.dimensions[basePath.length];
  const dimension = keys.data?.find(item => item.key === nextKey && item.kind === "dimension" && item.controlled === true);
  const nodeName = organizationNodeName(value);
  const parentValues = new Map(baseValues.data);
  const validParent = basePath.every((pair, index) => pair.key === parent.dimensions[index] &&
    keys.data?.some(key => key.key === pair.key && key.kind === "dimension" && key.controlled === true) &&
    parentValues.get(pair.key)?.includes(pair.value));

  function chooseParent(node) {
    parentTrigger.current?.focus({ preventScroll: true });
    setParent(node);
    setEditingParent(false);
    setValue("");
  }

  return <ReviewMutation title="预建组织节点" subtitle="节点可以先创建，再批量分配设备。"
    className="organization-tree-dialog organization-prebuild-dialog" confirmLabel="创建节点"
    {...{ close, done, reload, reportAccessFailure }} disabled={!parent || !validParent || !dimension || !nodeName}
    confirm={(_, signal) => registerOrganizationPath(buildOrganizationPath(parent,
      [...basePath, { key: nextKey, value }], keys.data, parentValues, { createLeafValue: true }), signal)}>
    <div className="organization-dialog-field">
      <span>上级节点</span>
      <button ref={parentTrigger} type="button" className="organization-tree-button" aria-expanded={editingParent}
        onClick={() => setEditingParent(open => !open)}>
        {organizationLabel(parent) || "选择项目或组织节点"}
      </button>
    </div>
    {editingParent && <div className="organization-dialog-tree organization-compact-tree">
      <OrganizationTree value={parent} onChange={chooseParent} selectable={canAddChild} presentation="compact" showSelectionSummary={false}
        scopeGeneration={session.version} reportAccessFailure={reportAccessFailure}/>
    </div>}
    <ReadNotice read={keys} name="受控标签键"/>
    <ReadNotice read={baseValues} name="上级节点的受控维度值"/>
    {parent && keys.data && !baseValues.loading && !baseValues.error && !validParent &&
      <p className="jv-note">上级节点的路径含未登记的受控维度值，请重新选择上级节点。</p>}
    {parent && <div className="organization-dialog-read-row"><span>下一维度</span>
      <strong>{nextKey ? organizationDimensionLabel(nextKey, dimension?.description) : "已到末级"}</strong></div>}
    {parent && nextKey && keys.data && !dimension &&
      <p className="jv-note">下一维度未登记为受控维度。</p>}
    {dimension && <label className="organization-dialog-field organization-node-value">节点名称
      <input type="text" placeholder="输入名称" value={value} maxLength={128} required disabled={!validParent}
        aria-invalid={value !== "" && !nodeName || undefined} onChange={event => setValue(event.target.value)}/>
    </label>}
    {dimension && value !== "" && !nodeName && <p className="jv-note">请输入有效的节点名称，最多 128 字节。</p>}
  </ReviewMutation>;
}

function BatchGroup({ session, close, done, reload, reportAccessFailure, initialDevices }) {
  const [devices, setDevices] = useState(initialDevices);
  const [destination, setDestination] = useState(null);
  const [key, setKey] = useState("");
  const [value, setValue] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const readKeys = useReviewRead("batch-keys:" + session.version, loadLabelKeys, reportAccessFailure);
  const keys = readKeys.data?.filter(item => item.controlled === true) ?? [];
  const values = useValues(key, session, reportAccessFailure);
  const ready = devices.length > 0 && !!key && keys.some(item => item.key === key) && !!values.data?.includes(value) && confirmed;

  return <ReviewMutation title="批量移动 / 调整归组" subtitle={devices.length ? `为 ${devices.length} 台已选设备应用受控标签。` : "选择设备与目标组织，核对后应用归组。"}
    className="organization-tree-dialog organization-group-dialog" confirmLabel="应用归组"
    {...{ close, done, reload, reportAccessFailure }} disabled={!ready}
    confirm={(_, signal) => batchLabelDevices(buildBatchLabelPayload(devices, key, value, keys, values.data), signal)}>
    <details className="organization-dialog-details" open={initialDevices.length === 0}>
      <summary>{devices.length ? `调整已选设备（${devices.length} 台）` : "选择设备"}</summary>
      <DevicePicker presentation="console" multiple value={devices} onChange={next => { setDevices(next); setConfirmed(false); }}
        scopeGeneration={session.version} reportAccessFailure={reportAccessFailure}/>
    </details>
    <ReadNotice read={readKeys} name="受控标签键"/>
    {readKeys.data && keys.length === 0 && <p className="jv-note">暂无可用于归组的受控标签键。</p>}
    {keys.length > 0 && <details className="organization-dialog-details" open={initialDevices.length > 0}>
      <summary>目标组织{destination ? ` · ${organizationLabel(destination)}` : ""}</summary>
      <div className="organization-dialog-tree organization-compact-tree">
        <OrganizationTree value={destination} allowProjectRoot={false} presentation="compact" showSelectionSummary={false}
          selectable={node => keys.some(item => item.key === node.path.at(-1)?.key)}
          onChange={node => {
            const pair = node.path.at(-1);
            setDestination(node);
            setKey(pair.key);
            setValue(pair.value);
            setConfirmed(false);
          }} {...{ reportAccessFailure }} scopeGeneration={session.version}/>
      </div>
    </details>}
    <div className="organization-batch-fields">
      <SelectValue label="受控标签键" values={keys.map(item => item.key)} value={key} onChange={next => {
        setDestination(null);
        setKey(next);
        setValue("");
        setConfirmed(false);
      }} disabled={!keys.length}/>
      <SelectValue label="受控标签值" values={values.data ?? []} {...{ value }} onChange={next => {
        setDestination(null);
        setValue(next);
        setConfirmed(false);
      }} disabled={!values.data?.length}/>
    </div>
    {key && <>
      <ReadNotice read={values} name="受控标签值"/>
      {values.data?.length === 0 && <p className="jv-note">所选标签键尚无允许值。</p>}
    </>}
    <p className="jv-note">选择目标组织会填入它的末级标签。一次只应用一个受控键值，覆盖所选设备上同键的旧值。</p>
    {devices.length > 0 && value && <div className="organization-batch-confirm">
      <p>已选 {devices.length} 台设备</p>
      <AtomicText value={key + " = " + value} copyable={false}/>
      <label className="organization-check"><input type="checkbox" checked={confirmed} onChange={event => setConfirmed(event.target.checked)}/>
        确认将该单一标签映射应用于已选设备
      </label>
    </div>}
  </ReviewMutation>;
}

const deviceColumns = [
  { key: "name", header: "设备", renderCell: row => {
    const href = consoleHref("devices", "running", { device_id: row.id });
    return <div className="organization-device">
      {href ? <a href={href} title={row.name || row.id}>{row.name || row.id}</a> : <span>{row.name || row.id}</span>}
      <AtomicText value={row.id}/>
    </div>;
  } },
  { key: "platform", header: "平台", atomic: true, renderCell: row => devicePlatformLabel(row.platform) },
  { key: "status", header: "状态", atomic: true, renderCell: row => <StatusBadge domain="device" status={row.status}/> },
  { key: "path", header: "当前归组", renderCell: row => <AtomicText value={deviceOrganizationText(row)}
    tooltip={deviceOrganizationCandidates(row)} copyable={false}/> },
];

function DeviceOrganizationTree({ params, session, changeURL, reportAccessFailure }) {
  const [picked, setPicked] = useState(null);
  const [intent, setIntent] = useState("");
  const [message, setMessage] = useState("");
  const [generation, setGeneration] = useState(0);
  const [expansion, setExpansion] = useState(null);
  const expandAllButton = useRef(null);
  const collapseAllButton = useRef(null);
  const [selection, setSelection] = useState(null);
  const scopeGeneration = session.version + ":" + generation;
  const applied = params.q ?? "";
  const [search, setSearch] = useState({ applied, value: applied });
  if (search.applied !== applied) setSearch({ applied, value: applied });
  const draft = search.applied === applied ? search.value : applied;
  const query = organizationQuery(draft);
  const debounced = useDebouncedValue(query);
  const id = params.org_node_id ?? "";
  const activeNode = picked?.id === id ? picked : id ? { id, name: "当前组织筛选" } : null;
  const devices = selection?.scope === id ? selection.devices : [];
  const canWrite = canWriteOrganization(session);
  const members = usePagedCollection({ listKey: "organization-members", scopeGeneration,
    source: loadOrganizationMembers, filters: { orgNodeId: id } });
  const allDevices = useReviewRead(JSON.stringify([scopeGeneration, "all"]),
    signal => loadOrganizationDevices({ page: 1, pageSize: 1 }, signal), reportAccessFailure);
  const allTotal = allDevices.data?.total ?? (!id ? members.total : undefined);
  const online = useReviewRead(JSON.stringify([scopeGeneration, id]),
    signal => loadOrganizationDevices({ orgNodeId: id, status: "online", page: 1, pageSize: 10 }, signal), reportAccessFailure);
  useReviewAccess(members.error, reportAccessFailure);
  const onlineTotal = online.data?.total;
  const rateAvailable = members.total !== undefined && onlineTotal !== undefined && onlineTotal <= members.total;
  const onlineRate = rateAvailable ? (members.total ? Math.round(onlineTotal / members.total * 100) : 0) : null;
  const columns = canWrite ? [{ key: "selection", header: "选择", renderCell: row => {
    const selected = devices.some(device => device.id === row.id);
    return <input type="checkbox" aria-label={`选择设备 ${row.name || row.id}`} checked={selected} onChange={event =>
      setSelection({ scope: id, devices: event.target.checked ? [...devices, row] : devices.filter(device => device.id !== row.id) })}/>;
  } }, ...deviceColumns] : deviceColumns;

  useEffect(() => {
    if (debounced === null || debounced !== query || debounced === applied) return;
    const href = consoleHref("organization", "tree", { ...(id && { org_node_id: id }), ...(debounced && { q: debounced }) });
    if (href) changeURL?.(href, true);
  }, [debounced, query, applied, id, changeURL]);

  useLayoutEffect(() => {
    if (!expansion) return;
    const trigger = expansion.mode === "expand" ? expandAllButton : collapseAllButton;
    trigger.current?.focus({ preventScroll: true });
  }, [expansion]);

  function changeExpansion(mode) {
    setExpansion(current => ({ mode, revision: (current?.revision ?? 0) + 1 }));
  }

  function choose(node, clearSearch = false) {
    setPicked(node);
    setSelection(null);
    const value = clearSearch ? "" : query ?? applied;
    const href = consoleHref("organization", "tree", {
      ...(node && { org_node_id: node.id }), ...(value && { q: value }),
    });
    if (href) changeURL?.(href);
  }

  function reload() {
    setGeneration(current => current + 1);
  }

  return <section className="organization-tree-page">
    {message && <p role="status" className="shared-notice">{message}</p>}
    <div className="organization-tree-workspace">
      <section className="panel organization-tree-navigation organization-compact-tree" aria-label="组织树">
        <header className="organization-tree-card-header">
          <h2>组织树</h2>
          {canWrite && <button type="button" className="organization-tree-ghost" onClick={() => setIntent("prebuild")}>
            <Plus size={15} aria-hidden="true"/>预建节点</button>}
        </header>
        <OrganizationTree value={activeNode} onChange={choose} presentation="compact" showSelectionSummary={false}
          showSearchLabel={false} searchPlaceholder="搜索项目或节点…" expansionCommand={expansion}
          scopeGeneration={scopeGeneration} reportAccessFailure={reportAccessFailure} searchValue={draft}
          onSearchChange={value => setSearch({ applied, value })} beforeResults={<>
            <div className="organization-tree-actions">
              <button ref={expandAllButton} type="button" className="organization-tree-link" onClick={() => changeExpansion("expand")}>全部展开</button>
              <button ref={collapseAllButton} type="button" className="organization-tree-link" onClick={() => changeExpansion("collapse")}>全部收起</button>
            </div>
            <button type="button" className="shared-org-row organization-tree-all" aria-pressed={!id}
              data-selected={!id || undefined} onClick={() => choose(null)}>
              <span aria-hidden="true"/>
              <span className="shared-org-name"><Layers className="shared-org-project-icon" size={13} aria-hidden="true"/>全部设备</span>
              <span className="shared-org-count" aria-hidden="true" title={allTotal === undefined ? undefined : `${allTotal} 台设备`}>
                {allTotal ?? "—"}
              </span>
            </button>
          </>}/>
      </section>
      <section className="panel organization-tree-details" aria-label="组织成员设备">
        <p className="organization-tree-breadcrumb">{id ? `全部设备 / ${organizationLabel(activeNode)}` : "全部设备"}</p>
        <header className="organization-tree-card-header">
          <h2>{activeNode?.name || "全部设备"}</h2>
          {canWrite && <button type="button" className="organization-tree-primary" onClick={() => setIntent("batch")}>
            <ArrowRight size={15} aria-hidden="true"/>批量移动 / 调整归组</button>}
        </header>
        <dl className="organization-tree-metrics">
          <div><dt>设备数量</dt><dd>{members.total ?? "—"}</dd></div>
          <div><dt>在线设备</dt><dd>{onlineTotal ?? "—"}</dd></div>
          <div><dt>节点在线率</dt><dd>{onlineRate === null ? "—" : `${onlineRate}%`}</dd>
            {onlineRate !== null && <progress aria-label="节点在线率" value={onlineRate} max={100}/>}</div>
        </dl>
        <DataTable name="组织成员设备" rows={members.items} columns={columns} loading={members.loading}
          error={members.error ? { message: "组织成员设备暂不可读取。" } : undefined} onRetry={members.retry}
          empty={id ? "当前所选组织暂无可见设备。" : "当前范围暂无设备。"}/>
        {!members.loading && !members.error && (members.items.length > 0 || members.page > 1) && <Pagination numbered listKey="组织成员设备"
          page={members.page} pageSize={members.pageSize} total={members.total} hasNext={members.hasNext}
          onChange={members.changePage} capped={members.capped}/>}
      </section>
    </div>
    {intent === "prebuild" && canWrite && <PrebuildNode {...{ session, reload, reportAccessFailure }} close={() => setIntent("")}
      initialParent={canAddChild(activeNode) ? activeNode : null}
      done={({ node, created }) => {
        setIntent("");
        setMessage(created ? "已预建组织节点。" : "该组织节点已登记。");
        reload();
        choose(node, true);
      }}/>}
    {intent === "batch" && canWrite && <BatchGroup initialDevices={devices} {...{ session, reload, reportAccessFailure }} close={() => setIntent("")}
      done={({ matched, updated }) => {
        setIntent("");
        setSelection(null);
        setMessage(`服务端匹配 ${matched} 台设备，已更新 ${updated} 台。`);
        reload();
      }}/>}
  </section>;
}

export function Organization({ tab = "tree", params = {}, session, changeURL, reportAccessFailure }) {
  if (!canReadOrganization(session, tab)) {
    return <p className="shared-notice" role="status">当前账号无此组织目录访问权限。</p>;
  }
  const common = { session, reportAccessFailure };
  return <section className="organization-workspace-page" aria-labelledby="organization-workspace-title">
    <header className="organization-page-heading">
      <h1 id="organization-workspace-title">设备组织结构</h1>
      <p>按项目维度组织终端，管理归组和标签词表。</p>
    </header>
    <nav className="organization-tabs" aria-label="设备组织结构页签">
      {consoleTabs("organization", session).map(item => <a key={item.tab} href={item.href}
        aria-current={item.tab === tab ? "page" : undefined}>{item.label}</a>)}
    </nav>
    {tab === "tree" && <DeviceOrganizationTree key={session.version} {...common} {...{ params, changeURL }}/>}
    {tab === "dimensions" && <OrganizationProjects key={session.version} {...common}/>}
    {tab === "labels" && <OrganizationLabels key={session.version} {...common}/>}
  </section>;
}
