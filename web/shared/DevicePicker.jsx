import React, { useCallback, useEffect, useId, useRef, useState } from "react";
import { Check, ChevronDown, Layers, ListTree } from "lucide-react";
import { AtomicText } from "./AtomicText.jsx";
import { DataTable } from "./DataTable.jsx";
import { deviceOrganizationText, deviceOrganizationCandidates, devicePlatformLabel, DEVICE_PLATFORMS, DEVICE_STATUSES,
  loadOrganizationDevices, normalizeDevicePlatform } from "./organization-client.mjs";
import { OrganizationTree } from "./OrganizationTree.jsx";
import { Pagination } from "./Pagination.jsx";
import { RoundSelect } from "./RoundSelect.jsx";
import { StatusBadge } from "./StatusBadge.jsx";
import { statusPresentation } from "./status.mjs";
import { useDebouncedValue } from "./useDebouncedValue.mjs";
import { pageWindow } from "./pagination.mjs";
import { usePagedCollection } from "./usePagedCollection.mjs";
import "./shared.css";
import "./device-picker.css";

function candidateAllowed(device, platforms, requiredStatus, allowedIDs) {
  return (!platforms || platforms.includes(normalizeDevicePlatform(device.platform))) &&
    (!requiredStatus || device.status === requiredStatus) &&
    (!allowedIDs || allowedIDs.includes(device.id));
}

function DeviceCardDetails({ device, recovery, identifierFirst }) {
  const showIdentifierFirst = recovery || identifierFirst;
  return <span className="shared-device-card-details">
    <span className="shared-device-card-heading">
      <strong>{showIdentifierFirst ? <AtomicText value={device.id} copyable={false}/> : device.name || "未上报"}</strong>
      {device.status ? <StatusBadge domain="device" status={device.status}/> : "状态未上报"}
    </span>
    {showIdentifierFirst ? <span>{device.name || "未上报"}</span> :
      <span className="shared-device-card-id"><AtomicText value={device.id} copyable={false}/></span>}
    {!recovery &&
      <span className="shared-device-card-meta">
        <span>{devicePlatformLabel(device.platform)}</span>{" · 值守模式 "}{device.attendance_mode || "未上报"}
      </span>}
    <span className="shared-device-card-path" title={deviceOrganizationCandidates(device)}>{deviceOrganizationText(device)}</span>
  </span>;
}

function CompactDeviceRows({ rows, loading, error, retry, groupName, selected, choose, recovery, identifierFirst }) {
  if (loading) return <p className="shared-notice" role="status">正在加载设备…</p>;
  if (error) return <div className="shared-notice shared-notice--error" role="alert">
    <span>{error.message || "设备暂不可用。"}</span>
    <button type="button" onClick={retry}>重试</button>
  </div>;
  if (!rows.length) return <p className="shared-notice" role="status">本页暂无符合条件的设备。</p>;
  return <div className="shared-device-choices">
    {rows.map(row => <label className="shared-device-choice" key={row.id} data-selected={selected?.id === row.id || undefined}>
      <input type="radio" name={groupName} checked={selected?.id === row.id}
        aria-label={`选择 ${row.id}`} onChange={() => choose(row)}/>
      <DeviceCardDetails device={row} {...{ recovery, identifierFirst }}/>
    </label>)}
  </div>;
}

function belongsToOrganization(device, node) {
  if (!node) return true;
  return [
    { project_id: device.organization_project_id, path: device.organization_path },
    ...(device.organization_candidates ?? []),
  ].some(({ project_id, path }) => project_id === node.project_id && node.path.every((pair, index) =>
    pair.key === path?.[index]?.key && pair.value === path[index].value));
}

function DevicePickerSurface({
  value, onChange, onConfirm, multiple = false, compact = false, loadDevices = loadOrganizationDevices, loadNodes, scopeNodeId,
  platforms, status, eligibleIds, scopeGeneration, scopeProjectId, purpose, includeUnassigned, reportAccessFailure, presentation,
  compactOrganizationTree = false, searchableOrganizationTree = false, hidePlatformFilter = false,
  initialKeyword = "", clearSelectionOnFilterChange = false, nameEq, nameContains, deviceIdEq, knownRemotePlatforms,
}) {
  const treeID = useId();
  const treeToggle = useRef(null);
  const treePanel = useRef(null);
  const allOrganizations = useRef(null);
  const compactMode = compact && !multiple && !!onChange;
  const recovery = presentation === "recovery" && compactMode;
  const consoleMode = presentation === "console" && !compactMode;
  const organizationPanel = compactMode && compactOrganizationTree;
  const compactOrganization = recovery || organizationPanel;
  const searchableOrganization = organizationPanel && searchableOrganizationTree;
  const [organization, setOrganization] = useState(null);
  const [showTree, setShowTree] = useState(null);
  const [organizationSearch, setOrganizationSearch] = useState("");
  const [search, setSearch] = useState(initialKeyword);
  const [chosenPlatform, setPlatform] = useState("");
  const [chosenStatus, setStatus] = useState("");
  const keyword = useDebouncedValue(search.trim());
  const pendingSearch = keyword !== search.trim();
  const statusFilter = status || chosenStatus;
  const platformFilter = platforms?.length === 1 ? platforms[0] : chosenPlatform;
  const orgNodeId = scopeNodeId || organization?.id;
  const availablePlatforms = Object.entries(DEVICE_PLATFORMS).filter(([key]) => !platforms || platforms.includes(key));
  const activePlatform = availablePlatforms.some(([key]) => key === platformFilter) ? platformFilter : "";
  const source = useCallback(({ page, pageSize, filters }, signal) =>
    loadDevices({ page, pageSize, ...filters }, signal), [loadDevices]);
  const page = usePagedCollection({
    listKey: "device-picker", source, scopeGeneration, enabled: !pendingSearch,
    filters: { orgNodeId, projectId: scopeProjectId, platform: activePlatform, status: statusFilter, keyword, nameEq, nameContains, deviceIdEq, knownRemotePlatforms },
  });
  const selected = multiple ? (Array.isArray(value) ? value : []) : value ? [value] : [];
  const eligible = item => candidateAllowed(item, platforms, status, eligibleIds);
  const accessLost = page.error?.status === 401 || page.error?.status === 403;
  const current = accessLost ? [] : selected.filter(item => {
    const latest = page.items.find(row => row.id === item.id);
    return eligible(latest ?? item);
  });
  const restrictedPage = Boolean(eligibleIds || platforms && !activePlatform && !knownRemotePlatforms);
  const rows = restrictedPage ? page.items.filter(eligible) : page.items;

  useEffect(() => {
    if (accessLost) reportAccessFailure?.(page.error.status);
  }, [accessLost, page.error, reportAccessFailure]);

  useEffect(() => {
    if (current.length !== selected.length) onChange?.(multiple ? current : current[0] ?? null);
  }, [current, selected.length, multiple, onChange]);

  useEffect(() => {
    if (!(compactMode || consoleMode) || !showTree) return;
    const initial = compactOrganization && !searchableOrganization ? allOrganizations.current :
      treePanel.current?.querySelector('input[type="search"]');
    initial?.focus({ preventScroll: true });
  }, [compactMode, consoleMode, compactOrganization, searchableOrganization, showTree]);

  function pickDevice(row) {
    const present = current.some(item => item.id === row.id);
    if (multiple) onChange?.(present ? current.filter(item => item.id !== row.id) : [...current, row]);
    else onChange?.(present ? null : row);
  }

  function pickOrganization(node) {
    if (compactMode || consoleMode && showTree) {
      setShowTree(false);
      treeToggle.current?.focus({ preventScroll: true });
    }
    if (node?.id === organization?.id) return;
    setOrganization(node);
    setShowTree(false);
    if (selected.length && (!compactOrganization || !belongsToOrganization(selected[0], node))) {
      onChange?.(multiple ? [] : null);
    }
  }

  const path = organization?.path?.length ? organization.path.map(pair => pair.value).join(" / ") : organization?.name;
  const tree = <OrganizationTree value={organization} onChange={pickOrganization} loadNodes={loadNodes}
    scopeGeneration={scopeGeneration} purpose={purpose} includeUnassigned={includeUnassigned}
    reportAccessFailure={reportAccessFailure} presentation={consoleMode || compactOrganization ? "compact" : undefined}
    showSearch={!compactOrganization || searchableOrganization} showSelectionSummary={!compactOrganization}
    showSearchLabel={!searchableOrganization} searchPlaceholder={searchableOrganization ? "搜索设备组织" : undefined}
    onSearchChange={searchableOrganization ? setOrganizationSearch : undefined}
    expansionCommand={searchableOrganization && !organizationSearch.trim() ? { mode: "collapse" } : undefined}
    beforeResults={compactOrganization && <button ref={allOrganizations} type="button" className="shared-device-all-organizations"
      aria-current={!organization ? "true" : undefined} onClick={() => pickOrganization(null)}>
      <Layers size={15} aria-hidden="true"/>全部可见组织
    </button>}/>;
  const searchField = <label className={`shared-picker-field${compactMode ? " shared-device-compact-search" : ""}`}>
    <span className={compactMode ? "shared-sr-only" : undefined}>搜索设备</span>
    <input type="search" value={search} maxLength={120} placeholder={compactMode ? "搜索设备 ID 或名称" : "设备 ID 或名称"}
      onKeyDown={event => {
        if (event.key === "Enter" && !event.nativeEvent.isComposing) event.preventDefault();
      }}
      onChange={event => {
        if (clearSelectionOnFilterChange) onChange?.(null);
        setSearch(event.target.value);
      }}/>
  </label>;
  const platformField = availablePlatforms.length > 1 && <label className="shared-picker-field">
    <span className={compactMode ? "shared-sr-only" : undefined}>平台</span>
    <RoundSelect label="平台" value={activePlatform} onChange={value => {
      if (clearSelectionOnFilterChange) onChange?.(null);
      setPlatform(value);
    }}
      options={[{ value: "", label: compactMode ? "全部平台" : "全部" }, ...availablePlatforms.map(([value, label]) => ({ value, label }))]}/>
  </label>;
  const loading = page.loading || pendingSearch;
  const ready = !loading && !page.error;
  const pagination = ready && <Pagination compact={compactMode} listKey="设备"
    page={page.page} pageSize={page.pageSize} total={restrictedPage ? undefined : page.total}
    hasNext={pageWindow({ page: page.page, pageSize: page.pageSize, total: page.total }).next} onChange={page.changePage}/>;

  if (compactMode) {
    const selectedDevice = current[0];
    const deviceOnlySearch = recovery || hidePlatformFilter;
    return <fieldset className={"shared-device-picker shared-device-picker--compact" + (recovery ? " shared-device-picker--recovery" : "")}>
      <legend className={recovery ? undefined : "shared-sr-only"}>{recovery ? "目标设备" : "选择设备"}</legend>
      <div className="shared-device-compact-toolbar" data-scope-fixed={scopeNodeId ? "" : undefined}
        data-device-only-search={hidePlatformFilter || undefined}>
        {!scopeNodeId && <button ref={treeToggle} className="shared-device-tree-toggle" type="button"
          aria-label="设备组织筛选" title={path || "全部可见组织"} aria-controls={treeID}
          aria-expanded={!!showTree} onClick={() => setShowTree(value => !value)}>
          <ListTree size={15} aria-hidden="true"/><span>{path || (compactOrganization ? "全部可见组织" : "设备组织筛选")}</span>
          <ChevronDown size={14} aria-hidden="true"/>
        </button>}
        {searchField}
        {!deviceOnlySearch && platformField}
      </div>
      {!scopeNodeId && <div ref={treePanel} id={treeID} hidden={!showTree}
        className={`shared-device-compact-tree${organizationPanel ? " shared-device-org-panel" : ""}${searchableOrganization ? " shared-device-org-panel--searchable" : ""}`}
        role={compactOrganization ? "region" : undefined} aria-label={compactOrganization ? "设备组织树" : undefined}>
        {(showTree || searchableOrganization && showTree !== null) && tree}
      </div>}
      {ready && <p className="shared-device-choice-count" role="status">{restrictedPage ? "本页" : ""}可选 {restrictedPage ? rows.length : page.total} 台 · 单选</p>}
      <CompactDeviceRows rows={rows} loading={loading} error={page.error} retry={page.retry}
        groupName={treeID} selected={selectedDevice} choose={pickDevice} identifierFirst={searchableOrganization} recovery={recovery}/>
      {pagination}
      {selectedDevice && <div className="shared-device-compact-selection" role="region" aria-label="已选设备">
        <p><Check size={15} aria-hidden="true"/>已选设备</p>
        <DeviceCardDetails device={selectedDevice} identifierFirst={searchableOrganization} recovery={recovery}/>
        {onConfirm && <button type="button" disabled={!ready} onClick={() => onConfirm(selectedDevice)}>使用已选设备</button>}
      </div>}
    </fieldset>;
  }

  const columns = [
    { key: "name", header: "设备", renderCell: row => <div className="shared-device-name">
      <span title={row.name || undefined}>{row.name || "未上报"}</span>
      <AtomicText value={row.id}/>
    </div> },
    { key: "status", header: "状态", atomic: true,
      renderCell: row => row.status ? <StatusBadge domain="device" status={row.status}/> : "未上报" },
    { key: "platform", header: "平台", atomic: true,
      renderCell: row => devicePlatformLabel(row.platform) },
    { key: "organization_path", header: "组织路径", renderCell: row => <AtomicText value={deviceOrganizationText(row)}
      tooltip={deviceOrganizationCandidates(row)} copyable={row.organization_path.length > 0}/> },
    { key: "attendance_mode", header: "值守模式", atomic: true, renderCell: row => row.attendance_mode || "未上报" },
    ...(onChange ? [{
      key: "select", header: "选择", renderCell: row => {
        const selected = current.some(item => item.id === row.id);
        return <button type="button" aria-pressed={selected} aria-label={`${selected ? "取消选择" : "选择"} ${row.name || row.id}`}
          onClick={() => pickDevice(row)}>{selected ? "已选" : "选择"}</button>;
      },
    }] : []),
  ];
  return <div className={`shared-device-picker${consoleMode ? " shared-device-picker--console" : ""}`}>
    {!scopeNodeId && <>
      <button ref={treeToggle} className="shared-device-tree-toggle" type="button" aria-controls={treeID}
        aria-expanded={!!showTree} onClick={() => setShowTree(value => !value)}>
        <ListTree size={16} aria-hidden="true"/>
        <AtomicText value={path || "全部可见组织"} copyable={false}/>
        {consoleMode && <ChevronDown size={14} className="shared-device-tree-arrow" aria-hidden="true"/>}
      </button>
      <div ref={treePanel} id={treeID} className="shared-device-tree" data-open={showTree || undefined}>
        {tree}
      </div>
    </>}
    <div className="shared-device-results">
      <div className="shared-device-filters">
        {searchField}
        {!status && <label className="shared-picker-field"><span>状态</span>
          <RoundSelect label="状态" value={chosenStatus} onChange={setStatus}
            options={[{ value: "", label: "全部" }, ...DEVICE_STATUSES.map(value => ({ value, label: statusPresentation("device", value).label }))]}/>
        </label>}
        {platformField}
      </div>
      <DataTable name="设备" rows={rows} columns={columns} loading={loading}
        error={page.error} onRetry={page.retry} empty="本页暂无符合条件的设备。"/>
      {pagination}
      {current.length > 0 && <div className="shared-selected-devices" role="region" aria-label="已选设备">
        <p>已选 {current.length} 台设备</p>
        <ul>{current.map(row => <li key={row.id}>
          <AtomicText value={row.name ? `${row.name} · ${row.id}` : row.id} copyable={false}/>
          <button type="button" aria-label={`移除 ${row.name || row.id}`} onClick={() => pickDevice(row)}>移除</button>
        </li>)}</ul>
        {onConfirm && <button type="button" disabled={!ready}
          onClick={() => onConfirm(multiple ? current : current[0])}>使用已选设备</button>}
      </div>}
    </div>
  </div>;
}

export function DevicePicker(props) {
  const scope = JSON.stringify([props.scopeGeneration, props.scopeNodeId, props.scopeProjectId, props.nameEq, props.nameContains, props.deviceIdEq]);
  const previous = useRef(scope);
  const changed = previous.current !== scope;
  useEffect(() => {
    if (!changed) return;
    previous.current = scope;
    props.onChange?.(props.multiple ? [] : null);
  }, [changed, scope, props.onChange, props.multiple]);
  return <DevicePickerSurface key={scope} {...props} value={changed ? null : props.value}/>;
}
