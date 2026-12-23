import { desktop as desktopCompiled } from "../../extensions/builtin.mjs";
import { hasAction, hasDeviceAction } from "../../shell/capabilities.mjs";
import React, { useEffect, useId, useState } from "react";
import { Laptop, Monitor, Network, Smartphone, SquareTerminal } from "lucide-react";
import { request } from "../../management-client.mjs";
import { OperationActionDialog } from "../../operations/OperationAction.jsx";
import { operationDraftAction, operationDraftCandidate } from "../../operations/operation-intents.mjs";
import { consoleHref } from "../../shell/route.mjs";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { DataTable } from "../../shared/DataTable.jsx";
import { OrganizationTree } from "../../shared/OrganizationTree.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { RoundSelect, selectOptions } from "../../shared/RoundSelect.jsx";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { DEVICE_PLATFORMS, DEVICE_STATUSES, deviceOrganizationBreadcrumbs,
  devicePlatformLabel, loadOrganizationDevices } from "../../shared/organization-client.mjs";
import { statusPresentation } from "../../shared/status.mjs";
import { usePagedCollection } from "../../shared/usePagedCollection.mjs";
import "./device-list.css";

const treeMedia = "(max-width: 767px)";
const encoder = new TextEncoder();
const stamp = new Intl.DateTimeFormat("zh-CN", { dateStyle: "short", timeStyle: "medium", hourCycle: "h23" });
const clock = new Intl.DateTimeFormat("zh-CN", { timeStyle: "medium", hourCycle: "h23" });
function WindowsIcon({ size }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M3 5l8-1v7H3zm10-1 8-1v8h-8zM3 13h8v7l-8-1zm10 0h8v8l-8-1z" />
    </svg>
  );
}

const platformIcons = { windows: WindowsIcon, android: Smartphone, linux: SquareTerminal, macos: Laptop };

function useCompactTree() {
  const [compact, setCompact] = useState(() => globalThis.matchMedia?.(treeMedia)?.matches === true);
  useEffect(() => {
    const media = matchMedia(treeMedia);
    const change = event => setCompact(event.matches);
    media.addEventListener("change", change);
    return () => media.removeEventListener("change", change);
  }, []);
  return compact;
}

async function readDeviceList({ page, pageSize, filters }, signal) {
  let projectNames;
  const result = await loadOrganizationDevices({ page, pageSize, ...filters }, signal, async (path, readSignal) => {
    const envelope = await request(path, readSignal);
    projectNames = envelope.result.organization_project_names;
    return envelope;
  });
  return { ...result, projectNames };
}

function deviceFiltersLink(filters) {
  return consoleHref("devices", null, Object.fromEntries(
    Object.entries(filters).filter(([, value]) => value),
  ));
}

function lastHeartbeat(value) {
  if (typeof value !== "string" || value.startsWith("0001-") || !Number.isFinite(Date.parse(value))) return "未上报";
  const instant = new Date(value);
  return <time dateTime={value} title={stamp.format(instant)}>{clock.format(instant)}</time>;
}

function DeviceIdentity({ device }) {
  const { id, name } = device;
  const href = consoleHref("devices", "running", { device_id: id });
  const characters = Array.from(id);
  const shortId = characters.length > 16 ?
    characters.slice(0, 8).join("") + "…" + characters.slice(-6).join("") : id;

  return <div className="device-list-name">
    {href ? <a className="device-list-title" href={href} title={id}>{id}</a> :
      <strong className="device-list-title" title={id}>{id}</strong>}
    {name && name !== id && <small className="device-list-display-name" title={name}>{name}</small>}
    <div className="device-list-id"><AtomicText value={id} displayValue={shortId} copyLabel="复制设备 ID"/></div>
  </div>;
}

export function DeviceList({ identity, params = {}, scopeGeneration, reportAccessFailure, changeURL, openDesktop }) {
  const { q = "", status = "", platform = "", org_node_id: orgNodeId = "" } = params;
  const { name_eq: nameEq, name_contains: nameContains, device_id_eq: deviceIdEq, project_id: projectId } = params;
  const treeId = useId();
  const keywordErrorId = useId();
  const compact = useCompactTree();
  const [treePreference, setTreePreference] = useState(null);
  const canReadOrganization = hasAction(identity, "device.organization.read");
  const treeOpen = canReadOrganization && (treePreference ?? !compact);
  const [organizationSearch, setOrganizationSearch] = useState("");
  const [chosen, setChosen] = useState(null);
  const [selected, setSelected] = useState([]);
  const [reboot, setReboot] = useState(null);
  const canReboot = hasAction(identity, "device.reboot") && hasAction(identity, operationDraftAction("reboot"));
  const canRebootDevice = row => canReboot && hasDeviceAction(identity, row, "device.reboot") &&
    hasDeviceAction(identity, row, operationDraftAction("reboot"));
  const [search, setSearch] = useState({ applied: q, value: q });
  if (search.applied !== q) setSearch({ applied: q, value: q });
  const draft = search.applied === q ? search.value : q;
  const keyword = draft.trim();
  const searchInvalid = encoder.encode(keyword).length > 256 || /\p{Cc}/u.test(keyword);
  const pendingSearch = !searchInvalid && q !== keyword;
  const canWrite = desktopCompiled && hasAction(identity, "remote_desktop.session.manage");

  const collection = usePagedCollection({
    listKey: "device-list", source: readDeviceList, scopeGeneration, enabled: !pendingSearch,
    filters: { orgNodeId, platform, status, keyword: q, nameEq, nameContains, deviceIdEq, projectId },
  });

  useEffect(() => {
    if (!pendingSearch) return;
    const timer = setTimeout(() => {
      const href = deviceFiltersLink({ q: keyword, status, platform, org_node_id: orgNodeId, project_id: projectId });
      if (href) changeURL?.(href, true);
    }, 260);
    return () => clearTimeout(timer);
  }, [pendingSearch, keyword, status, platform, orgNodeId, projectId, changeURL]);

  useEffect(() => {
    const failure = collection.error?.status;
    if (failure === 401 || failure === 403) reportAccessFailure?.(failure);
  }, [collection.error, reportAccessFailure]);

  function applyFilters(patch) {
    const href = deviceFiltersLink({ q: searchInvalid ? q : keyword, status, platform, org_node_id: orgNodeId,
      name_eq: nameEq, name_contains: nameContains, device_id_eq: deviceIdEq, project_id: projectId, ...patch });
    if (href) changeURL?.(href);
  }

  function chooseOrganization(node) {
    setChosen(node && { value: node, scopeGeneration });
    if (compact) setTreePreference(false);
    applyFilters({ org_node_id: node?.id, project_id: undefined });
  }

  const selectedNode = orgNodeId ? chosen?.scopeGeneration === scopeGeneration && chosen?.value.id === orgNodeId
    ? chosen.value : { id: orgNodeId, name: "当前组织筛选" } : null;

  const eligible = collection.items.filter(canRebootDevice);
  const batchTargets = eligible.filter(row => selected.includes(row.id)).map(row => row.id);
  useEffect(() => {
    setSelected([]);
    setReboot(null);
  }, [scopeGeneration, collection.page, q, status, platform, orgNodeId, projectId, nameEq, nameContains, deviceIdEq]);

  const columns = [
    { key: "device", header: "设备 / 标识", renderCell: row => <DeviceIdentity device={row}/> },
    { key: "platform", header: "平台 / 值守", atomic: true, renderCell: row => {
      const Icon = platformIcons[row.platform] ?? Monitor;
      return <div className="device-list-platform-cell">
        <span className="device-list-platform"><Icon size={15} aria-hidden="true"/>{devicePlatformLabel(row.platform)}</span>
        <small className="device-list-duty">值守未上报</small>
      </div>;
    } },
    { key: "organization_path", header: "组织路径", renderCell: row => <div className="device-list-org-path">
      {[...new Set(deviceOrganizationBreadcrumbs(row, collection.data?.projectNames))].map(path =>
        <span key={path} title={path}>{path}</span>)}
    </div> },
    { key: "status", header: "状态", atomic: true, renderCell: row => <StatusBadge domain="device" status={row.status}/> },
    { key: "last_heartbeat", header: "最后心跳", atomic: true, renderCell: row => lastHeartbeat(row.last_heartbeat) },
    { key: "actions", header: "操作", renderCell: row => {
      const href = consoleHref("devices", "running", { device_id: row.id });
      return <div className="device-list-row-actions">
        {href && row.status === "online" && desktopCompiled && hasDeviceAction(identity, row, "remote_desktop.session.manage") && openDesktop &&
          <button type="button" className="ops-quiet-button" onClick={() => openDesktop(row)}>
            <Monitor size={14} aria-hidden="true"/>远程桌面
          </button>}
        {canRebootDevice(row) && <button type="button" className="ops-quiet-button" data-testid="reboot-device"
          onClick={() => setReboot({ verb: "reboot.device", devices: [row.id] })}>重启</button>}
        {href && <a href={href}>详情</a>}
      </div>;
    } },
  ];

  if (canReboot && eligible.length > 0) columns.unshift({ key: "selected", header: "选择", renderCell: row =>
    canRebootDevice(row) && <input type="checkbox" aria-label={"选择设备 " + row.id} checked={selected.includes(row.id)}
      onChange={event => {
        const selectedNow = event.target.checked;
        setSelected(ids => selectedNow ? [...ids, row.id] : ids.filter(id => id !== row.id));
      }}/> });

  return <section className="device-list-page" aria-labelledby="device-list-title">
    <header className="device-list-heading">
      <div>
        <h1 id="device-list-title">设备管理</h1>
        <p>按组织、平台和状态定位终端{canWrite ? "，可从在线设备发起远程协助。" : "。"}</p>
      </div>
      {canReadOrganization && <button className="ops-quiet-button" type="button" aria-controls={treeId} aria-expanded={treeOpen}
        onClick={() => setTreePreference(!treeOpen)}><Network size={16} aria-hidden="true"/>
        {treeOpen ? "收起组织树" : "展开组织树"}
      </button>}
    </header>

    <div className="device-list-layout" data-tree-open={treeOpen || undefined}>
      <aside id={treeId} className="panel device-list-tree" hidden={!treeOpen} aria-label="设备组织树筛选">
        {treeOpen && <>
          <h2>设备组织树</h2>
          <label className="device-list-tree-search"><span className="shared-sr-only">搜索设备组织</span>
            <input type="search" value={organizationSearch} maxLength={120} placeholder="搜索组织节点"
              onChange={event => setOrganizationSearch(event.target.value)}/>
          </label>
          <button type="button" className="device-list-tree-all" aria-pressed={!orgNodeId && !projectId}
            onClick={() => chooseOrganization(null)}>全部设备</button>
          <OrganizationTree value={selectedNode} onChange={chooseOrganization} presentation="compact"
            searchValue={organizationSearch} showSearch={false} showSelectionSummary={false}
            scopeGeneration={scopeGeneration} reportAccessFailure={reportAccessFailure}/>
        </>}
      </aside>
      <section className="panel device-list-results" aria-label="设备筛选与结果">
        <div className="device-list-toolbar">
          <label className="shared-picker-field device-list-search"><span className="shared-sr-only">搜索设备</span>
            <input type="search" value={draft} maxLength={256} placeholder="搜索设备名称或 ID"
              aria-invalid={searchInvalid || undefined} aria-describedby={searchInvalid ? keywordErrorId : undefined}
              onChange={event => setSearch({ applied: q, value: event.target.value })}/>
          </label>
          <RoundSelect className="device-list-filter" label="状态" value={status} onChange={status => applyFilters({ status })}
            options={[{ value: "", label: "所有状态" }, ...DEVICE_STATUSES.map(value => ({ value, label: statusPresentation("device", value).label }))]}/>
          <RoundSelect className="device-list-filter" label="平台" value={platform} onChange={platform => applyFilters({ platform })}
            options={selectOptions({ "": "全部平台", ...DEVICE_PLATFORMS, unknown: "未上报或其他" })}/>
          {canReboot && eligible.length > 0 && <button type="button" className="ops-quiet-button" data-testid="reboot-batch"
            disabled={batchTargets.length === 0} onClick={() => setReboot({ verb: "reboot.batch", devices: batchTargets })}>
            批量重启（{batchTargets.length}）
          </button>}
          {collection.data && <span className="device-list-count" role="status">{collection.total.toLocaleString("zh-CN")} 台设备</span>}
        </div>
        {searchInvalid && <p id={keywordErrorId} className="shared-notice shared-notice--error" role="alert">
          搜索词最多 256 字节，且不能含控制字符。
        </p>}
        {(selectedNode || projectId) && <div className="device-list-org-selection">
          <AtomicText value={selectedNode?.path?.length ? selectedNode.path.map(pair => pair.value).join(" / ") : selectedNode?.name ?? projectId} copyable={false}/>
          <button className="ops-quiet-button" type="button" onClick={() => chooseOrganization(null)}>取消组织筛选</button>
        </div>}
        {(nameEq || nameContains || deviceIdEq) && <div className="device-list-org-selection">
          <AtomicText value={[["名称等于", nameEq], ["名称包含", nameContains], ["设备 ID 等于", deviceIdEq]]
            .filter(([, value]) => value).map(([label, value]) => `${label} ${value}`).join(" · ")} copyable={false}/>
          <button className="ops-quiet-button" type="button" onClick={() => applyFilters({ name_eq: undefined, name_contains: undefined,
            device_id_eq: undefined })}>取消名称和 ID 筛选</button>
        </div>}
        <DataTable name="设备" columns={columns} rows={collection.items} loading={pendingSearch || collection.loading}
          error={collection.error} onRetry={collection.retry} empty="当前筛选范围暂无设备。"/>
        {collection.data && <Pagination listKey="设备管理" page={collection.page} pageSize={collection.pageSize}
          total={collection.total} onChange={collection.changePage}/>}
      </section>
    </div>
    {reboot && canReboot && reboot.devices.every(id => eligible.some(row => row.id === id)) &&
      <OperationActionDialog title={reboot.verb === "reboot.batch" ? "批量重启设备" : "重启设备"}
        candidate={operationDraftCandidate(reboot.verb, { devices: reboot.devices, input: { force: false } })}
        close={() => setReboot(null)}/>}
  </section>;
}
