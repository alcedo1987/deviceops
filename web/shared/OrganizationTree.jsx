import React, { useCallback, useEffect, useRef, useState } from "react";
import { ChevronDown, ChevronRight, Folder } from "lucide-react";
import { AtomicText } from "./AtomicText.jsx";
import { canSelectOrganizationNode, loadOrganizationNodes, searchOrganizationForest } from "./organization-client.mjs";
import { Pagination } from "./Pagination.jsx";
import { useDebouncedValue } from "./useDebouncedValue.mjs";
import { usePagedCollection } from "./usePagedCollection.mjs";
import "./shared.css";

function TreeItem({ node, children: searchChildren, tree, depth }) {
  const { expanded, focused, choose, toggle, selectedIds, setFocused, options, mode } = tree;
  const searching = Array.isArray(searchChildren);
  const branch = searching ? searchChildren.length > 0 : node.has_children;
  const open = branch && (searching ? tree.searchInitiallyExpanded !== expanded.has(node.id) : expanded.has(node.id));
  const pickable = mode !== "read" && canSelectOrganizationNode(node, options);
  const note = tree.nodeNote?.(node);
  const selected = selectedIds.has(node.id);
  const compact = tree.presentation === "compact";
  const name = compact ? <>
    {node.kind === "project" && <Folder className="shared-org-project-icon" size={13} aria-hidden="true"/>}
    <span>{node.name}</span>
  </> : node.name;

  function focusRow(event) {
    event.currentTarget.closest("[data-organization-row]").focus();
  }

  return <li
    role="treeitem"
    aria-expanded={branch ? open : undefined}
    aria-selected={mode !== "read" && pickable ? selected : undefined}
    aria-label={`${node.name} · ${node.device_count} 台设备${note ? " · " + note : ""}`}
    tabIndex={focused === node.id ? 0 : -1}
    data-organization-row={node.id}
    data-organization-parent={node.parent_id}
    data-depth={compact ? depth : undefined}
    style={compact ? { "--org-depth": depth } : undefined}
    onFocus={event => { if (event.target === event.currentTarget) setFocused(node.id); }}
  >
    <div className="shared-org-row" data-selected={selected || undefined}>
      {branch ? <button type="button" className="shared-icon-button" data-org-toggle tabIndex={-1}
        aria-label={`${open ? "折叠" : "展开"} ${node.name}`}
        onClick={event => { focusRow(event); toggle(node.id); }}>
        {compact ? <span className="shared-org-chevron" aria-hidden="true">{open ? "▾" : "▸"}</span> :
          open ? <ChevronDown size={15} aria-hidden="true"/> : <ChevronRight size={15} aria-hidden="true"/>}
      </button> : <span className={compact ? "shared-org-leaf" : undefined} aria-hidden="true"/>}
      {pickable ? <button type="button" data-org-choose className="shared-org-name" title={node.name} tabIndex={-1}
        onClick={event => { focusRow(event); choose(node); }}>{name}</button> :
        <span className="shared-org-name" title={node.name}>{name}</span>}
      {note && <small className="shared-org-node-note">{note}</small>}
      <span className="shared-org-count" title={`${node.device_count} 台设备`}>{node.device_count}</span>
    </div>
    {open && (searching ?
      <ul role="group" className="shared-org-list">{searchChildren.map(child =>
        <TreeItem key={child.node.id} node={child.node} children={child.children} tree={tree} depth={depth + 1}/>)}</ul> :
      <TreeBranch parentId={node.id} projectId={node.project_id} tree={tree} depth={depth + 1}/>)}
  </li>;
}

function TreeBranch({ parentId, projectId, query, tree, depth = 0 }) {
  const { loadNodes, scopeGeneration, reportAccessFailure, autoExpand } = tree;
  const source = useCallback(({ page, pageSize, filters }, signal) =>
    loadNodes({ page, pageSize, ...filters }, signal), [loadNodes]);
  const items = usePagedCollection({
    source, scopeGeneration, filters: { parentId, projectId, query },
  });
  useEffect(() => {
    const status = items.error?.status;
    if (status === 401 || status === 403) reportAccessFailure?.(status);
  }, [items.error, reportAccessFailure]);
  useEffect(() => {
    if (!query && items.data) autoExpand(items.data.items, depth);
  }, [autoExpand, items.data, query, depth]);
  const root = !parentId;
  const first = items.items[0]?.id;
  const view = root && !tree.focused && !query ? { ...tree, focused: first } : tree;
  if (items.loading) return <p role="status" className="shared-notice">正在加载组织…</p>;
  if (items.error) return <div role="alert" className="shared-notice shared-notice--error">
    <span>{items.error.message || "组织目录暂不可用。"}</span>
    <button type="button" onClick={items.retry}>重试</button>
  </div>;
  const forest = query && searchOrganizationForest(items.items, items.data?.ancestors ?? []);
  const searchView = forest && !tree.focused ? { ...tree, focused: forest[0]?.node.id } : tree;
  return <>
    {items.items.length > 0 ? <ul role={root ? "tree" : "group"} className="shared-org-list"
      aria-multiselectable={root && tree.multiple ? true : undefined}
      aria-label={root ? "设备组织" : undefined}>
      {forest ? forest.map(item =>
        <TreeItem key={item.node.id} node={item.node} children={item.children} tree={searchView} depth={depth}/>) :
        items.items.map(node => <TreeItem key={node.id} node={node} tree={view} depth={depth}/>)}
    </ul> : <p role="status" className="shared-notice">当前范围无匹配组织。</p>}
    {(items.page > 1 || items.total > items.pageSize) && <Pagination compact listKey="组织"
      page={items.page} pageSize={items.pageSize} total={items.total}
      onChange={next => { tree.setFocused(null); items.changePage(next); }}/>}
  </>;
}

function onTreeKeyDown(event) {
  if (!["ArrowDown", "ArrowUp", "ArrowLeft", "ArrowRight", "Home", "End", "Enter", " "].includes(event.key)) return;
  const current = event.target.closest("[data-organization-row]");
  if (current && event.target !== current) return;
  if (!current && event.target.getAttribute("role") !== "tree") return;
  const rows = Array.from(event.currentTarget.querySelectorAll("[data-organization-row]"));
  if (!current && (event.key === "Enter" || event.key === " ")) return;
  event.preventDefault();
  const index = rows.indexOf(current);
  switch (event.key) {
    case "ArrowDown": rows[index + 1]?.focus(); break;
    case "ArrowUp": (index < 0 ? rows.at(-1) : rows[index - 1])?.focus(); break;
    case "Home": rows[0]?.focus(); break;
    case "End": rows.at(-1)?.focus(); break;
    case "ArrowRight":
      if (current?.getAttribute("aria-expanded") === "false") current.firstElementChild.querySelector("[data-org-toggle]")?.click();
      else if (!current || rows[index + 1]?.dataset.organizationParent === current.dataset.organizationRow) rows[index + 1]?.focus();
      break;
    case "ArrowLeft":
      if (current?.getAttribute("aria-expanded") === "true") current.firstElementChild.querySelector("[data-org-toggle]")?.click();
      else rows.find(row => row.dataset.organizationRow === current?.dataset.organizationParent)?.focus();
      break;
    case "Enter":
    case " ":
      (current.firstElementChild.querySelector("[data-org-choose]") ??
        current.firstElementChild.querySelector("[data-org-toggle]"))?.click();
      break;
  }
}

function TreeSurface({
  value, onChange, loadNodes = loadOrganizationNodes, mode = "pick", projectId, multiple = false,
  allowProjectRoot = true, selectable, includeUnassigned = false, purpose, scopeGeneration,
  reportAccessFailure, initialSearch = "", searchValue, onSearchChange, showSearch = true, showSelectionSummary = true,
  presentation, showSearchLabel = true, searchPlaceholder = "搜索组织名称", beforeResults, expansionCommand, nodeNote,
}) {
  const [localSearch, setLocalSearch] = useState(initialSearch);
  const search = searchValue ?? localSearch;
  const [expanded, setExpanded] = useState(new Set());
  const autoOpened = useRef(new Set());
  const [searchCollapsed, setSearchCollapsed] = useState(new Set());
  const [focused, setFocused] = useState(null);
  const trimmed = search.trim();
  const query = useDebouncedValue(trimmed);
  const selected = multiple ? value ?? [] : value ? [value] : [];
  const selectedIds = new Set(selected.map(node => node.id));
  const expansion = expansionCommand?.mode;
  const autoExpand = useCallback((nodes, depth) => {
    // Keep the initial view useful without fetching the entire organization tree.
    if (presentation !== "compact" || expansion === "collapse" || depth >= (expansion === "expand" ? 16 : 5)) return;
    const remaining = (expansion === "expand" ? 64 : 12) - autoOpened.current.size;
    if (remaining < 1) return;
    const next = nodes.filter(node => node.has_children && !autoOpened.current.has(node.id)).slice(0, remaining);
    if (!next.length) return;
    for (const node of next) autoOpened.current.add(node.id);
    setExpanded(current => new Set([...current, ...next.map(node => node.id)]));
  }, [presentation, expansion]);
  const tree = {
    selectedIds, multiple, mode, scopeGeneration, loadNodes, focused, setFocused, reportAccessFailure, presentation, autoExpand, nodeNote,
    searchInitiallyExpanded: expansion !== "collapse",
    options: { allowProjectRoot, selectable, purpose },
    expanded: query ? searchCollapsed : expanded,
    choose: node => onChange?.(multiple ? (selectedIds.has(node.id) ?
      selected.filter(item => item.id !== node.id) : [...selected, node]) : node),
    toggle(id) {
      const setExpansion = query ? setSearchCollapsed : setExpanded;
      setExpansion(current => {
        const next = new Set(current);
        if (next.has(id)) next.delete(id);
        else next.add(id);
        return next;
      });
    },
  };
  const first = selected[0];
  const path = multiple ? `已选 ${selected.length} 个组织节点` :
    first?.path?.length ? first.path.map(pair => pair.value).join(" / ") : first?.name;

  return <div className="shared-organization-tree">
    {showSearch && <label className="shared-picker-field">
      {showSearchLabel && <span>设备组织</span>}
      <input type="search" value={search} maxLength={120} placeholder={searchPlaceholder} aria-label="搜索设备组织"
        onKeyDown={event => {
          if (event.key === "Enter" && !event.nativeEvent.isComposing) event.preventDefault();
        }}
        onChange={event => {
          setLocalSearch(event.target.value);
          onSearchChange?.(event.target.value);
          setSearchCollapsed(new Set());
          setFocused(null);
        }}/>
    </label>}
    {mode !== "read" && showSelectionSummary && <div className="shared-org-current">
      <AtomicText value={path || "全部可见组织"} copyable={false}/>
      {selected.length > 0 && <button type="button" onClick={() => onChange?.(multiple ? [] : null)}>清空组织</button>}
    </div>}
    {beforeResults}
    {includeUnassigned && <p className="shared-notice">当前目录暂不提供独立的未归组筛选。</p>}
    <div className="shared-org-scroll" onKeyDown={onTreeKeyDown} aria-busy={trimmed !== query}>
      {trimmed !== query ? <p className="shared-notice" role="status">正在查找组织…</p> :
        <TreeBranch projectId={projectId} query={query} tree={tree}/>}
    </div>
  </div>;
}

export function OrganizationTree(props) {
  return <TreeSurface key={JSON.stringify([props.scopeGeneration, props.projectId, props.initialSearch, props.expansionCommand?.revision])} {...props}/>;
}
