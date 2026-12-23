import React, { useMemo, useRef, useState } from "react";
import { Folder, Network } from "lucide-react";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { OrganizationTree } from "../../shared/OrganizationTree.jsx";
import "./pull-policies.css";

export function indexPolicyOrganizations(nodes) {
  const index = new Map();
  function visit(items, parents = [], ancestors = []) {
    for (const node of items) {
      const path = [...parents, node.name];
      index.set(node.id, { ...node, path, ancestors });
      visit(node.children ?? [], path, [...ancestors, node.id]);
    }
  }
  visit(nodes);
  return index;
}

export function policyOrganizationPath(nodes, id) {
  if (!id) return "全部设备组织";
  return indexPolicyOrganizations(nodes).get(id)?.path.join(" / ") ?? "未登记的设备组织";
}

export function policyScopeLabel(id) {
  return id ? "已绑定组织 · " + id.slice(0, 12) : "全部设备组织";
}

const bindable = node => node.policy_bindable === true;

function LivePolicyOrganizationPicker({ config, onClose, onPick }) {
  const [selected, setSelected] = useState(null);
  return <Overlay open title="选择适用设备组织"
    subtitle="已登记的项目根和组织节点可绑定。按设备推导的节点仅可浏览。"
    onClose={onClose} className="terminal-policy-org-overlay">
    <div className="terminal-policy-org-content">
      <OrganizationTree value={selected} onChange={setSelected} selectable={bindable}
        scopeGeneration={config.generation} reportAccessFailure={config.reportAccessFailure}
        nodeNote={node => bindable(node) ? "可绑定" : "仅浏览"} showSelectionSummary={false}/>
      <p className="terminal-policy-pull-note" role="status">
        {selected ? "已选可绑定组织 · " + selected.name : "请选择可绑定的设备组织"}
      </p>
    </div>
    <footer className="terminal-policy-pull-footer">
      <button type="button" className="terminal-policy-secondary" onClick={onClose}>取消</button>
      <button type="button" className="terminal-policy-primary" disabled={!selected || !bindable(selected)} onClick={() => {
        if (!selected || !bindable(selected)) return;
        onPick(selected);
        onClose();
      }}>确定选择</button>
    </footer>
  </Overlay>;
}

function filterOrganizations(nodes, query, parent = "") {
  return nodes.flatMap(node => {
    const path = [parent, node.name].filter(Boolean).join(" / ");
    const children = filterOrganizations(node.children ?? [], query, path);
    return children.length || path.toLocaleLowerCase("zh-CN").includes(query) ? [{ ...node, path, children }] : [];
  });
}

function OrganizationRows({ nodes, selected, select, collapsed, toggle, searching, depth = 0 }) {
  return <ul className="terminal-policy-scope-rows">
    {nodes.map(node => {
      const branch = node.children.length > 0;
      const expanded = branch && (searching || !collapsed.has(node.id));
      return <li key={node.id}>
        <div className="terminal-policy-scope-row" data-selected={selected === node.id}
          style={{ "--policy-depth": depth }}>
          {branch ? <button type="button" className="terminal-policy-scope-twist" aria-expanded={expanded} disabled={searching}
            aria-label={`${expanded ? "收起" : "展开"} ${node.name}`} onClick={() => toggle(node.id)}>{expanded ? "▾" : "▸"}</button> :
            <span className="terminal-policy-scope-twist" aria-hidden="true">{depth > 0 ? "·" : ""}</span>}
          <button type="button" className="terminal-policy-scope-node" aria-pressed={selected === node.id}
            title={node.path} onClick={() => select(node.id)}>
            {depth === 0 && <Folder size={14} aria-hidden="true"/>}<span>{node.name}</span>
          </button>
        </div>
        {expanded && <OrganizationRows nodes={node.children} depth={depth + 1} {...{ selected, select, collapsed, toggle, searching }}/>}
      </li>;
    })}
  </ul>;
}

export function PolicyOrganizationPicker({ nodes, value, onClose, onPick }) {
  const index = useMemo(() => indexPolicyOrganizations(nodes), [nodes]);
  const [selected, select] = useState(() => index.has(value) ? value : "");
  const [query, setQuery] = useState("");
  const [collapsed, setCollapsed] = useState(() => new Set());
  const search = useRef(null);
  const needle = query.trim().toLocaleLowerCase("zh-CN");
  const visible = filterOrganizations(nodes, needle);
  const selectedPath = index.get(selected)?.path.join(" / ");

  function toggle(id) {
    setCollapsed(current => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  return <Overlay open title="选择适用设备组织" subtitle="选择设备组织树中的项目、机构或站点。"
    initialFocusRef={search} onClose={onClose} className="terminal-policy-org-overlay">
    <div className="terminal-policy-org-content">
      <label className="terminal-policy-pull-field">搜索设备组织
        <input ref={search} type="search" placeholder="搜索项目、机构、城市或站点" maxLength={120}
          value={query} onChange={event => setQuery(event.target.value)}/>
      </label>
      <div className="terminal-policy-scope-tree" role="group" aria-label="设备组织">
        {visible.length ? <OrganizationRows nodes={visible} searching={Boolean(needle)} {...{ selected, select, collapsed, toggle }}/> :
          <p className="terminal-policy-pull-note">暂无匹配组织</p>}
      </div>
      <p role="status" className="terminal-policy-pull-note">{selectedPath ? "已选 · " + selectedPath : "请选择目标设备组织"}</p>
    </div>
    <footer className="terminal-policy-pull-footer">
      <button type="button" className="terminal-policy-secondary" onClick={onClose}>取消</button>
      <button type="button" className="terminal-policy-primary" disabled={!selectedPath} onClick={() => {
        if (!selectedPath) return;
        onPick(selected);
        onClose();
      }}>确定选择</button>
    </footer>
  </Overlay>;
}

export function PolicyScopeField({ nodes = [], nodeId, onChange, allowGlobal = false, config }) {
  const [open, setOpen] = useState(false);
  const [selected, setSelected] = useState(null);
  const scope = nodeId || allowGlobal ? config?.live ?
    selected?.id === nodeId ? selected.name : policyScopeLabel(nodeId) :
    policyOrganizationPath(nodes, nodeId) : "请选择设备组织";
  return <div className="terminal-policy-scope-field">
    <span>适用组织范围</span>
    <div>
      <span className="terminal-policy-pull-note">{scope}</span>
      <button type="button" className="terminal-policy-secondary" onClick={() => setOpen(true)}>
        <Network size={14} aria-hidden="true"/>选择设备组织
      </button>
      {nodeId && allowGlobal && <button type="button" className="terminal-policy-action" onClick={() => onChange("")}>使用全部设备组织</button>}
    </div>
    {open && (config?.live ? <LivePolicyOrganizationPicker {...{ config }} onClose={() => setOpen(false)} onPick={node => {
      setSelected(node);
      onChange(node.id);
    }}/> : <PolicyOrganizationPicker nodes={nodes} value={nodeId} onPick={onChange} onClose={() => setOpen(false)}/>)}
  </div>;
}
