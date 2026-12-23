import React, { useRef, useState } from "react";
import { Folder } from "lucide-react";
import { Overlay } from "../shared/OverlayHost.jsx";
import { RoundSelect } from "../shared/RoundSelect.jsx";
import "./people-member-dialogs.css";

function departmentPath(departments, id) {
  const department = departments.find(item => item.id === id);
  return department ? [...departmentPath(departments, department.parent), department.name] : [];
}

function departmentOptions(departments) {
  return departments.map(({ id }) => ({ value: id, label: departmentPath(departments, id).join(" / ") }));
}

function indexScopeNodes(nodes, parents = [], index = new Map()) {
  for (const node of nodes) {
    const path = [...parents, node.name];
    index.set(node.id, path.join(" / "));
    indexScopeNodes(node.children ?? [], path, index);
  }
  return index;
}

export function PeopleDemoScopeChips({ ids, nodes }) {
  const paths = indexScopeNodes(nodes);
  paths.set("all", "全部设备");
  return ids.length ? <div className="people-scope-chips">
    {ids.map(id => <span className="people-scope-chip" key={id}><Folder size={12} aria-hidden="true"/>{paths.get(id) ?? id}</span>)}
  </div> : <p className="people-member-note">未配置设备范围</p>;
}

function filterScopeNodes(nodes, query, path = []) {
  return nodes.flatMap(node => {
    const next = [...path, node.name];
    const children = filterScopeNodes(node.children ?? [], query, next);
    return children.length || next.join(" / ").toLocaleLowerCase("zh-CN").includes(query) ? [{ ...node, children }] : [];
  });
}

function ScopeRows({ nodes, checked, collapsed, toggleCheck, toggleExpand, depth = 0, searching = false }) {
  return <ul className="people-scope-rows">
    {nodes.map(node => {
      const branch = node.children.length > 0;
      const expanded = branch && (searching || !collapsed.has(node.id));
      return <li key={node.id}>
        <div className="people-scope-row" style={{ "--scope-level": depth }} data-checked={checked.has(node.id)}>
          {branch ? <button type="button" className="people-scope-twist" aria-expanded={expanded}
            aria-label={`${expanded ? "收起" : "展开"} ${node.name}`} disabled={searching} onClick={() => toggleExpand(node.id)}>
            {expanded ? "▾" : "▸"}
          </button> : <span className="people-scope-twist" aria-hidden="true">·</span>}
          <label className="people-check">
            <input type="checkbox" checked={checked.has(node.id)} onChange={() => toggleCheck(node.id)}/>
            {depth === 0 && node.id !== "all" && <Folder size={13} aria-hidden="true"/>}<span>{node.name}</span>
          </label>
        </div>
        {expanded && <ScopeRows nodes={node.children} depth={depth + 1} {...{ checked, collapsed, toggleCheck, toggleExpand, searching }}/>}
      </li>;
    })}
  </ul>;
}

export function PeopleDemoScopePicker({ title, subtitle, initial, nodes, close, onSave }) {
  const [query, setQuery] = useState("");
  const [checked, setChecked] = useState(() => new Set(initial));
  const [collapsed, setCollapsed] = useState(() => new Set());
  const search = useRef(null);
  const needle = query.trim().toLocaleLowerCase("zh-CN");
  const filtered = filterScopeNodes([{ id: "all", name: "全部设备", children: [] }, ...nodes], needle);
  function toggleSelection(set, id) {
    set(previous => {
      const next = new Set(previous);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }
  return <Overlay open title={title} subtitle={subtitle} onClose={close} initialFocusRef={search} className="people-member-overlay">
    <div className="people-scope-body">
      <label className="people-member-field">搜索设备组织
        <input type="search" value={query} ref={search} maxLength={120}
          placeholder="按项目、城市或站点搜索" onChange={event => setQuery(event.target.value)}/>
      </label>
      <div className="people-member-tree">
        {filtered.length ? <ScopeRows nodes={filtered} searching={Boolean(needle)} {...{ checked, collapsed }}
          toggleCheck={id => toggleSelection(setChecked, id)} toggleExpand={id => toggleSelection(setCollapsed, id)}/> :
          <p role="status" className="people-scope-empty">没有匹配的设备组织</p>}
      </div>
    </div>
    <footer className="people-member-footer">
      <button type="button" className="people-member-button" onClick={close}>取消</button>
      <button type="button" className="people-member-button people-member-primary" onClick={() => { onSave([...checked]); close(); }}>应用管辖范围</button>
    </footer>
  </Overlay>;
}

function DemoDepartmentDialog({ department, demo, close }) {
  const { departments, selectedDepartmentId, onSaveDepartment } = demo;
  const [parent, setParent] = useState(selectedDepartmentId);
  const [failure, setFailure] = useState("");
  const renaming = Boolean(department);
  function save(form) {
    const name = String(form.get("name") || "").trim();
    const parentId = renaming ? department.parent : parent;
    if (!name) { setFailure("请输入部门名称。"); return; }
    if (departments.some(item => item.id !== department?.id && item.parent === parentId && item.name === name)) {
      setFailure("同一上级已有同名部门。");
      return;
    }
    if (renaming) onSaveDepartment({ ...department, name });
    else {
      const source = departments.find(item => item.id === parentId);
      if (!source) { setFailure("请选择上级部门。"); return; }
      onSaveDepartment({ id: "dept-" + crypto.randomUUID(), name, parent: parentId, roles: [...source.roles], scope: [...source.scope] });
    }
    close();
  }
  return <MemberOverlay title={renaming ? "重命名部门" : "新建部门"}
    subtitle={renaming ? departmentPath(departments, department.id).join(" / ") : "新部门将继承上级部门的默认策略。"}
    close={close} onSubmit={save} confirmLabel={renaming ? "保存名称" : "创建部门"} failure={failure}>
    {!renaming && <label>上级部门<RoundSelect label="上级部门" value={parent} options={departmentOptions(departments)} onChange={setParent}/></label>}
    <label>部门名称<input name="name" defaultValue={department?.name} required maxLength={38}/></label>
  </MemberOverlay>;
}

function DemoMemberDialog({ member, demo, close }) {
  const { departments, members, roles, deviceNodes, selectedDepartmentId, onSaveMember } = demo;
  const [departmentId, setDepartmentId] = useState(member?.dept ?? selectedDepartmentId);
  const department = departments.find(item => item.id === departmentId);
  const [roleIds, setRoleIds] = useState(() => member?.roles ?? department?.roles ?? []);
  const [inherits, setInherits] = useState(member?.inherits ?? true);
  const [scope, setScope] = useState(member?.scope ?? []);
  const [scopeOpen, setScopeOpen] = useState(false);
  const [failure, setFailure] = useState("");
  const effectiveRoleIds = roleIds.length ? roleIds : department?.roles ?? [];
  const permissionCount = new Set(roles.filter(role => effectiveRoleIds.includes(role.id)).flatMap(role => role.permissions)).size;
  function changeDepartment(id) {
    setDepartmentId(id);
    if (!member) setRoleIds(departments.find(item => item.id === id)?.roles ?? []);
  }
  function save(form) {
    const name = String(form.get("name") || "").trim();
    const account = String(form.get("account") || "").trim();
    const email = String(form.get("email") || "").trim();
    if (!name || !account) { setFailure("请输入成员姓名和登录账号。"); return; }
    if (!department) { setFailure("请选择所属部门。"); return; }
    if (members.some(item => item.id !== member?.id && item.account === account)) { setFailure("该账号已存在。"); return; }
    if (!roleIds.length) { setFailure("请至少选择一个角色。"); return; }
    onSaveMember({ id: member?.id ?? "member-" + crypto.randomUUID(), name, account, email, dept: departmentId,
      roles: roleIds, scope, inherits });
    close();
  }
  return <>
    <MemberOverlay drawer title={member ? "编辑成员" : "新建成员"}
      subtitle="成员可叠加多个角色，功能权限按并集生效；设备访问另受 Scope 限制。"
      close={close} onSubmit={save} confirmLabel="保存成员" failure={failure}>
      <div className="people-member-grid">
        <label>姓名<input name="name" defaultValue={member?.name} required maxLength={30}/></label>
        <label>登录账号<input name="account" defaultValue={member?.account} required maxLength={40}/></label>
        <label>邮箱<input type="email" name="email" defaultValue={member?.email} maxLength={90}/></label>
        <label>所属部门<RoundSelect label="所属部门" value={departmentId} options={departmentOptions(departments)}
          onChange={changeDepartment}/></label>
      </div>
      <section className="people-member-form-block">
        <h3>叠加角色</h3>
        <div className="people-member-checks">
          {roles.map(role => <label className="people-check" key={role.id}>
            <input type="checkbox" checked={roleIds.includes(role.id)} onChange={event => {
              setRoleIds(event.target.checked ? [...roleIds, role.id] : roleIds.filter(id => id !== role.id));
            }}/>{role.name}
          </label>)}
        </div>
        <p className="people-member-note">已选 {roleIds.length} 个角色 · 合并后生效 {permissionCount} 项权限</p>
      </section>
      <section className="people-member-form-block">
        <h3>设备管辖范围</h3>
        <label className="people-check"><input type="checkbox" checked={inherits}
          onChange={event => setInherits(event.target.checked)}/>继承部门默认管辖范围</label>
        <PeopleDemoScopeChips ids={inherits ? department?.scope ?? [] : scope} nodes={deviceNodes}/>
        {!inherits && <button type="button" className="people-member-button" onClick={() => setScopeOpen(true)}>
          <Folder size={14} aria-hidden="true"/>选择设备树 Scope
        </button>}
      </section>
    </MemberOverlay>
    {scopeOpen && <PeopleDemoScopePicker title="选择设备树 Scope" subtitle="选中上级节点即可覆盖其后代设备。"
      nodes={deviceNodes} initial={scope} close={() => setScopeOpen(false)} onSave={setScope}/>}
  </>;
}

export function PeopleMemberDialogs({ intent, demo, close }) {
  if (!intent) return null;
  const { action } = intent;
  if (action === "departmentCreate" || action === "departmentRename") {
    return demo && <DemoDepartmentDialog department={intent.department} {...{ demo, close }}/>;
  }
  if (action === "memberCreate" || action === "memberEdit") {
    return demo && <DemoMemberDialog member={intent.member} {...{ demo, close }}/>;
  }
  return null;
}
