import React, { useState } from "react";
import { ArrowLeft, Folder, Pencil, Plus } from "lucide-react";
import { consoleTabs } from "../shell/navigation.mjs";
import { DataTable } from "../shared/DataTable.jsx";
import { Pagination } from "../shared/Pagination.jsx";
import { PeopleDepartmentPolicy } from "./PeopleDepartmentPolicy.jsx";
import { PeopleDemoScopeChips, PeopleMemberDialogs } from "./PeopleMemberDialogs.jsx";
import { PeopleRoles } from "./PeopleRoles.jsx";
import { PeopleAudit, PeopleEmergencyControl, PeopleRBACMembers } from "./PeopleRBACMembers.jsx";
import "./people.css";

const firstPage = { page: 1, pageSize: 10 };

export function usePeoplePreview(initial) {
  const [data, setData] = useState(initial);
  if (!data) return null;
  function save(collection, item) {
    setData(current => ({
      ...current,
      [collection]: current[collection].some(entry => entry.id === item.id)
        ? current[collection].map(entry => entry.id === item.id ? item : entry)
        : [...current[collection], item],
    }));
  }
  return {
    ...data,
    onSaveDepartment: department => save("departments", department),
    onSaveMember: member => save("members", member),
    onCreateRole: role => save("roles", role),
    onUpdateRole: role => save("roles", role),
  };
}

function MemberIdentity({ name, account }) {
  return <div className="people-member-identity">
    <span aria-hidden="true" className="people-member-avatar">{name ? [...name].slice(-2).join("") : account.slice(0, 2).toUpperCase()}</span>
    <div><strong>{name || account}</strong>{name && <small>{account}</small>}</div>
  </div>;
}

function inDepartment(departments, ancestor, id) {
  for (let department = departments.get(id); department; department = departments.get(department.parent)) {
    if (department.id === ancestor) return true;
  }
  return false;
}

function departmentPath(departments, id) {
  const path = [];
  for (let department = departments.get(id); department; department = departments.get(department.parent)) path.unshift(department.name);
  return path.join(" / ");
}

function DepartmentTree({ parent, depth = 0, selected, collapsed, preview, choose, toggle, membersIn }) {
  return preview.departments.filter(department => department.parent === parent).map(department => {
    const expandable = preview.departments.some(child => child.parent === department.id);
    const expanded = !collapsed.has(department.id);
    return <React.Fragment key={department.id}>
      <div className="people-department-row" data-active={selected === department.id} style={{ "--department-depth": depth }}>
        {expandable ? <button type="button" className="people-department-toggle" aria-label={`${expanded ? "收起" : "展开"} ${department.name}`}
          aria-expanded={expanded} onClick={() => toggle(department.id)}>{expanded ? "▾" : "▸"}</button> :
          <span className="people-department-toggle" aria-hidden="true">·</span>}
        <button type="button" className="people-department-name" aria-pressed={selected === department.id}
          onClick={() => choose(department.id)}><Folder size={14} aria-hidden="true"/><span>{department.name}</span></button>
        <span className="people-department-count">{membersIn(department.id).length}</span>
      </div>
      {expandable && expanded && <DepartmentTree parent={department.id} depth={depth + 1} {...{ selected, collapsed, preview, choose, toggle, membersIn }}/>}
    </React.Fragment>;
  });
}

function DemoMembers({ preview }) {
  const [selected, setSelected] = useState(preview.departments[0].id);
  const [collapsed, setCollapsed] = useState(() => new Set());
  const [focused, setFocused] = useState(false);
  const [position, setPosition] = useState(firstPage);
  const [intent, setIntent] = useState(null);
  const [message, setMessage] = useState("");
  const departments = new Map(preview.departments.map(department => [department.id, department]));
  const roles = new Map(preview.roles.map(role => [role.id, role.name]));
  const department = departments.get(selected);
  const membersIn = id => preview.members.filter(member => inDepartment(departments, id, member.dept));
  const members = membersIn(selected);
  function choose(id) {
    setSelected(id);
    setFocused(true);
    setPosition(previous => ({ ...previous, page: 1 }));
  }
  function toggle(id) {
    setCollapsed(current => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }
  function open(action, item) {
    setMessage("");
    setIntent({ action, ...(action === "departmentRename" ? { department: item } : { member: item }) });
  }
  const close = () => setIntent(null);
  function saveDepartment(next) {
    preview.onSaveDepartment(next);
    if (next.parent) setCollapsed(current => new Set([...current].filter(id => id !== next.parent)));
    choose(next.id);
    setMessage(intent.action === "departmentRename" ? "部门名称已更新" : "已创建新部门");
  }
  function saveMember(next) {
    preview.onSaveMember(next);
    choose(next.dept);
    setMessage(intent.action === "memberEdit" ? "成员授权已更新" : "已添加成员");
  }

  const columns = [
    { key: "name", header: "成员", renderCell: member => <MemberIdentity name={member.name} account={member.account}/> },
    { key: "roles", header: "角色", renderCell: member => {
      const assigned = member.roles.length ? member.roles : departments.get(member.dept)?.roles ?? [];
      return assigned.length ? <div className="people-scope-items">{assigned.map(id =>
        <span key={id} className="people-member-badge">{roles.get(id) || "未知角色"}</span>)}</div> : <span className="people-muted">未授权角色</span>;
    } },
    { key: "scope", header: "管辖范围", renderCell: member => <div className="people-member-scope">
      <PeopleDemoScopeChips nodes={preview.deviceNodes} ids={member.inherits ? departments.get(member.dept)?.scope ?? [] : member.scope}/>
      {member.inherits && <small className="people-muted">继承部门策略</small>}
    </div> },
    { key: "actions", header: "操作", renderCell: member =>
      <button type="button" className="people-ghost" onClick={() => open("memberEdit", member)}>编辑</button> },
  ];
  const first = (position.page - 1) * position.pageSize;
  const demo = { ...preview, selectedDepartmentId: selected, onSaveDepartment: saveDepartment, onSaveMember: saveMember };
  return <div className="people-workspace people-demo-members" data-focused={focused}>
    <aside className="panel people-navigation" aria-label="人员组织">
      <header className="people-card-heading"><h2>人员组织</h2>
        <button type="button" className="people-ghost" onClick={() => open("departmentCreate")}><Plus size={15} aria-hidden="true"/>新建部门</button>
      </header>
      <div className="people-department-tree">
        <DepartmentTree parent={null} {...{ selected, collapsed, preview, choose, toggle, membersIn }}/>
      </div>
    </aside>
    <section className="panel people-detail" aria-label="成员管理">
      <button type="button" className="people-ghost people-mobile-back" onClick={() => setFocused(false)}><ArrowLeft size={15} aria-hidden="true"/>返回人员组织</button>
      <div className="people-breadcrumb">{departmentPath(departments, selected)}</div>
      <header className="people-card-heading">
        <div><h2>{department.name}</h2><p className="people-muted">{members.length} 位成员（含下级部门）</p></div>
        <div className="people-member-actions">
          <button type="button" className="people-ghost" onClick={() => open("departmentRename", department)}><Pencil size={14} aria-hidden="true"/>重命名</button>
          <button type="button" className="people-primary" onClick={() => open("memberCreate")}><Plus size={15} aria-hidden="true"/>新建成员</button>
        </div>
      </header>
      {message && <p role="status" className="people-muted">{message}</p>}
      <DataTable name="部门成员" rows={members.slice(first, first + position.pageSize)} columns={columns} empty="当前部门暂无成员"/>
      <Pagination numbered listKey="部门成员" {...position} total={members.length} onChange={setPosition}/>
    </section>
    {intent && <PeopleMemberDialogs {...{ intent, demo, close }}/>}
  </div>;
}

export function People({ tab = "members", session, reportAccessFailure, preview }) {
  const common = { session, reportAccessFailure };
  return <section className="organization-workspace-page people-page" aria-labelledby="people-title">
    <header className="organization-page-heading people-page-heading">
      <div>
        <h1 id="people-title">人员组织与权限</h1>
        <p>配置角色动作、成员归属及设备访问范围。</p>
      </div>
      {preview && <span className="people-muted">原型合成数据</span>}
    </header>
    {!preview && <PeopleEmergencyControl {...common}/>}
    <nav className="organization-tabs" aria-label="人员组织与权限页签">
      {consoleTabs("people", session).map(item => <a key={item.tab} href={item.href}
        aria-current={item.tab === tab ? "page" : undefined}>{item.label}</a>)}
    </nav>
    {tab === "members" && (preview ? <DemoMembers preview={preview}/> : <PeopleRBACMembers {...common}/>)}
    {tab === "roles" && <PeopleRoles {...common} preview={preview}/>}
    {tab === "policies" && <PeopleDepartmentPolicy {...common} preview={preview}/>}
    {tab === "audit" && !preview && <PeopleAudit {...common} standalone/>}
  </section>;
}
