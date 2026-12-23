import React, { useCallback, useState } from "react";
import { Plus } from "lucide-react";
import { DataTable } from "../shared/DataTable.jsx";
import { rbacOptions } from "./people-rbac-client.mjs";
import { DepartmentPicker, DeviceScopePicker, hasRBAC, RBACDialog, RBACPager, ReadNotice, useRBACPage, useRBACRead } from "./PeopleRBACShared.jsx";

const readRoles = signal => rbacOptions("roles", signal);
const readActions = signal => rbacOptions("actions", signal);
const defaultsKey = row => JSON.stringify([row.role_id, row.project_id, row.node_id, row.descendants]);
const scopeName = row => row.name ? row.name : row.project_id + " / " + row.node_id;

function DefaultsEditor({ unit, initial, roles, session, reportAccessFailure, onClose, onSaved, onConflict }) {
  const [draft, setDraft] = useState(initial);
  const [role, setRole] = useState("");
  const [scope, setScope] = useState(null);
  const [descendants, setDescendants] = useState(false);
  const [notice, setNotice] = useState("");
  const names = new Map(roles.map(item => [item.id, item.name]));
  function add() {
    if (!role || !scope) return;
    const candidate = { role_id: role, project_id: scope.project_id, node_id: scope.id, name: scope.name, descendants };
    if (draft.some(entry => defaultsKey(entry) === defaultsKey(candidate))) {
      setNotice("该角色与设备组织的组合已存在。");
      return;
    }
    setDraft(current => [...current, candidate]);
    setRole("");
    setScope(null);
    setDescendants(false);
    setNotice("");
  }
  return <RBACDialog title="编辑部门默认建议" subtitle={unit.name} kind="defaultsSave"
    fields={{ id: unit.id, revision: unit.revision, defaults: draft }} ready={draft.length <= 100}
    {...{ session, reportAccessFailure, onClose, onSaved, onConflict }} submitLabel="保存默认建议">
    <p className="people-muted">建议不会自动成为成员授权，也不会随调岗应用。实际授权仍需在成员页确认。</p>
    {draft.length > 0 ? <ul className="people-rbac-draft">{draft.map(entry => <li key={defaultsKey(entry)}>
      <span>{names.get(entry.role_id) ?? "角色"} · <span className="people-rbac-reference">{scopeName(entry)}</span>
        {entry.descendants ? "（含后代）" : ""}</span>
      <button type="button" className="people-ghost" onClick={() => setDraft(current =>
        current.filter(item => defaultsKey(item) !== defaultsKey(entry)))}>移除建议</button>
    </li>)}</ul> : <p className="people-muted">尚无建议。保存空列表将清除原有建议。</p>}
    <label>建议角色<select value={role} onChange={e => setRole(e.target.value)}><option value="">请选择</option>
      {roles.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
    </select></label>
    <DeviceScopePicker value={scope} onChange={setScope} {...{ session, reportAccessFailure }}/>
    <label className="people-rbac-checkbox"><input type="checkbox" checked={descendants} onChange={e => setDescendants(e.target.checked)}/>
      包含后代设备组织</label>
    <button type="button" className="people-ghost" disabled={!role || !scope || draft.length >= 100} onClick={add}>
      <Plus size={14} aria-hidden="true"/>加入建议
    </button>
    {notice && <p role="status" className="people-muted">{notice}</p>}
  </RBACDialog>;
}

export function PeopleRBACDefaults({ session, reportAccessFailure }) {
  const [unit, setUnit] = useState(null);
  const [epoch, setEpoch] = useState(0);
  const [open, setOpen] = useState(false);
  const [message, setMessage] = useState("");
  const canRead = hasRBAC(session, "org.read") && hasRBAC(session, "membership.read");
  const canReadRoles = hasRBAC(session, "role.manage") || session.identity.rbac_role_catalog_read === true;
  const canEdit = canRead && hasRBAC(session, "membership.manage") && hasRBAC(session, "role.manage");
  const page = useRBACPage("defaults", session, reportAccessFailure, { id: unit?.id, epoch }, canRead && Boolean(unit));
  const allRoles = useRBACRead(canRead && canReadRoles ? readRoles : null, session, reportAccessFailure);
  const actionCatalog = useRBACRead(canEdit ? readActions : null, session, reportAccessFailure);
  const readAll = useCallback(signal => rbacOptions("defaults", signal, unit.id), [unit?.id]);
  const draft = useRBACRead(open && unit ? readAll : null, session, reportAccessFailure);
  function choose(next) {
    setUnit(next);
    setMessage("");
  }
  if (!canRead) return <p className="people-muted">当前会话无部门默认建议权限。</p>;
  const globalActions = new Set(actionCatalog.data?.filter(action => action.requires_global).map(action => action.action));
  const roles = allRoles.data?.filter(role => !role.builtin_key && role.actions.length > 0 &&
    role.actions.every(action => !globalActions.has(action))) ?? [];
  const roleName = new Map((allRoles.data ?? []).map(role => [role.id, role.name]));
  const reset = () => { setUnit(null); setEpoch(n => n + 1); };
  function saved() {
    setOpen(false);
    reset();
    setMessage("默认建议已保存。成员实际权限未改变。");
  }
  const columns = [
    { key: "role", header: "建议角色", renderCell: item => roleName.get(item.role_id) ?? "角色" },
    { key: "device", header: "建议设备组织", renderCell: item => <span className="people-rbac-reference">{scopeName(item)}</span> },
    { key: "descendants", header: "包含后代", renderCell: item => item.descendants ? "是" : "否" },
  ];
  return <div className="people-workspace people-live-members">
    <aside className="panel people-navigation" aria-label="选择人员部门">
      <h2>人员部门</h2>
      <DepartmentPicker selection={unit} onSelect={choose} {...{ session, reportAccessFailure, epoch }}/>
    </aside>
    <section className="panel people-detail" aria-label="部门默认授权建议">
      <header className="people-card-heading"><div><h2>{unit ? unit.name : "部门默认授权建议"}</h2>
        <p className="people-muted">这些是人工授权建议，不会自动授予现有成员或新成员。</p></div>
        {unit && canEdit && <button type="button" className="people-primary" disabled={!allRoles.data || !actionCatalog.data || !page.data}
          onClick={() => setOpen(true)}>编辑默认建议</button>}
      </header>
      {message && <p role="status" className="people-muted">{message}</p>}
      <ReadNotice state={allRoles}/>
      <ReadNotice state={actionCatalog}/>
      {!unit ? <p className="people-muted">选择部门查看建议。</p> :
        <DataTable name="部门默认授权建议" rows={page.items.map(row => ({ ...row, id: defaultsKey(row) }))}
          columns={columns} loading={page.loading} error={page.error} onRetry={page.retry} empty="此部门没有默认建议。"/>}
      <RBACPager name="默认建议" state={page}/>
      {open && !draft.data && <div><ReadNotice state={draft}/>
        <button type="button" className="people-ghost" onClick={() => setOpen(false)}>取消编辑</button></div>}
    </section>
    {open && canEdit && unit && draft.data && <DefaultsEditor {...{ unit, roles, session, reportAccessFailure }} initial={draft.data}
      onClose={() => setOpen(false)} onSaved={saved} onConflict={reset}/>}
  </div>;
}
