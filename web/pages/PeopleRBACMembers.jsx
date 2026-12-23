import React, { useCallback, useEffect, useRef, useState } from "react";
import { Plus } from "lucide-react";
import { DataTable } from "../shared/DataTable.jsx";
import { Overlay } from "../shared/OverlayHost.jsx";
import { request } from "../management-client.mjs";
import { previewRBACAssignment, rbacEffectiveAccess, rbacOptions } from "./people-rbac-client.mjs";
import { DepartmentPicker, DeviceScopePicker, hasRBAC, RBACDialog, RBACPager, ReadNotice, useRBACPage, useRBACRead } from "./PeopleRBACShared.jsx";

const readRoles = signal => rbacOptions("roles", signal);

function DepartmentEditor({ unit, initialParent, session, reportAccessFailure, onClose, onSaved, onConflict }) {
  const [name, setName] = useState(unit?.name ?? "");
  const [choice, setChoice] = useState(undefined);
  const fields = { id: unit?.id, revision: unit?.revision, name, parent_id: choice === undefined ?
    unit?.parent_id || initialParent?.id || "" : choice?.id || "" };
  return <RBACDialog title={unit ? "编辑部门" : "新建部门"} subtitle="人员部门与设备组织独立。移动部门不会授予设备权限。"
    kind={unit ? "orgUpdate" : "orgCreate"} fields={fields} ready={Boolean(name.trim())}
    {...{ session, reportAccessFailure, onClose, onSaved, onConflict }}>
    <label>部门名称<input autoComplete="off" required maxLength={128} value={name} onChange={e => setName(e.target.value)}/></label>
    <section aria-label="上级部门">
      <h3>上级部门</h3>
      {choice === undefined && <p className="people-muted">{unit ? "保留当前上级，可在下方选择调整。" : initialParent?.name ?? "根部门"}</p>}
      <DepartmentPicker selection={choice === undefined ? initialParent : choice} onSelect={setChoice} omitId={unit?.id}
        rootLabel="作为根部门" {...{ session, reportAccessFailure }}/>
    </section>
  </RBACDialog>;
}

function MemberDepartmentEditor({ member, session, reportAccessFailure, onClose, onSaved, onConflict }) {
  const [choice, setChoice] = useState(undefined);
  return <RBACDialog title="调整所属部门" subtitle={member.username} kind={choice ? "memberAssign" : "memberClear"}
    fields={{ id: member.user_id, org_unit_id: choice?.id, expected_org_unit_id: member.org_unit_id }}
    ready={choice !== undefined && (choice?.id || "") !== (member.org_unit_id || "")}
    {...{ session, reportAccessFailure, onClose, onSaved, onConflict }}>
    <p className="people-muted">部门调整不会继承默认建议或更改已有设备授予。</p>
    <DepartmentPicker selection={choice} onSelect={setChoice} rootLabel="移出部门"
      {...{ session, reportAccessFailure }}/>
  </RBACDialog>;
}

const bindingScope = binding => binding.selector === "global" ? "全局" :
  [binding.project_id, binding.node_id].join(" / ") + (binding.descendants ? "（含后代）" : "");
const bindingKey = binding => JSON.stringify([binding.role_id, binding.selector, binding.project_id, binding.node_id, binding.descendants]);
const readActions = signal => rbacOptions("actions", signal);

function BindingPicker({ roles, catalog, value, onChange, session, reportAccessFailure }) {
  const role = roles.find(item => item.id === value.role_id);
  const requiresGlobal = Boolean(role?.actions.some(action => catalog.some(item => item.action === action && item.requires_global)));
  const scopeType = requiresGlobal ? "global" : value.selector;
  return <>
    <label>自定义角色<select value={value.role_id} onChange={e => {
      const next = roles.find(item => item.id === e.target.value);
      const global = next?.actions.some(action => catalog.some(item => item.action === action && item.requires_global));
      onChange({ ...value, role_id: e.target.value, selector: global ? "global" : value.selector });
    }}>
      <option value="">请选择</option>
      {roles.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
    </select></label>
    <label>授权范围<select value={scopeType} onChange={e => onChange({ ...value, selector: e.target.value })}>
      <option value="device_node" disabled={requiresGlobal}>设备组织节点</option>
      <option value="global">全局</option>
    </select></label>
    {requiresGlobal && <p className="people-muted">角色包含仅限全局的动作，此绑定须使用全局范围。</p>}
    {scopeType === "global" ? <p className="people-muted">全局绑定覆盖该角色各动作可访问的全部设备。</p> : <>
      <DeviceScopePicker value={value.scope} onChange={scope => onChange({ ...value, scope })} {...{ session, reportAccessFailure }}/>
      {value.scope && <p className="people-muted">选中设备组织：{value.scope.name}</p>}
      <label className="people-rbac-checkbox"><input type="checkbox" checked={value.descendants}
        onChange={e => onChange({ ...value, descendants: e.target.checked })}/>包含后代设备组织</label>
    </>}
  </>;
}

const newBinding = { role_id: "", selector: "device_node", scope: null, descendants: false };
const selectedBinding = ({ role_id, selector, scope, descendants }) => ({
  role_id, selector, project_id: selector === "global" ? "" : scope?.project_id,
  node_id: selector === "global" ? "" : scope?.id, descendants: selector !== "global" && descendants,
});
const readyBinding = value => Boolean(value.role_id && (value.selector === "global" || value.scope));

function BindingAdd({ member, roles, catalog, session, reportAccessFailure, onClose, onSaved, onConflict }) {
  const [value, setValue] = useState(newBinding);
  const [confirmed, setConfirmed] = useState(false);
  return <RBACDialog title="添加设备权限授予" subtitle={member.username}
    kind="bindingCreate" fields={{ user_id: member.user_id, ...selectedBinding(value) }}
    ready={readyBinding(value) && confirmed} submitLabel="确认授予"
    {...{ session, reportAccessFailure, onClose, onSaved, onConflict }}>
    <BindingPicker {...{ roles, catalog, value, session, reportAccessFailure }} onChange={next => {
      setValue(next);
      setConfirmed(false);
    }}/>
    <label className="people-rbac-checkbox"><input type="checkbox" checked={confirmed} onChange={e => setConfirmed(e.target.checked)}/>
      确认将所选角色和范围授予 {member.username}</label>
  </RBACDialog>;
}

function AssignmentEditor({ initial, member, roles, catalog, session, reportAccessFailure, onClose, onSaved, onConflict }) {
  const [draft, setDraft] = useState(initial);
  const [value, setValue] = useState(newBinding);
  const [pending, setPending] = useState(null);
  const names = new Map(roles.map(role => [role.id, role.name]));
  const fields = { id: member.user_id, revision: member.revision, bindings: draft };
  const read = useCallback(signal => previewRBACAssignment(pending, session.identity.authz_version, signal),
    [pending, session.identity.authz_version]);
  const onAccessFailure = useCallback(status => { if (status === 401) reportAccessFailure?.(status); }, [reportAccessFailure]);
  const preview = useRBACRead(pending ? read : null, session, onAccessFailure);
  function edit(next) {
    setDraft(next);
    setPending(null);
  }
  const newValue = selectedBinding(value);
  const canAdd = readyBinding(value) && draft.length < 64 && !draft.some(item => bindingKey(item) === bindingKey(newValue));
  const describe = binding => [names.get(binding.role_id) ?? binding.role_id, bindingScope(binding)].join(" · ");
  return <RBACDialog title="调整全部绑定" subtitle={member.username} kind="bindingReplace"
    fields={{ ...fields, input_sha256: preview.data?.input_sha256 }}
    ready={preview.data?.affected_member_count === 1} submitLabel="确认变更" {...{ session, reportAccessFailure, onClose, onSaved, onConflict }}>
    <p className="people-muted">保存将一次替换全部显式角色绑定。</p>
    {draft.length ? <ul className="people-rbac-draft">{draft.map(binding => <li key={bindingKey(binding)}>
      <span className="people-rbac-reference">{describe(binding)}</span>
      <button type="button" className="people-ghost" onClick={() => edit(draft.filter(item => item !== binding))}>移除绑定</button>
    </li>)}</ul> : <p className="people-muted">保存空列表会撤回全部业务角色。</p>}
    <BindingPicker {...{ roles, catalog, value, session, reportAccessFailure }} onChange={setValue}/>
    <button type="button" className="people-ghost" disabled={!canAdd} onClick={() => {
      edit([...draft, newValue]);
      setValue(newBinding);
    }}>加入候选绑定</button>
    <button type="button" className="people-role-button" onClick={() => setPending({ ...fields })}>预览变更</button>
    {preview.error?.code === "RBAC_CONFLICT" ? <p role="alert" className="shared-notice shared-notice--error">
      {preview.error.message} <button type="button" className="people-ghost" onClick={() => { onClose(); onConflict(); }}>重新读取</button>
    </p> : <ReadNotice state={preview}/>}
    {preview.data && <section aria-label="授权变更预览">
      <h3>授权变更预览</h3>
      <p>影响 {preview.data.affected_member_count} 位成员 · 新增 {preview.data.added.length} 条 · 撤回 {preview.data.removed.length} 条</p>
      {preview.data.added.length > 0 && <ul aria-label="新增绑定">{preview.data.added.map(binding =>
        <li key={bindingKey(binding)} className="people-rbac-reference">{describe(binding)}</li>)}</ul>}
      {preview.data.removed.length > 0 && <ul aria-label="撤回绑定">{preview.data.removed.map(binding =>
        <li key={bindingKey(binding)} className="people-rbac-reference">{describe(binding)}</li>)}</ul>}
    </section>}
  </RBACDialog>;
}

function MemberBindings({ member, session, reportAccessFailure, onClose, onChanged }) {
  const [action, setAction] = useState(null);
  const canRemove = !member.protected && member.user_id !== session.identity.user_id &&
    hasRBAC(session, "membership.manage") && hasRBAC(session, "role.manage");
  const canGrant = canRemove && !member.disabled;
  const canReadRoles = hasRBAC(session, "role.manage") || session.identity.rbac_role_catalog_read === true;
  const list = useRBACPage("bindings", session, reportAccessFailure, { id: member.user_id });
  const options = useRBACRead(canReadRoles ? readRoles : null, session, reportAccessFailure);
  const catalog = useRBACRead(canGrant ? readActions : null, session, reportAccessFailure);
  const readEffective = useCallback(signal => rbacEffectiveAccess(member.user_id, signal), [member.user_id]);
  const effective = useRBACRead(readEffective, session, reportAccessFailure);
  const readBindings = useCallback(signal => rbacOptions("bindings", signal, member.user_id), [member.user_id]);
  const draft = useRBACRead(action === "replace" ? readBindings : null, session, reportAccessFailure);
  const roles = options.data ?? [];
  const custom = roles.filter(role => !role.builtin_key && role.actions.length > 0);
  const roleName = new Map(roles.map(role => [role.id, role.name]));
  function done() {
    setAction(null);
    list.retry();
    effective.retry();
    onChanged();
    onClose();
  }
  const columns = [
    { key: "role", header: "角色", renderCell: binding => roleName.get(binding.role_id) ?? binding.role_id },
    { key: "scope", header: "设备组织范围", renderCell: binding =>
      <span className="people-rbac-reference" title={bindingScope(binding)}>{bindingScope(binding)}</span> },
    ...(canRemove ? [{ key: "action", header: "操作", renderCell: binding =>
      <button type="button" className="people-ghost" onClick={() => setAction({ binding })}>撤销授予</button> }] : []),
  ];
  return <Overlay open title="角色与设备范围" subtitle={member.username} onClose={onClose} className="people-role-dialog people-rbac-dialog">
    {member.protected && <p className="people-muted">超级管理员的全局绑定受系统保护。</p>}
    <ReadNotice state={options}/><ReadNotice state={catalog}/>
    <DataTable name="成员设备授予" rows={list.items} columns={columns} loading={list.loading}
      error={list.error} onRetry={list.retry} empty="暂无成员设备授予。"/>
    <RBACPager name="成员设备授予" state={list}/>
    {canGrant && catalog.data && options.data && <div className="people-member-actions">
      {custom.length > 0 && <button type="button" className="people-primary" onClick={() => setAction("add")}>添加设备权限授予</button>}
      <button type="button" className="people-ghost" onClick={() => setAction("replace")}>调整全部绑定</button>
    </div>}
    <details className="people-rbac-audit"><summary>有效动作与授权来源</summary>
      <ReadNotice state={effective}/>
      {effective.data?.actions.length ? <ul className="people-rbac-draft">{effective.data.actions.map(entry =>
        <li key={entry.action}><strong>{entry.action}</strong><span className="people-rbac-reference">
          {entry.bindings.map(binding => (roleName.get(binding.role_id) ?? binding.role_id) + " · " + bindingScope(binding)).join("；")}
        </span></li>)}</ul> : effective.data && <p className="people-muted">当前没有生效的业务动作。</p>}
    </details>
    {action === "add" && canGrant && catalog.data && options.data && <BindingAdd roles={custom} catalog={catalog.data} {...{ member, session, reportAccessFailure }}
      onClose={() => setAction(null)} onSaved={done} onConflict={onChanged}/>}
    {action === "replace" && canGrant && catalog.data && options.data && (draft.data && effective.data ?
      <AssignmentEditor initial={draft.data} member={{ ...member, revision: effective.data.revision }} roles={custom} catalog={catalog.data}
        {...{ session, reportAccessFailure }} onClose={() => setAction(null)} onSaved={done} onConflict={onChanged}/> : <ReadNotice state={draft}/>)}
    {action?.binding && canRemove && <RBACDialog title="撤销成员设备授予" subtitle={member.username}
      kind="bindingDelete" fields={{ user_id: member.user_id, id: action.binding.id }} submitLabel="确认撤销"
      {...{ session, reportAccessFailure }} onClose={() => setAction(null)} onSaved={done} onConflict={onChanged}>
      <p>将撤销所选角色与设备组织范围的这一条组合授权。</p>
    </RBACDialog>}
  </Overlay>;
}

export function PeopleAudit({ session, reportAccessFailure, epoch, standalone = false }) {
  const [open, setOpen] = useState(false);
  const permitted = hasRBAC(session, "rbac.audit.read");
  const page = useRBACPage("audit", session, reportAccessFailure, { epoch }, permitted && (open || standalone));
  if (!permitted) return null;
  const columns = [
    { key: "time", header: "时间", renderCell: row => <time dateTime={row.occurred_at}>
      {new Date(row.occurred_at).toLocaleString("zh-CN", { hour12: false })}</time> },
    { key: "action", header: "动作", renderCell: row => row.operation },
    { key: "actor", header: "操作人引用", renderCell: row => <span className="people-rbac-reference">{row.actor_user_id}</span> },
    { key: "subject", header: "对象引用", renderCell: row => <span className="people-rbac-reference">{row.subject_ref}</span> },
    { key: "details", header: "变更明细", renderCell: row => <details>
      <summary>查看差异</summary>
      <p>权限版本 {row.policy_version} · 审计 #{row.id}</p>
      <dl><dt>变更前</dt><dd><pre className="people-rbac-reference">{JSON.stringify(row.before_state, null, 2)}</pre></dd>
        <dt>变更后</dt><dd><pre className="people-rbac-reference">{JSON.stringify(row.after_state, null, 2)}</pre></dd></dl>
    </details> },
  ];
  const content = <><DataTable name="权限变更审计" rows={page.items} columns={columns} loading={page.loading}
    error={page.error} onRetry={page.retry} empty="暂无权限变更记录。"/><RBACPager name="审计" state={page}/></>;
  if (standalone) return <section className="panel people-detail"><h2>权限变更审计</h2>{content}</section>;
  return <details className="people-rbac-audit" onToggle={e => setOpen(e.currentTarget.open)}>
    <summary>权限变更审计</summary>
    {open && content}
  </details>;
}

export function PeopleEmergencyControl({ session, reportAccessFailure }) {
  const [open, setOpen] = useState(false);
  const enabled = session.identity.emergency_read_only === true;
  const canToggle = session.identity.rbac_emergency_control === true;
  if (!enabled && !canToggle) return null;
  const title = enabled ? "解除紧急只读" : "开启紧急只读";
  const detail = enabled ? "解除后，各项操作仍按最新角色与设备范围核验。" : "开启后，全局暂停业务写入、授权变更及新设备操作。";
  return <section className="shared-notice" aria-label="紧急只读">
    <span role="status">紧急只读{enabled ? "已开启" : "已关闭"}</span>
    {canToggle && <button className="people-ghost" type="button" onClick={() => setOpen(true)}>{title}</button>}
    {open && canToggle && <RBACDialog {...{ title, session, reportAccessFailure }} kind="emergencyReadOnly"
      fields={{ enabled: !enabled }} onClose={() => setOpen(false)} onSaved={() => setOpen(false)}
      submitLabel={enabled ? "确认解除" : "确认开启"}>
      <p>{detail}</p>
    </RBACDialog>}
  </section>;
}

function CreateMember({ session, reportAccessFailure, onClose, onSaved }) {
  const running = useRef(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  useEffect(() => () => running.current?.abort(), []);
  async function submit(event) {
    event.preventDefault();
    if (running.current || session.scopeSignal?.aborted) return;
    const form = new FormData(event.currentTarget);
    const username = String(form.get("username") ?? "").trim();
    const password = String(form.get("password") ?? "");
    if (!username || /[\p{Cc}\p{Cs}]/u.test(username) || new TextEncoder().encode(password).length > 72) {
      setNotice("请核对账号和初始口令。口令最多 72 字节。");
      return;
    }
    const controller = new AbortController();
    running.current = controller;
    const signal = session.scopeSignal ? AbortSignal.any([controller.signal, session.scopeSignal]) : controller.signal;
    setBusy(true);
    setNotice("");
    try {
      const { status, result } = await request("/api/v1/ops/catalog/users", signal, { username, password });
      if (status !== 201 || result.created !== true || result.username !== username) throw new Error("创建结果无法核对。");
      if (!signal.aborted) onSaved();
    } catch (error) {
      if (signal.aborted) return;
      if (error.status === 401) reportAccessFailure?.(401);
      setNotice(error.status === 409 ? "无法创建该账号，请确认账号尚未使用。" : "创建账号失败，请核对后重试。");
    } finally {
      running.current = null;
      if (!signal.aborted) setBusy(false);
    }
  }
  const close = () => { if (!running.current) onClose(); };
  return <Overlay open title="创建用户" subtitle="新账号可登录和管理本人安全设置。业务权限需另行绑定。"
    preventOutside={busy} onClose={close} className="people-role-dialog people-rbac-dialog">
    <form onSubmit={submit} className="people-role-form">
      <label>账号<input name="username" required maxLength={45} autoComplete="off"/></label>
      <label>初始口令<input name="password" required type="password" maxLength={72} autoComplete="new-password"/></label>
      {notice && <p role="alert" className="shared-notice shared-notice--error">{notice}</p>}
      <footer className="people-role-dialog-footer">
        <button type="button" className="people-role-button" onClick={close} disabled={busy}>取消</button>
        <button type="submit" className="people-role-button people-role-primary" disabled={busy}>确认创建</button>
      </footer>
    </form>
  </Overlay>;
}

export function PeopleRBACMembers({ session, reportAccessFailure }) {
  const [unit, setUnit] = useState(null);
  const [term, setTerm] = useState("");
  const [query, setQuery] = useState("");
  const [epoch, setEpoch] = useState(0);
  const [dialog, setDialog] = useState(null);
  const [message, setMessage] = useState("");
  const canRead = hasRBAC(session, "org.read");
  const canReadBindings = hasRBAC(session, "membership.read");
  const canManage = hasRBAC(session, "membership.manage");
  // Selecting a new node is an explicit navigation. A prior page or search
  // cannot be reused as an apparent result for the new department.
  const select = useCallback(next => {
    setUnit(next);
    setTerm("");
    setQuery("");
    setMessage("");
  }, []);
  const members = useRBACPage("members", session, reportAccessFailure, { id: unit?.id, q: query, epoch }, canRead);
  if (!canRead) return <p className="people-muted">当前会话无人员部门读取权限。</p>;
  const reload = () => setEpoch(value => value + 1);
  const resetDepartment = () => { select(null); reload(); };
  const close = () => setDialog(null);
  function onSaved() {
    setMessage("人员组织已更新。");
    reload();
    close();
  }
  function departmentSaved() {
    setUnit(null);
    onSaved();
  }
  const props = { session, reportAccessFailure, onClose: close, onConflict: reload };
  const columns = [
    { key: "username", header: "成员", renderCell: member => <strong>{member.username}</strong> },
    { key: "department", header: "所属部门", renderCell: member => member.org_name || "未分配" },
    { key: "status", header: "账号状态", renderCell: member => member.protected ? "可用 · 超管受保护" : member.disabled ? "已停用" : "可用" },
    ...(canManage || canReadBindings ? [{ key: "actions", header: "操作", renderCell: member => <div className="people-member-actions">
      {canManage && <button type="button" className="people-ghost" onClick={() => setDialog({ type: "assign", member })}>调整部门</button>}
      {canReadBindings && <button type="button" className="people-ghost" onClick={() => setDialog({ type: "bindings", member })}>角色与范围</button>}
      {canManage && !member.protected && member.user_id !== session.identity.user_id && <button type="button" className="people-ghost"
        onClick={() => setDialog({ type: "status", member })}>{member.disabled ? "启用账号" : "停用账号"}</button>}
    </div> }] : []),
  ];
  return <div className="people-workspace people-live-members">
    <aside className="panel people-navigation" aria-label="人员组织">
      <header className="people-card-heading">
        <h2>人员组织</h2>
        {canManage && <button type="button" className="people-ghost" onClick={() => setDialog({ type: "create" })}>
          <Plus size={15} aria-hidden="true"/>新建部门</button>}
      </header>
      <DepartmentPicker selection={unit} onSelect={select} rootLabel="全部成员" {...{ session, reportAccessFailure, epoch }}/>
    </aside>
    <section className="panel people-detail" aria-label="成员管理">
      <header className="people-card-heading">
        <div><h2>{unit?.name ?? "全部成员"}</h2>{members.data && <p className="people-muted">{members.total} 位成员</p>}</div>
        <div className="people-member-actions">
          {unit && canManage && <button type="button" className="people-ghost" onClick={() => setDialog({ type: "edit" })}>编辑部门</button>}
          {unit && canManage && <button type="button" className="people-ghost" onClick={() => setDialog({ type: "delete" })}>退役部门</button>}
          {canManage && <button type="button" className="people-primary" onClick={() => setDialog({ type: "new-member" })}>创建用户</button>}
        </div>
      </header>
      <form className="people-rbac-search" onSubmit={event => { event.preventDefault(); setQuery(term.trim()); }}>
        <label className="people-search"><span className="people-visually-hidden">搜索人员账号</span>
          <input type="search" value={term} maxLength={128} placeholder="搜索人员账号" onChange={e => setTerm(e.target.value)}/>
        </label>
        <button type="submit" className="people-ghost">搜索</button>
        {(term || query) && <button type="button" className="people-ghost" onClick={() => { setTerm(""); setQuery(""); }}>清除搜索</button>}
      </form>
      {message && <p role="status" className="people-muted">{message}</p>}
      <DataTable name="人员成员" idKey="user_id" rows={members.items} columns={columns} loading={members.loading}
        error={members.error} onRetry={members.retry} empty="当前范围没有匹配成员。"/>
      <RBACPager name="人员成员" state={members}/>
      <PeopleAudit {...{ session, reportAccessFailure, epoch }}/>
    </section>
    {canManage && dialog?.type === "new-member" && <CreateMember {...props} onSaved={onSaved}/>}
    {canManage && dialog?.type === "create" && <DepartmentEditor initialParent={unit} {...props} onSaved={departmentSaved} onConflict={resetDepartment}/>}
    {canManage && dialog?.type === "edit" && unit && <DepartmentEditor unit={unit} {...props} onSaved={departmentSaved} onConflict={resetDepartment}/>}
    {canManage && dialog?.type === "delete" && unit && <RBACDialog title="退役部门" subtitle={unit.name}
      kind="orgDelete" fields={unit} {...props} onSaved={departmentSaved} onConflict={resetDepartment} submitLabel="确认退役">
      <p>部门有活跃子部门或成员时无法退役。退役不会删除设备权限记录。</p>
    </RBACDialog>}
    {canManage && dialog?.type === "assign" && <MemberDepartmentEditor member={dialog.member} {...props} onSaved={onSaved}/>}
    {canManage && dialog?.type === "status" && <RBACDialog title={dialog.member.disabled ? "启用账号" : "停用账号"}
      subtitle={dialog.member.username} kind="memberStatus" fields={{ id: dialog.member.user_id, revision: dialog.member.revision,
        disabled: !dialog.member.disabled }} {...props} onSaved={onSaved} submitLabel={dialog.member.disabled ? "确认启用" : "确认停用"}>
      <p>{dialog.member.disabled ? "此账号可重新登录，业务访问按现有显式绑定计算。" : "此账号的现有会话将立即失效。"}</p>
    </RBACDialog>}
    {canReadBindings && dialog?.type === "bindings" && <MemberBindings member={dialog.member} {...props} onChanged={reload}/>}
  </div>;
}
