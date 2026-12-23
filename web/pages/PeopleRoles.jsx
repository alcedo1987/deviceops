import React, { useEffect, useId, useRef, useState } from "react";
import { ArrowLeft, Copy, LockKeyhole, Plus, Shield } from "lucide-react";
import { Overlay } from "../shared/OverlayHost.jsx";
import { peoplePermissionModules } from "./people-roles-data.mjs";
import "./people-roles.css";
import { PeopleRBACRoles } from "./PeopleRBACRoles.jsx";

function RoleDialog({ source, roles, canEdit, onClose, onCreate }) {
  const [name, setName] = useState(source ? `${source.name.slice(0, 28)}（副本）` : "");
  const [description, setDescription] = useState(source?.description ?? "");
  const [failure, setFailure] = useState("");
  const title = source ? "复制角色" : "新建角色";
  const subtitle = source ? "复制来源角色的可委派权限。高危权限遵循全范围与职责隔离策略。" : "创建后可在权限矩阵中配置可委派的权限。";
  function submit(event) {
    event.preventDefault();
    if (!canEdit) return;
    const candidate = name.trim();
    if (!candidate || roles.some(role => role.name === candidate)) {
      setFailure("请输入未使用的角色名称。");
      return;
    }
    const permissions = peoplePermissionModules.flatMap(module => module.permissions)
      .filter(([id, , restricted]) => !restricted && source?.permissions.includes(id))
      .map(([id]) => id);
    onCreate({ id: `role-${crypto.randomUUID()}`, name: candidate, description: description.trim(), permissions });
  }
  return <Overlay open title={title} subtitle={subtitle} onClose={onClose} className="people-role-dialog">
    <form className="people-role-form" onSubmit={submit}>
      <label>角色名称<input value={name} required maxLength={32} readOnly={!canEdit} onChange={event => {
        setName(event.target.value);
        setFailure("");
      }}/></label>
      <label>职责说明<input value={description} maxLength={80} readOnly={!canEdit}
        onChange={event => setDescription(event.target.value)}/></label>
      {!canEdit && <p className="people-role-warning">自定义角色将在 Phase 2 · C-6 开放。</p>}
      {failure && <p role="alert" className="shared-notice shared-notice--error">{failure}</p>}
      <footer className="people-role-dialog-footer">
        <button className="people-role-button" type="button" onClick={onClose}>{canEdit ? "取消" : "关闭预览"}</button>
        <button className="people-role-button people-role-primary" type="submit" disabled={!canEdit}>{source ? "复制角色" : "创建角色"}</button>
      </footer>
    </form>
  </Overlay>;
}

function RolesList({ items, activeId, onSelect }) {
  return items.map(role => <button className="people-role-item" type="button" aria-pressed={activeId === role.id}
    key={role.id} onClick={() => onSelect(role.id)}>
    <span>{role.builtin ? <LockKeyhole size={14} aria-hidden="true"/> : <Shield size={14} aria-hidden="true"/>}{role.name}</span>
    <small aria-hidden="true">{role.permissions.length}</small>
  </button>);
}

export function PeopleRoles({ preview, session, reportAccessFailure }) {
  return preview ? <PreviewRoles preview={preview}/> : <PeopleRBACRoles {...{ session, reportAccessFailure }}/>;
}

function PreviewRoles({ preview }) {
  const roles = preview.roles;
  const [roleId, setRoleId] = useState(roles[0]?.id);
  const [focused, setFocused] = useState(false);
  const [dialog, setDialog] = useState(null);
  const listHeading = useRef(null);
  const detailHeading = useRef(null);
  const restoreHeading = useRef(false);
  const id = useId();
  const role = roles.find(item => item.id === roleId) ?? roles[0];
  const isEditable = Boolean(preview && !role.builtin);
  const builtIn = roles.filter(item => item.builtin);
  const custom = roles.filter(item => !item.builtin);

  useEffect(() => {
    if (!restoreHeading.current) return;
    restoreHeading.current = false;
    (focused ? detailHeading : listHeading).current?.focus({ preventScroll: true });
  }, [focused]);

  function select(id) {
    if (!focused && window.matchMedia("(max-width: 767px)").matches) restoreHeading.current = true;
    setRoleId(id);
    setFocused(true);
  }
  function back() {
    restoreHeading.current = true;
    setFocused(false);
  }
  function togglePermission(permissionID, checked) {
    const permissions = checked ? [...role.permissions, permissionID] : role.permissions.filter(item => item !== permissionID);
    preview.onUpdateRole({ ...role, permissions });
  }
  function createRole(item) {
    preview.onCreateRole(item);
    select(item.id);
    setDialog(null);
  }

  return <div className="people-roles" data-role-detail={focused ? "visible" : undefined}>
    <section className="panel people-role-nav" aria-labelledby={`${id}-list`}>
      <header className="people-role-toolbar">
        <h2 id={`${id}-list`} tabIndex={-1} ref={listHeading}>角色列表</h2>
        <button className="people-role-button people-role-primary" type="button" onClick={() => setDialog({})}>
          <Plus size={15} aria-hidden="true"/>新建角色
        </button>
      </header>
      <h3 className="people-role-group-title">系统内置 <span className="people-role-badge">Phase 1</span></h3>
      <RolesList items={builtIn} activeId={role.id} onSelect={select}/>
      <h3 className="people-role-group-title">自定义角色 <span className="people-role-badge">Phase 2</span></h3>
      {custom.length > 0 ? <RolesList items={custom} activeId={role.id} onSelect={select}/> :
        <p className="people-role-empty">自定义角色将在 Phase 2 · C-6 开放。</p>}
    </section>
    <section className="panel people-role-detail" aria-labelledby={`${id}-detail`}>
      <button className="people-role-button people-role-back" type="button" onClick={back}>
        <ArrowLeft size={15} aria-hidden="true"/>返回角色列表
      </button>
      <header className="people-role-toolbar">
        <div className="people-role-identity">
          <h2 id={`${id}-detail`} tabIndex={-1} ref={detailHeading}>{role.name}
            {role.builtin && <LockKeyhole size={14} aria-hidden="true"/>}</h2>
          {role.description && <p>{role.description}</p>}
        </div>
        <button className="people-role-button" type="button" onClick={() => setDialog({ source: role })}>
          <Copy size={14} aria-hidden="true"/>复制角色
        </button>
      </header>
      <p className="people-role-warning">签名目录与 Canary 写入执行职责隔离，仅开放给具备全设备范围的治理账号。恢复审批和派发遵循设备 Scope。</p>
      <div className="people-role-permissions" aria-label={preview ? "原型权限矩阵" : "角色权限概览"}>
        {peoplePermissionModules.map(module => <section className="people-role-module" key={module.name}>
          <h3>{module.name}</h3>
          {module.permissions.map(([permissionId, label, restricted]) => {
            const guard = restricted && "需全范围账号";
            return <label className="people-role-check" key={permissionId}>
              <input type="checkbox" aria-label={label} checked={role.permissions.includes(permissionId)}
                disabled={!isEditable || restricted} onChange={event => togglePermission(permissionId, event.target.checked)}/>
              <span>{label}</span>{guard && <small className="people-role-guard">{guard}</small>}
            </label>;
          })}
        </section>)}
      </div>
      <footer className="people-role-detail-footer">
        <span>{role.permissions.length} 项权限</span>
        <span>{role.builtin ? "内置角色已锁定" : "权限勾选即时保存至本机预览"}</span>
      </footer>
    </section>
    {dialog && <RoleDialog source={dialog.source} roles={roles} canEdit={Boolean(preview)}
      onClose={() => setDialog(null)} onCreate={createRole}/>}
  </div>;
}
