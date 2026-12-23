import React, { useCallback, useState } from "react";
import { ArrowLeft, Copy, LockKeyhole, Plus, Shield } from "lucide-react";
import { rbacOptions, rbacRole } from "./people-rbac-client.mjs";
import { hasRBAC, RBACDialog, RBACPager, ReadNotice, useRBACPage, useRBACRead } from "./PeopleRBACShared.jsx";

const readActions = signal => rbacOptions("actions", signal);
const resourceLabels = {
  account: "账号安全", agent: "Jarvis Agent", config: "配置部署", device: "设备",
  enrollment: "注册审批", file: "资产文件", global: "全局管理", governance: "Jarvis 治理",
  release: "软件与 Agent 升级", ota: "系统与固件升级（OTA）", remote_desktop: "远程协助", setup: "快捷装机",
  terminal_file: "终端文件", terminal_policy: "终端策略", reports: "运维报告", operation: "Step 5 作业复核",
};
const effectLabels = { dispatch: "可触发设备操作", emergency_stop: "紧急止损", mixed: "含设备操作" };
const stages = { "ota.apply": "应用", "ota.reboot": "重启", "ota.recover": "恢复" };

function PermissionMatrix({ catalog, selected, change }) {
  const groups = Map.groupBy(catalog, item => item.action.startsWith("operation.") ? "operation" : item.resource_kind);
  return <div className="people-role-permissions" aria-label="角色权限矩阵">
    {[...groups].map(([resource, actions]) => <section className="people-role-module" key={resource}>
      <h3>{resourceLabels[resource] ?? resource}</h3>
      {resource === "ota" && <p className="people-muted">同一阶段的发起和审批须分属独立岗位，同一个人不能审批自己的申请。</p>}
      {actions.map(item => {
        const checked = selected.includes(item.action);
        const conflict = !checked && item.sod_stage && actions.some(other => other.sod_stage === item.sod_stage &&
          other.sod_position !== item.sod_position && selected.includes(other.action));
        const notes = [item.reserved ? "保留/暂未开放 · Step 5" : !item.custom_assignable && "不可委派",
          item.requires_global && "仅全局绑定", item.sod_stage && `${stages[item.sod_stage]}${item.sod_position === "approve" ? "审批" : "发起"}`,
          effectLabels[item.side_effect_kind], conflict && "与已选岗位冲突"].filter(Boolean);
        return <label className="people-role-check" key={item.action}>
          <input type="checkbox" aria-label={item.action} data-reserved={item.reserved || undefined} checked={checked}
            disabled={!change || item.reserved || !item.custom_assignable || conflict} onChange={e => change(item.action, e.target.checked)}/>
          <span>{item.action}</span>{notes.length > 0 && <small className="people-role-guard">{notes.join(" · ")}</small>}
        </label>;
      })}
    </section>)}
  </div>;
}

function RoleEditor({ mode, role, catalog, session, reportAccessFailure, onClose, onSaved, onConflict }) {
  const [name, setName] = useState(mode === "copy" ? role.name.slice(0, 122) + "（副本）" : role?.name ?? "");
  const [description, setDescription] = useState(role?.description ?? "");
  const [selected, setSelected] = useState(() => (role?.actions ?? []).filter(name =>
    catalog.some(action => action.action === name && action.custom_assignable && !action.reserved)));
  function change(action, checked) {
    setSelected(current => checked ? [...current, action] : current.filter(item => item !== action));
  }
  const title = mode === "copy" ? "复制角色" : mode === "edit" ? "编辑角色" : "新建角色";
  return <RBACDialog title={title} subtitle="只允许保存调用者可委派的动作。角色本身没有设备范围。"
    kind={mode === "edit" ? "roleUpdate" : "roleCreate"}
    fields={{ id: role?.id, revision: role?.revision, name, description, actions: selected }} ready={Boolean(name.trim()) && selected.length <= 128}
    {...{ session, reportAccessFailure, onClose, onSaved, onConflict }}>
    <label>角色名称<input autoComplete="off" required maxLength={128} value={name} onChange={e => setName(e.target.value)}/></label>
    <label>职责说明<input autoComplete="off" maxLength={160} value={description} onChange={e => setDescription(e.target.value)}/></label>
    <PermissionMatrix {...{ catalog, selected, change }}/>
  </RBACDialog>;
}

export function PeopleRBACRoles({ session, reportAccessFailure }) {
  const [selected, setSelected] = useState("");
  const [focused, setFocused] = useState(false);
  const [intent, setIntent] = useState("");
  const [message, setMessage] = useState("");
  const canManage = hasRBAC(session, "role.manage");
  const canRead = canManage || session.identity.rbac_role_catalog_read === true;
  const roles = useRBACPage("roles", session, reportAccessFailure, {}, canRead);
  const catalog = useRBACRead(canRead ? readActions : null, session, reportAccessFailure);
  const id = selected || roles.items[0]?.id;
  const read = useCallback(signal => rbacRole(id, signal), [id]);
  const detail = useRBACRead(canRead && id ? read : null, session, reportAccessFailure);
  const role = detail.data;
  if (!canRead) return <p className="people-muted">当前会话无角色读取权限。</p>;
  function choose(next) {
    setSelected(next);
    setFocused(true);
    setMessage("");
  }
  const close = () => setIntent("");
  const reload = () => { roles.retry(); detail.retry(); catalog.retry(); };
  function saved(receipt) {
    setSelected(intent === "delete" ? "" : receipt.subject_ref);
    close();
    reload();
    setMessage(intent === "delete" ? "已退役自定义角色。" : "角色已保存。");
  }
  const props = { session, reportAccessFailure, onClose: close, onSaved: saved, onConflict: reload };
  const roleItems = (items, protectedRole) => items.map(item => <button key={item.id} type="button" className="people-role-item"
    aria-pressed={item.id === id} onClick={() => choose(item.id)}>
    <span>{protectedRole ? <LockKeyhole size={14} aria-hidden="true"/> : <Shield size={14} aria-hidden="true"/>}
      {item.name}{protectedRole && <small>superadmin</small>}</span><small aria-hidden="true">{item.actions.length}</small>
  </button>);
  return <div className="people-roles" data-role-detail={focused ? "visible" : undefined}>
    <section className="panel people-role-nav" aria-label="角色列表">
      <header className="people-role-toolbar">
        <h2>角色列表</h2>
        {canManage && <button type="button" className="people-role-button people-role-primary" disabled={!catalog.data}
          onClick={() => setIntent("create")}><Plus size={15} aria-hidden="true"/>新建角色</button>}
      </header>
      <ReadNotice state={roles}/>
      {roles.items.some(item => item.builtin_key) && <><h3 className="people-role-group-title">系统内置 · 受保护</h3>
        {roleItems(roles.items.filter(item => item.builtin_key), true)}</>}
      {roles.items.some(item => !item.builtin_key) && <><h3 className="people-role-group-title">可编辑模板与自定义角色</h3>
        {roleItems(roles.items.filter(item => !item.builtin_key), false)}</>}
      <RBACPager name="角色" state={roles}/>
    </section>
    <section className="panel people-role-detail" aria-label="角色详情">
      <button type="button" className="people-role-button people-role-back" onClick={() => setFocused(false)}>
        <ArrowLeft size={15} aria-hidden="true"/>返回角色列表
      </button>
      <ReadNotice state={catalog}/><ReadNotice state={detail}/>
      {message && <p role="status" className="people-muted">{message}</p>}
      {role && <><header className="people-role-toolbar">
        <div className="people-role-identity"><h2>{role.name} {role.builtin_key && <LockKeyhole size={14} aria-hidden="true"/>}</h2>
          <p>{role.builtin_key ? "系统内置 · 受保护（superadmin）" : "可编辑角色"} · {role.binding_count} 条绑定</p>
          {role.description && <p>{role.description}</p>}
        </div>
        {canManage && <div className="people-member-actions">
          <button type="button" className="people-role-button" disabled={!catalog.data}
            onClick={() => setIntent("copy")}><Copy size={14} aria-hidden="true"/>复制角色</button>
          {!role.builtin_key && <>
            <button type="button" className="people-role-button" disabled={!catalog.data} onClick={() => setIntent("edit")}>编辑角色</button>
            <button type="button" className="people-role-button"
              onClick={() => setIntent("delete")}>退役角色</button>
          </>}
        </div>}
      </header>
      {catalog.data && <PermissionMatrix catalog={catalog.data} selected={role.actions}/>}
      </>}
    </section>
    {canManage && (intent === "create" || role && (intent === "copy" || intent === "edit")) && catalog.data && <RoleEditor mode={intent}
      role={intent === "create" ? null : role} catalog={catalog.data} {...props}/>}
    {canManage && intent === "delete" && role && <RBACDialog title="退役自定义角色" subtitle={role.name} kind="roleDelete"
      fields={role} submitLabel="确认退役" {...props}>
      <p>将停用该角色及其默认建议。{role.active_member_count} 位可用成员目前绑定此角色，退役后这些绑定立即失效。</p>
    </RBACDialog>}
  </div>;
}
