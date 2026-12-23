import React, { useId, useState } from "react";
import { Folder } from "lucide-react";
import { RoundSelect } from "../shared/RoundSelect.jsx";
import { usePageEditing } from "../shell/page-editing.jsx";
import { PeopleDemoScopeChips, PeopleDemoScopePicker } from "./PeopleMemberDialogs.jsx";
import "./people-department-policy.css";
import { PeopleRBACDefaults } from "./PeopleRBACDefaults.jsx";

function departmentPath(id, departments) {
  const names = [];
  const seen = new Set();
  for (let department = departments.find(item => item.id === id);
    department && !seen.has(department.id);
    department = departments.find(item => item.id === department.parent)) {
    seen.add(department.id);
    names.unshift(department.name);
  }
  return names.join(" / ");
}

function PolicyHeading({ preview = false }) {
  return <header className="people-policy-heading">
    <h2>部门默认授权</h2>
    <span className="people-policy-phase">{preview ? "Phase 2 · 部门策略" : "Phase 2 · C-6"}</span>
  </header>;
}

function DepartmentPolicyForm({ preview, department, options, setDepartment }) {
  const { departments, deviceNodes, roles, onSaveDepartment } = preview;
  const [draft, setDraft] = useState(() => ({ roles: department.roles, scope: department.scope }));
  const [pickerOpen, setPickerOpen] = useState(false);
  const [feedback, setFeedback] = useState(null);
  const selectId = useId();
  const rolesId = useId();
  const canEdit = typeof onSaveDepartment === "function";
  const edited = draft.roles.length !== department.roles.length || draft.roles.some(role => !department.roles.includes(role)) ||
    draft.scope.length !== department.scope.length || draft.scope.some(node => !department.scope.includes(node));
  usePageEditing(canEdit, canEdit && edited);

  function update(next) {
    setDraft(current => ({ ...current, ...next }));
    setFeedback(null);
  }

  function save(event) {
    event.preventDefault();
    if (!canEdit) return;
    if (!draft.roles.length) {
      setFeedback({ error: true, text: "至少配置一个默认角色。" });
      return;
    }
    onSaveDepartment({ ...department, ...draft });
    setFeedback({ text: "已保存演示部门的默认角色与设备范围。" });
  }

  return <>
    <form className="panel people-policy-card" onSubmit={save} aria-label="部门默认授权">
      <PolicyHeading preview/>
      <div className="people-policy-field">
        <label htmlFor={selectId}>配置部门</label>
        <RoundSelect id={selectId} label="配置部门" value={department.id} onChange={setDepartment} options={options}/>
      </div>
      <section className="people-policy-block" aria-labelledby={rolesId}>
        <h3 id={rolesId}>默认角色</h3>
        {canEdit ? <div className="people-policy-role-checks">
          {roles.map(role => <label key={role.id}>
            <input type="checkbox" checked={draft.roles.includes(role.id)} onChange={event => update({
              roles: event.target.checked ? [...draft.roles, role.id] : draft.roles.filter(id => id !== role.id),
            })}/>
            {role.name}
          </label>)}
        </div> : <div className="people-policy-role-chips">
          {roles.filter(role => draft.roles.includes(role.id)).map(role =>
            <span className="people-policy-role-chip" key={role.id}>{role.name}</span>)}
          {!draft.roles.length && <span className="muted">未授权角色</span>}
        </div>}
      </section>
      <section className="people-policy-block" aria-label="默认设备树 Scope">
        <h3>默认设备树 Scope</h3>
        <div className="people-policy-scope"><PeopleDemoScopeChips ids={draft.scope} nodes={deviceNodes}/></div>
        {canEdit && <button className="people-policy-button" type="button" onClick={() => setPickerOpen(true)}>
          <Folder size={15} aria-hidden="true"/>调整设备树范围
        </button>}
      </section>
      {canEdit && <div className="people-policy-actions">
        <button className="people-policy-button people-policy-primary" type="submit">保存部门策略</button>
        {feedback && <p role={feedback.error ? "alert" : "status"} data-error={feedback.error || undefined}>{feedback.text}</p>}
      </div>}
    </form>
    {pickerOpen && <PeopleDemoScopePicker title="配置部门设备范围" subtitle={departmentPath(department.id, departments)}
      initial={draft.scope} nodes={deviceNodes} close={() => setPickerOpen(false)}
      onSave={scope => update({ scope })}/>}
  </>;
}

export function PeopleDepartmentPolicy({ preview, session, reportAccessFailure }) {
  return preview ? <PreviewDepartmentPolicy preview={preview}/> : <PeopleRBACDefaults {...{ session, reportAccessFailure }}/>;
}

function PreviewDepartmentPolicy({ preview }) {
  const [departmentId, setDepartment] = useState("sz-med");
  const departments = preview?.departments ?? [];
  const department = departments.find(item => item.id === departmentId) ?? departments[0];
  const options = departments.map(item => ({ value: item.id, label: departmentPath(item.id, departments) }));

  return <div className="people-policy-workspace">
    <p className="people-policy-notice">{department
      ? "新人加入部门时自动继承默认角色与设备范围。成员级配置可在「组织与成员」中微调。"
      : "部门和默认授权策略属于 Phase 2。当前可以在「组织与成员」中配置成员级角色和设备标签授权。"}</p>
    {department ? <DepartmentPolicyForm key={department.id} {...{ preview, department, options, setDepartment }}/>
      : <section className="panel people-policy-card" aria-label="部门默认授权">
        <PolicyHeading/>
        <p className="people-policy-empty">当前环境尚未启用部门默认授权。</p>
      </section>}
  </div>;
}
