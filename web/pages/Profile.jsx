import React, { useState } from "react";
import { Check, Pencil, X } from "lucide-react";
import { AtomicText } from "../shared/AtomicText.jsx";
import { Overlay } from "../shared/OverlayHost.jsx";
import { RoundSelect } from "../shared/RoundSelect.jsx";
import { hasAction } from "../shell/capabilities.mjs";
import { hasConsoleScope } from "../shell/route.mjs";
import { ProfileSecurity } from "./ProfileSecurity.jsx";
import "./profile.css";

function AccountEditDialog({ profile, onClose, onSave }) {
  const [name, setName] = useState(profile?.name ?? "");
  const [email, setEmail] = useState(profile?.email ?? "");
  const [phone, setPhone] = useState(profile?.phone ?? "");
  function save(event) {
    event.preventDefault();
    if (profile && name.trim()) onSave({ name: name.trim(), email: email.trim(), phone: phone.trim() });
  }
  return <Overlay open title="编辑个人资料"
    subtitle={profile ? "资料保存后会更新本次预览的显示信息。" : "个人资料编辑将随 Phase 2 开放。"}
    onClose={onClose} className="profile-edit-dialog">
    <form onSubmit={save} className="profile-edit-form">
      <fieldset disabled={!profile}>
        <label>姓名<input type="text" value={name} maxLength={30} required onChange={event => setName(event.target.value)}/></label>
        <label>邮箱<input type="email" value={email} maxLength={90} onChange={event => setEmail(event.target.value)}/></label>
        <label>电话<input type="tel" value={phone} maxLength={24} placeholder="填写演示电话" onChange={event => setPhone(event.target.value)}/></label>
      </fieldset>
      <footer className="profile-edit-footer">
        <button type="button" className="ops-quiet-button" onClick={onClose}>取消</button>
        <button type="submit" className="profile-primary" disabled={!profile || !name.trim()}>保存资料</button>
      </footer>
    </form>
  </Overlay>;
}

function ProfileIdentity({ identity, preview, onSave, showBubble }) {
  const [editing, setEditing] = useState(false);
  const [saved, setSaved] = useState(false);
  const displayName = preview?.name || identity.username;
  return <section className="profile-card" id="profile-identity" tabIndex={-1} aria-labelledby="profile-identity-title">
    <div className="profile-card-heading"><h2 id="profile-identity-title">个人资料</h2>
      <button type="button" className="ops-quiet-button" onClick={() => setEditing(true)}>
        <Pencil size={15} aria-hidden="true"/>编辑资料
      </button>
    </div>
    <div className="profile-identity-callout">
      <span className="profile-avatar" aria-hidden="true">{Array.from(displayName).slice(0, 2).join("")}</span>
      <div><strong>{preview ? displayName : <AtomicText value={identity.username} copyable={false}/>}</strong>
        {preview && <AtomicText value={identity.username} copyable={false}/>}
      </div>
    </div>
    <dl className="profile-person-fields">
      <div><dt>所属组织</dt><dd>{preview?.organization || "所属人员组织未配置"}</dd></div>
      <div><dt>邮箱</dt><dd>{preview?.email || "未设置"}</dd></div>
      <div><dt>电话</dt><dd>{preview?.phone || "未设置"}</dd></div>
    </dl>
    {editing && <AccountEditDialog profile={preview} onClose={() => setEditing(false)} onSave={patch => {
      onSave(patch);
      setEditing(false);
      setSaved(true);
    }}/>}
    {saved && showBubble && <div className="profile-reply" role="status">
      <Check size={15} aria-hidden="true"/>演示资料已更新
      <button type="button" onClick={() => setSaved(false)} aria-label="关闭资料更新提示"><X size={14}/></button>
    </div>}
  </section>;
}

function ProfilePermissions({ identity, hasScope }) {
  const actions = identity.actions.filter(action => !action.startsWith("account."));
  return <section className="profile-card" id="profile-permissions" tabIndex={-1} aria-labelledby="profile-permission-title">
    <h2 id="profile-permission-title">我的权限与管辖范围</h2>
    {hasScope ? <ul className="profile-capability-list">{actions.map(action => {
      const scope = identity.scopes[action];
      return <li key={action}>
        <code>{action}</code>
        <div className="profile-permission-tags">{scope.global ? <span className="profile-role">全局</span> :
          scope.nodes.map(node => <span className="profile-role" key={node.project_id + ":" + node.node_id}>
            {node.project_id} · {node.node_id.slice(0, 12)}{node.descendants ? "（含下级）" : ""}
          </span>)}</div>
      </li>;
    })}</ul> : <p>当前账号可使用本人账号安全功能。</p>}
  </section>;
}

function PreferenceSwitch({ label, description, checked, onChange, disabled }) {
  return <label className="profile-switch">
    <span><strong>{label}</strong><small>{description}</small></span>
    <input type="checkbox" role="switch" aria-label={label} checked={checked} disabled={disabled}
      onChange={event => onChange?.(event.target.checked)}/>
  </label>;
}

function ProfilePreferences({ groups, preferences, updatePreferences, buddyAvailable }) {
  const destinations = groups.flatMap(group => group.items).filter(item => !item.phase2);
  const home = destinations.some(item => item.view === preferences.homeView) ? preferences.homeView : destinations[0]?.view;
  return <section className="profile-card profile-preferences" id="profile-preferences" tabIndex={-1}
    aria-labelledby="profile-preferences-title">
    <h2 id="profile-preferences-title">工作台个人偏好</h2>
    {home && <label className="profile-home-field">默认首页
      <RoundSelect label="默认首页" value={home} onChange={homeView => updatePreferences({ homeView })}
        options={destinations.map(item => ({ value: item.view, label: item.label }))}/>
    </label>}
    <PreferenceSwitch label="侧栏默认收起" description="宽屏使用图标窄栏。" checked={preferences.collapsed}
      onChange={collapsed => updatePreferences({ collapsed })}/>
    <PreferenceSwitch label="紧凑表格" description="减少表格行间距。" checked={preferences.compactTables}
      onChange={compactTables => updatePreferences({ compactTables })}/>
    <PreferenceSwitch label="智能伙伴回复气泡" description="在右下角显示智能伙伴的导航回执。"
      checked={buddyAvailable && preferences.replyBubbles} disabled={!buddyAvailable} onChange={replyBubbles => updatePreferences({ replyBubbles })}/>
    {groups.some(group => group.id === "system") && <PreferenceSwitch label="默认展开组织与系统"
      description="展开侧栏中的组织与系统导航。" checked={preferences.systemExpanded}
      onChange={systemExpanded => updatePreferences({ systemExpanded })}/>}
  </section>;
}

export function Profile({ session, groups, preferences, updatePreferences, onOpenPassword, onRequestLogout,
  onAccountExpired, passwordRehearsed, preview, onSavePreview }) {
  const { identity, modules } = session;
  const hasScope = !modules.profileOnly && hasConsoleScope(identity);
  return <section className="profile-page" aria-labelledby="profile-heading">
    <header className="profile-heading">
      <div><h1 id="profile-heading">我的</h1><p>管理个人资料、账号安全和工作台偏好。</p></div>
      <div className="profile-heading-tags">

        <span className="phase2-tag">{modules.accountSecurity && !preview ? "Phase 2 · 个人资料" : "Phase 2 · 资料与会话管理"}</span>
        {preview && <span className="profile-role">原型合成数据</span>}
      </div>
    </header>
    {!hasScope && <p className="ops-profile-warning" role="status">当前账号暂未分配组织范围</p>}
    <div className="profile-grid">
      <ProfileIdentity {...{ identity, preview }} onSave={onSavePreview} showBubble={preferences.replyBubbles}/>
      <ProfilePermissions {...{ identity, hasScope }}/>
      <ProfileSecurity {...{ onOpenPassword, onRequestLogout, passwordRehearsed, onAccountExpired }}
        role={identity.role} preview={Boolean(preview)} enabled={modules.accountSecurity} generation={session.version}
        passwordChanged={session.passwordChangedFor === identity.user_id}/>
      <ProfilePreferences {...{ groups, preferences, updatePreferences }} buddyAvailable={modules.agentChat && hasAction(identity, "agent.tool.read")}/>
    </div>
  </section>;
}
