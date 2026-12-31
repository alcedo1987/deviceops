import React, { useEffect, useId, useRef, useState } from "react";
import { Activity, Bell, ChevronDown, ChevronRight, Cpu, FolderOpen, GitBranch, LayoutGrid, ListChecks,
  Lock, LogOut, Menu, Monitor, PanelLeftClose, PanelLeftOpen, Radio, ShieldCheck, User, UserCircle, Users, Workflow } from "lucide-react";
import { CommandMenu } from "./CommandMenu.jsx";
import { AssistantBuddy } from "./AssistantBuddy.jsx";
import { PasswordDialog } from "../pages/PasswordDialog.jsx";
import { ProfileSignOutDialog } from "../pages/ProfileSecurity.jsx";
import { BrandMark } from "../shared/BrandMark.jsx";
import { Overlay, OverlayHost } from "../shared/OverlayHost.jsx";
import { consoleHref } from "./route.mjs";

const sectionIcons = {
  overview: LayoutGrid, devices: Monitor, release: ListChecks, files: FolderOpen, enrollment: ShieldCheck,
  alerts: Bell, agent: Workflow, "agent-stats": Activity, "ai-settings": Cpu, events: GitBranch, shadow: Radio, recovery: Activity, canary: Activity,
  signing: ShieldCheck, organization: GitBranch, people: Users, p2p: Radio, "terminal-policy": ShieldCheck,
  profile: UserCircle,
};

function Avatar({ identity, profileDisplayName }) {
  return <span className="ops-avatar" aria-hidden="true">{Array.from(profileDisplayName || identity.username).slice(0, 2).join("") || "我"}</span>;
}

function Sidebar({ groups, active, identity, profileDisplayName, homeHref, preferences, update,
  dismissedSystemView, dismissSystemView, drawer = false }) {
  const collapsed = preferences.collapsed && !drawer;
  const CollapseIcon = collapsed ? PanelLeftOpen : PanelLeftClose;
  const toggleLabel = collapsed ? "展开侧栏" : "收起侧栏";
  const profile = consoleHref("profile");
  return <>
    <div className="ops-brand">
      <a href={homeHref} aria-label="DeviceOps Jarvis · 首页">
        <span className="ops-brand-mark"><BrandMark size={18}/></span>
        <strong className="ops-sidebar-text">DeviceOps Jarvis</strong>
      </a>
      {!drawer && !collapsed && <button type="button" title={toggleLabel} aria-label={toggleLabel}
        className="ops-side-toggle" onClick={() => update({ collapsed: true })}><CollapseIcon size={17}/></button>}
    </div>
    <nav className="ops-nav" aria-label="控制台主导航">
      {groups.filter(group => group.items.some(item => item.view !== "profile")).map(group => {
        const preference = group.id + "Expanded";
        const system = group.id === "system";
        const autoExpanded = system && dismissedSystemView !== active && group.items.some(item => item.view === active);
        const visible = (preferences[preference] ?? group.defaultExpanded) || autoExpanded;
        const sectionID = (drawer ? "mobile-" : "desktop-") + "nav-" + group.id;
        return <section key={group.id} className="ops-nav-group">
          {group.label && <button type="button" className="ops-group-toggle" aria-label={group.label}
            title={group.label} aria-expanded={visible} aria-controls={sectionID} onClick={() => {
              if (system) dismissSystemView(active);
              update({ [preference]: !visible });
            }}>
            <span className="ops-sidebar-text">{group.label}</span>
            {visible ? <ChevronDown size={14} aria-hidden="true"/> : <ChevronRight size={14} aria-hidden="true"/>}
          </button>}
          <ul id={sectionID} hidden={!visible}>
            {group.items.filter(item => item.view !== "profile").map(item => {
              const Icon = sectionIcons[item.view] || Workflow;
              return <li key={item.view}><a href={item.href} title={item.label} aria-label={item.label}
                aria-current={item.view === active ? "page" : undefined}>
                <Icon size={17} aria-hidden="true"/><span className="ops-sidebar-text">{item.label}</span>
              </a></li>;
            })}
          </ul>
        </section>;
      })}
    </nav>
    <div className="ops-side-footer">
      {collapsed && <button type="button" title={toggleLabel} aria-label={toggleLabel} className="ops-side-toggle"
        onClick={() => update({ collapsed: false })}><CollapseIcon size={17}/></button>}
      <a href={profile} title="我的" aria-label="我的" aria-current={active === "profile" ? "page" : undefined}>
        <Avatar {...{ identity, profileDisplayName }}/><span className="ops-sidebar-text"><strong>我的</strong><small>{identity.username}</small></span>
        <ChevronRight className="ops-side-profile-chevron" size={16} aria-hidden="true"/>
      </a>
    </div>
  </>;
}

export function ConsoleFrame({ groups, identity, route, label, tabs, preferences, updatePreferences, homeHref,
  commandItems, onNavigate, deviceSearch, onRequestLogout, onConfirmLogout, signOutOpen, children, passwordPreview,
  passwordOpen, passwordAvailable, onOpenPassword, onCloseProfileDialog, onPasswordRehearsed, onPasswordChanged,
  onAccountExpired, profileDisplayName, buddy }) {
  const [drawer, setDrawer] = useState(false);
  const [command, setCommand] = useState(false);
  const [profileMenu, setProfileMenu] = useState(false);
  const [dismissedSystemView, dismissSystemView] = useState(null);
  const account = useRef(null);
  const accountTrigger = useRef(null);
  const menuID = useId();
  const profile = consoleHref("profile");

  useEffect(() => {
    function shortcut(event) {
      if (event.key.toLowerCase() !== "k" || !event.metaKey && !event.ctrlKey || event.altKey || event.shiftKey) return;
      if (!command && (drawer || document.querySelector("dialog[open]"))) return;
      event.preventDefault();
      setProfileMenu(false);
      setCommand(open => !open);
    }
    addEventListener("keydown", shortcut);
    return () => removeEventListener("keydown", shortcut);
  }, [command, drawer]);

  useEffect(() => {
    const media = matchMedia("(max-width: 700px)");
    const closeDesktopDrawer = event => { if (!event.matches) setDrawer(false); };
    media.addEventListener("change", closeDesktopDrawer);
    return () => media.removeEventListener("change", closeDesktopDrawer);
  }, []);

  useEffect(() => {
    if (!profileMenu) return;
    function closeOutside(event) {
      if (!account.current?.contains(event.target)) setProfileMenu(false);
    }
    document.addEventListener("pointerdown", closeOutside);
    return () => document.removeEventListener("pointerdown", closeOutside);
  }, [profileMenu]);

  function navigate(href) {
    setProfileMenu(false);
    onCloseProfileDialog();
    setDrawer(false);
    setCommand(false);
    onNavigate(href);
  }

  function follow(event) {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const anchor = event.target.closest?.("a[href]");
    if (!anchor || anchor.hasAttribute("download") || anchor.target && anchor.target !== "_self") return;
    if (!onNavigate(anchor.href)) return;
    event.preventDefault();
    setDrawer(false);
    setCommand(false);
    setProfileMenu(false);
    onCloseProfileDialog();
  }

  const sidebar = { groups, identity, profileDisplayName, active: route.view, homeHref, preferences,
    update: updatePreferences, dismissedSystemView, dismissSystemView };
  return <OverlayHost>
    <div className={"ops-shell" + (preferences.collapsed ? " ops-shell-collapsed" : "")} onClick={follow}>
      <aside className="ops-sidebar"><Sidebar {...sidebar}/></aside>
      <div className="ops-shell-frame">
        <header className="ops-shell-top">
          <button className="ops-icon-button ops-drawer-trigger" aria-label="打开导航" type="button" aria-expanded={drawer}
            onClick={() => setDrawer(true)}><Menu size={21} aria-hidden="true"/></button>
          <nav aria-label="面包屑" className="ops-breadcrumb">
            <a href={homeHref}>工作台</a><ChevronRight size={14} aria-hidden="true"/>
            <strong>{label}</strong>
          </nav>
          <div className="ops-top-actions">
            <button type="button" className="ops-command-trigger" onClick={() => setCommand(true)} aria-label="打开命令面板" aria-keyshortcuts="Meta+K Control+K">
              <svg width={15} height={15} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.7}
                strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <circle cx={10.5} cy={10.5} r={6.5}/><path d="m16 16 5 5"/>
              </svg>
              <span>搜索页面、设备和事件</span><kbd>⌘ K</kbd>
            </button>
            <div ref={account} className="ops-account" onKeyDown={event => {
              if (event.key !== "Escape" || !profileMenu) return;
              setProfileMenu(false);
              accountTrigger.current?.focus();
            }}>
              <button ref={accountTrigger} type="button" className="ops-account-trigger" title="账号菜单" aria-label="账号菜单"
                aria-expanded={profileMenu} aria-controls={profileMenu ? menuID : undefined}
                onClick={() => setProfileMenu(open => !open)}>
                <Avatar {...{ identity, profileDisplayName }}/>
              </button>
              {profileMenu && <div id={menuID} className="ops-account-popover">
                <a href={profile}><User size={15} aria-hidden="true"/>我的主页</a>
                <button type="button" onClick={() => {
                  accountTrigger.current?.focus();
                  setProfileMenu(false);
                  onOpenPassword();
                }}><Lock size={15} aria-hidden="true"/>修改口令</button>
                <button type="button" aria-haspopup="dialog" onClick={() => {
                  accountTrigger.current?.focus();
                  setProfileMenu(false);
                  onRequestLogout();
                }}><LogOut size={15} aria-hidden="true"/>退出会话</button>
              </div>}
            </div>
          </div>
        </header>
        <main id="console-content" className="ops-shell-content" data-compact-tables={preferences.compactTables || undefined}>
          {tabs.length > 1 && !["devices", "release", "files", "enrollment", "alerts", "organization", "people", "terminal-policy", "p2p", "profile"].includes(route.view) && <nav className="ops-tabs" aria-label={label + "页签"}>
            {tabs.map(tab => <a key={tab.href} href={tab.href} aria-current={tab.tab === route.tab ? "page" : undefined}>{tab.label}</a>)}
          </nav>}
          {children}
        </main>
      </div>
      <Overlay open={drawer} onClose={() => setDrawer(false)} title="控制台导航" kind="drawer" className="ops-drawer">
        <Sidebar {...sidebar} drawer/>
      </Overlay>
      {passwordOpen && <PasswordDialog preview={passwordPreview === true} enabled={passwordAvailable}
        onClose={onCloseProfileDialog} onRehearsed={onPasswordRehearsed} onChanged={onPasswordChanged} onExpired={onAccountExpired}/>}
      {signOutOpen && <ProfileSignOutDialog onClose={onCloseProfileDialog} onConfirm={onConfirmLogout}/>}
      <CommandMenu key={String(command)} open={command} onClose={() => setCommand(false)} items={commandItems}
        onNavigate={navigate} deviceSearch={deviceSearch}/>
      {buddy?.visible && <AssistantBuddy {...buddy} route={route} replyBubbles={preferences.replyBubbles}/>}
    </div>
  </OverlayHost>;
}
