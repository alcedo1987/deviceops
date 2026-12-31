import React, { useLayoutEffect, useRef, useState } from "react";
import { Activity, ArrowLeft, ChevronRight, GitBranch, Layers3, LayoutGrid, ListChecks, Monitor, Radio } from "lucide-react";
import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { BrandMark } from "./shared/BrandMark.jsx";
import { previewPath } from "./client.mjs";
import { reviewURL } from "./release-client.mjs";
import { shadowURL } from "./shadow-client.mjs";
import { multiEntryPath } from "./multi-entry-client.mjs";
import { deviceLink, taskLink } from "./management-client.mjs";
import "./console-layout.css";

const menuGroups = [
  { id: "management", label: "设备与发布", pages: [
    { id: "tasks", label: "发布任务", href: taskLink(), viewParam: "tasks", icon: ListChecks, grant: "management" },
    { id: "devices", label: "设备管理", href: deviceLink(), viewParam: "devices", icon: Monitor, grant: "management" },
  ] },
  { id: "jarvis", pages: [
    { id: "recovery", label: "恢复事件中心", href: previewPath, viewParam: "", icon: LayoutGrid, grant: "recovery" },
    { id: "shadow", label: "影子值守", href: shadowURL, viewParam: "shadow", icon: Radio, grant: "shadowOncall" },
    { id: "canary", label: "Canary 评审", href: reviewURL("canary"), viewParam: "canary", icon: Activity, grant: "releaseReview" },
    { id: "catalog", label: "签名目录", href: reviewURL("catalog"), viewParam: "catalog", icon: Layers3, grant: "releaseReview" },
    { id: "incidents", label: "多入口事件中心", href: multiEntryPath, icon: GitBranch, grant: "multiEntry" },
  ] },
];
const pages = menuGroups.flatMap(group => group.pages);

export function readConsoleRoute(url = new URL(location.href)) {
  const { pathname, search, hash } = url;
  const views = url.searchParams.getAll("view");
  const match = pages.find(page => pathname === page.href.split("?")[0] &&
    (page.viewParam === undefined || views.length <= 1 && page.viewParam === (views[0] || "")));
  const explicit = pathname === previewPath && views.length === 1 && views[0];
  const view = explicit === "recovery" ? "recovery" : explicit === "signing" ? "catalog" : match?.id ?? null;
  return { path: pathname + search, href: pathname + search + hash, search, hash, view };
}

export function allowsConsoleRoute(view, modules) {
  const item = pages.find(page => page.id === view);
  return !!item && (!item.grant || !!modules[item.grant]);
}

import { installed } from "./extensions/registry.mjs";

export function readConsoleModules() {
  const enabled = name => !!document.querySelector(`meta[name="deviceops-${name}"][content="1"]`);
  const unified = enabled("unified");
  return { reports: installed.filter(item => enabled(item.id)).map(item => item.id), profileOnly: enabled("profile-only"), accountSecurity: enabled("account-security"),
    terminalPolicy: enabled("terminal-policy"), terminalFilePull: enabled("terminal-file-pull"), terminalConfig: enabled("terminal-config"), ota: enabled("ota"), setup: enabled("setup"),
    recoveryStandalone: enabled("recovery-standalone"),
    releaseReview: enabled("release-review"), shadowOncall: enabled("shadow-oncall"),
    multiEntry: enabled("multi-entry"), management: enabled("management"),
    businessJarvis: enabled("jarvis-business"), agentChat: enabled("agent-chat"), aiSettings: enabled("ai-settings"),
    recovery: !unified || enabled("recovery"), unified, globalConsole: enabled("global"), adminConsole: enabled("admin") };
}

const shadowSections = [["#alerts", "告警队列"], ["#evidence", "告警证据"]];

function focusShadowSection(hash) {
  if (!shadowSections.some(([anchor]) => anchor === hash)) return;
  const section = document.getElementById(hash.slice(1));
  section?.focus({preventScroll: true});
  section?.scrollIntoView({block: "start"});
}

function ShadowMenu({ current, hash }) {
  const [expanded, setExpanded] = useState(current);

  return <div className="jarvis-shadow-menu">
    <div className="jarvis-shadow-row">
      <a href={shadowURL} aria-current={current ? "page" : undefined}><Radio size={17} aria-hidden="true"/><span>影子值守</span></a>
      <button type="button" className="jarvis-menu-toggle" aria-controls="jarvis-shadow-submenu" aria-expanded={expanded}
        aria-label={expanded ? "收起影子值守子菜单" : "展开影子值守子菜单"} onClick={() => setExpanded(value => !value)}>
        <ChevronRight size={17} aria-hidden="true"/>
      </button>
    </div>
    <ul className="jarvis-submenu" id="jarvis-shadow-submenu" hidden={!expanded}>
      {shadowSections.map(([anchor, label]) => <li key={anchor}><a href={shadowURL + anchor}
        aria-current={current && hash === anchor ? "location" : undefined}>{label}</a></li>)}
    </ul>
  </div>;
}

function ConsoleLogout() {
  const [failed, setFailed] = useState(false);
  const [pending, setPending] = useState(false);
  const locked = useRef(false);
  async function logout() {
    if (locked.current) return;
    locked.current = true;
    setPending(true);
    setFailed(false);
    try {
      const response = await fetch("/dashboard/logout", {
        method: "POST", mode: "same-origin", credentials: "same-origin", redirect: "error", cache: "no-store",
        headers: { Accept: "application/json" },
      });
      if (response.status === 204) {
        location.replace("/login");
        return;
      }
      setFailed(true);
    } catch {
      setFailed(true);
    }
    locked.current = false;
    setPending(false);
  }
  return <div className="management-actions">
    {failed && <span role="alert">退出会话失败，请重试。</span>}
    <Button label="退出会话" size="sm" isLoading={pending} onClick={logout}/>
  </div>;
}

export function ConsoleLayout({ active, modules, route, navigate, children }) {
  const current = pages.find(page => page.id === active);
  useLayoutEffect(() => {
    if (active === "shadow" && shadowSections.some(([anchor]) => anchor === route.hash)) focusShadowSection(route.hash);
    else if (route.mount > 0) scrollTo(0, 0);
  }, [active, route.hash, route.mount]);

  function followLink(event) {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const anchor = event.target.closest?.("a[href]");
    if (!anchor || anchor.hasAttribute("download") || (anchor.target && anchor.target !== "_self")) return;
    const url = new URL(anchor.href);
    if (url.origin !== location.origin) return;
    const next = readConsoleRoute(url);
    if (!allowsConsoleRoute(next.view, modules)) return;
    event.preventDefault();
    if (next.href === route.href && active === "shadow") focusShadowSection(next.hash);
    navigate(next);
  }

  return <div className="jarvis-console" onClick={followLink}>
    <aside className="jarvis-sidebar">
      <a className="jarvis-brand" href={modules.unified ? taskLink() : previewPath}><BrandMark size={19}/>DeviceOps Jarvis</a>
      <nav className="jarvis-menu" aria-label="Jarvis 工作台导航">
        {menuGroups.map(group => {
          const visible = group.pages.filter(page => allowsConsoleRoute(page.id, modules));
          return visible.length > 0 && <React.Fragment key={group.id}>
          {(group.label) &&
            <span className="jarvis-menu-label">{group.label}</span>}
          {visible.map(({ id, label, href, icon: Icon }) => id === "shadow" ?
          <ShadowMenu key={active === "shadow" ? "shadow-active" : "shadow-inactive"} current={id === active} hash={route.hash}/> :
          <a key={id} href={href} aria-current={id === active ? "page" : undefined}>
          <Icon size={17} aria-hidden="true"/><span>{label}</span>
          </a>)}
          </React.Fragment>;
        })}
      </nav>
      <a className="jarvis-back" href={modules.unified ? taskLink() : "/dashboard/"}><ArrowLeft size={16} aria-hidden="true"/>返回主控制台</a>
    </aside>
    <div className="jarvis-frame">
      <header className="jarvis-header">
        <nav aria-label="面包屑" className="jarvis-breadcrumb">
          <a href={modules.unified ? taskLink() : previewPath}>运维工作台</a><ChevronRight size={15} aria-hidden="true"/><strong>{current?.label}</strong>
        </nav>
        {modules.unified || current?.grant === "management" ? <ConsoleLogout/> :
          <Badge label={active === "recovery" ? "隔离实验" : "隔离实验 · 只读"} variant="purple"/>}
      </header>
      <main className="jarvis-content">{children}</main>
    </div>
  </div>;
}

export function ConsoleDialog({ labelledBy, className = "", close, children, initialFocus, modal = false }) {
  const ref = useRef(null);
  useLayoutEffect(() => {
    const dialog = ref.current;
    const opener = document.activeElement;
    if (modal) dialog.showModal();
    else dialog.show();
    if (initialFocus) dialog.querySelector(initialFocus)?.focus({ preventScroll: true });
    return () => {
      const restoreFocus = dialog.contains(document.activeElement);
      dialog.close();
      if (restoreFocus && opener?.isConnected) opener.focus({ preventScroll: true });
    };
  }, []);
  return <dialog ref={ref} className={"jarvis-dialog " + className} aria-labelledby={labelledBy}
    onKeyDown={event => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      close();
    }}
    onCancel={event => { event.preventDefault(); close(); }}>{children}</dialog>;
}

export function ConsoleNotice({ state, children, loginHref }) {
  const warning = state === "error" || state === "access";
  return <div className={"jarvis-notice" + (warning ? " jarvis-notice-warning" : "")}
    role={warning ? "alert" : "status"}>
    <p>{children}</p>
    {loginHref && <a href={loginHref}>重新登录</a>}
  </div>;
}
