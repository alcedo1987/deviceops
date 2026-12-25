import { hasAction, hasGlobalAction } from "./capabilities.mjs";
import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { Workflow } from "lucide-react";
import { ConsoleNotice } from "../console-layout.jsx";
import { AlertsLogs } from "../pages/AlertsLogs.jsx";
import { AISettings } from "../pages/AISettings.jsx";
import { Distribution } from "../pages/Distribution.jsx";
import { Enrollment } from "../pages/Enrollment.jsx";
import { SetupFieldPreview } from "../pages/SetupFieldPreview.jsx";
import { Files } from "../pages/Files.jsx";
import { Organization } from "../pages/Organization.jsx";
import { Overview } from "../pages/Overview.jsx";
import { People, usePeoplePreview } from "../pages/People.jsx";
import { Profile } from "../pages/Profile.jsx";
import { isJarvisAgentUUID } from "../jarvis-agent-client.mjs";
import { consoleAgentAccess } from "./session-authority.mjs";
import { TerminalPolicy, useTerminalPolicyPreview } from "../pages/terminal-policy/TerminalPolicy.jsx";
import { TerminalFilePulls } from "../pages/TerminalFilePulls.jsx";
import { LiveTerminalFileRecords } from "../pages/LiveTerminalFileRecords.jsx";
import { terminalFileRecordCache, terminalFileScopeKey } from "../terminal-file-polling.mjs";
import { DeviceList } from "../pages/devices/DeviceList.jsx";
import { DeviceDetail } from "../pages/devices/DeviceDetail.jsx";
import { validIncidentID } from "../pages/jarvis/incident-data.mjs";
import { ReleasePage } from "../pages/releases/ReleasePage.jsx";
import { DevicePicker } from "../shared/DevicePicker.jsx";
import { ConsoleFrame } from "./ConsoleFrame.jsx";
import { consoleNavigation, consoleTabs, findConsoleNavigationItem } from "./navigation.mjs";
import { readConsolePreferences, writeConsolePreferences } from "./preferences.mjs";
import { PageEditingContext } from "./page-editing.jsx";
import { canAccessConsoleRoute, consoleHref, consoleNavigate, firstConsoleRoute, hasConsoleScope, parseConsoleRoute, resolveConsoleRoot } from "./route.mjs";
import { useConsoleSession } from "./SessionProvider.jsx";
import { OperationApprovalsPage } from "../operations/OperationApprovalsPage.jsx";
import { OperationPolicyPage } from "../operations/OperationPolicyPage.jsx";
import { components } from "../extensions/components.jsx";
import { reportComponents } from "../extensions/reports.jsx";
import "../pages/system-pages.css";

const { AgentConsole, AgentStatsPage, RemoteDesktopDialog, RemoteDesktopPickerDialog, Canary, Incidents, Recovery, Shadow, Signing, MultiEntryPage, ReleaseReviewPage, ShadowReviewPage } = components;
const formalViews = { events: "incidents", shadow: "shadow", recovery: "recovery", canary: "canary", signing: "catalog" };
const profileSection = {
  account: "profile-identity", permissions: "profile-permissions", preferences: "profile-preferences",
  sessions: "profile-security", security: "profile-security",
};
const routeAnchors = ["#alerts", "#evidence", "#overview-work"];
const governancePages = { events: Incidents, shadow: Shadow, recovery: Recovery, canary: Canary, signing: Signing };
const contextInDrawer = route => route.view === "canary" && route.params.id ||
  route.view === "signing" && route.params.sequence;
function statusView({ status, message, refresh, logout }) {
  if (status === "checking") return <ConsoleNotice>正在核验当前会话…</ConsoleNotice>;
  if (status === "logging-out") return <ConsoleNotice>正在退出会话…</ConsoleNotice>;
  return <>
    <ConsoleNotice state="access" loginHref={status === "expired" ?
      "/login?redirect=" + encodeURIComponent(location.pathname + location.search + location.hash) : ""}>{message}</ConsoleNotice>
    {status !== "expired" && <button className="ops-quiet-button" type="button" onClick={status === "logout-error" ? logout : refresh}>
      {status === "logout-error" ? "重试退出会话" : "重新核验权限"}
    </button>}
  </>;
}

function RoutedPage({ route, session, changeURL, reportAccessFailure, groups, preferences, updatePreferences,
  openDesktop, openRemotePicker, enrollmentPreview, peoplePreview, terminalPolicyPreview, distributionPreview, deviceDetailPreview, profileActions,
  agentPreview, buddyDraft, onSelectAgentThread, onAgentThreadLoaded, navigate }) {
  const { identity, modules, capabilities } = session;
  const { view, tab, params } = route;
  const Report = Object.hasOwn(reportComponents, view) && reportComponents[view];
  if (Report) return <Report key={session.version} signal={session.scopeSignal} endpoint={`/dashboard/extensions/` + view}
    reportAccessFailure={reportAccessFailure}/>;
  if (view === "profile") return <Profile {...{ session, groups, preferences, updatePreferences }} {...profileActions}/>;
  if (view === "agent") return <AgentConsole session={session} initialDraft={buddyDraft}
    threadID={params.id ?? null} onSelectThread={onSelectAgentThread} onThreadLoaded={onAgentThreadLoaded} navigate={navigate}
    openDesktop={openDesktop} openRemotePicker={openRemotePicker}
    preview={hasGlobalAction(identity, "agent.thread.read") ? agentPreview : undefined}/>;
  if (view === "agent-stats") return <AgentStatsPage scopeSignal={session.scopeSignal} reportAccessFailure={reportAccessFailure}/>;
  if (view === "ai-settings") return <AISettings session={session} reportAccessFailure={reportAccessFailure} onRefreshSession={session.refresh}/>;
  if (view === "release") return <ReleasePage {...{ tab, params, session, changeURL, reportAccessFailure }} onRemoteDesktop={openDesktop}/>;
  if (view === "files") {
    if (tab !== "pulls") return <Files {...{ session, params, changeURL, reportAccessFailure }}/>;
    return modules.terminalFilePull ?
      <LiveTerminalFileRecords {...{ session, params, changeURL, reportAccessFailure }}/> : <TerminalFilePulls session={session}/>;
  }
  if (view === "enrollment") return <Enrollment {...{ tab, params, session, changeURL, reportAccessFailure }} previewData={enrollmentPreview}/>;
  if (view === "operations") return tab === "policy" ? <OperationPolicyPage/> :
    <OperationApprovalsPage initialRequestId={params.id ?? ""} onRequestIdChange={(id, replace = false) =>
      changeURL(consoleHref("operations", "approvals", id ? { id } : {}), replace)}/>;
  if (view === "people") return <People {...{ tab, session, reportAccessFailure }} preview={peoplePreview}/>;
  if (view === "terminal-policy") return <TerminalPolicy {...{ tab, session, reportAccessFailure }} preview={terminalPolicyPreview}/>;
  if (view === "organization") return <Organization {...{ tab, params, session, changeURL, reportAccessFailure }}/>;
  if (view === "p2p") return <Distribution {...{ tab, params, session, changeURL, reportAccessFailure }} preview={distributionPreview}/>;
  if (view === "overview") return <Overview {...{ session, changeURL, openRemotePicker, reportAccessFailure }}/>;
  if (view === "devices") return params.device_id ?
    <DeviceDetail deviceID={params.device_id} tab={tab || "running"} session={session}
      onRemoteDesktop={openDesktop} changeURL={changeURL} reportAccessFailure={reportAccessFailure}
      preview={hasGlobalAction(identity, "device.read") ? deviceDetailPreview : undefined}/> :
    <DeviceList {...{ identity, params, changeURL, openDesktop, reportAccessFailure }} scopeGeneration={session.version}/>;
  if (view === "alerts") return <AlertsLogs key={route.path} {...{ tab, params, reportAccessFailure }} hash={route.hash}
    scopeGeneration={session.version} showProcessAction={hasAction(identity, "governance.recovery.write")}/>;
  const jarvis = formalViews[view];
  if (jarvis) {
    if (modules.businessJarvis) {
      const GovernancePage = governancePages[view];
      return <GovernancePage {...{ tab, params, session, changeURL, reportAccessFailure }} onRemoteDesktop={view === "events" ? openDesktop : undefined}
        returnLink={contextInDrawer(route) ? <JarvisContextLink {...{ route, session }}/> : null}/>;
    }
    const props = { searchParams: route.search, changeURL, reportAccessFailure };
    if (view === "events") return <MultiEntryPage {...props}/>;
    if (view === "shadow") return <ShadowReviewPage reportAccessFailure={reportAccessFailure}/>;
    return <ReleaseReviewPage {...props} view={jarvis}/>;
  }
  return <ConsoleNotice state="error">此页面不存在。</ConsoleNotice>;
}

function JarvisContextLink({ route, session }) {
  if (!session.modules.businessJarvis || !route.hash) return null;
  const [, kind, id] = /^#(incident|canary)-([a-f0-9-]+)$/.exec(route.hash) ?? [];
  if (!validIncidentID(id)) return null;
  const incident = kind === "incident" && ["devices", "canary", "shadow", "recovery"].includes(route.view);
  const canary = kind === "canary" && ["release", "signing"].includes(route.view);
  if (!incident && !canary) return null;
  const href = consoleHref(incident ? "events" : "canary", null, { id });
  if (!href || !canAccessConsoleRoute(parseConsoleRoute(href), session)) return null;
  return <nav className="jv-backlink" aria-label="当前关联来源">
    <a href={href}>{incident ? "返回关联事件" : "返回关联 Canary 评审"}</a>
  </nav>;
}

export function ConsoleApp({ enrollmentPreview, peoplePreview, terminalPolicyPreview, distributionPreview, deviceDetailPreview, profilePreview, agentPreview }) {
  const current = useConsoleSession();
  const session = terminalPolicyPreview ? { ...current, modules: { ...current.modules, terminalPolicyPreview: true } } : current;
  if (session.status !== "ready") return <main className="ops-session-screen">
    <div><Workflow size={26} aria-hidden="true"/><h1>DeviceOps Jarvis</h1></div>
    {statusView(session)}
  </main>;
  return <AuthorizedConsole key={session.version} {...{ session, enrollmentPreview, distributionPreview, deviceDetailPreview, profilePreview, agentPreview }} initialPeoplePreview={peoplePreview}
    initialTerminalPolicyPreview={terminalPolicyPreview}/>;
}

function AuthorizedConsole({ session, enrollmentPreview, initialPeoplePreview, initialTerminalPolicyPreview, distributionPreview,
  deviceDetailPreview, profilePreview, agentPreview }) {
  const peoplePreview = usePeoplePreview(initialPeoplePreview);
  const terminalPolicyPreview = useTerminalPolicyPreview(initialTerminalPolicyPreview);
  const { identity, modules, logout } = session;
  const terminalFileScope = terminalFileScopeKey(session);
  useEffect(() => () => terminalFileRecordCache.clear(terminalFileScope), [terminalFileScope]);
  const [preferences, setPreferences] = useState(() => readConsolePreferences(localStorage, identity.user_id, session));
  const [locationState, setLocationState] = useState(() => ({ route: parseConsoleRoute(), generation: 0 }));
  const [desktop, setDesktop] = useState(null);
  const [remotePicker, setRemotePicker] = useState(null);
  const [buddyNotice, setBuddyNotice] = useState(null);
  const [profileDialog, setProfileDialog] = useState(null);
  const [passwordRehearsed, setPasswordRehearsed] = useState(false);
  const [profileEdits, setProfileEdits] = useState(null);
  const [buddyDraft, setBuddyDraft] = useState(null);
  const [agentThread, setAgentThread] = useState(null);
  const editors = useRef(new Set());
  const registerEditor = useCallback(editor => {
    editors.current.add(editor);
    return () => editors.current.delete(editor);
  }, []);
  const readEditingState = () => ({ editing: editors.current.size > 0, dirty: [...editors.current].some(editor => editor.dirty) });
  const profileSample = profilePreview && Object.hasOwn(profilePreview, identity.username) ? profilePreview[identity.username] : null;
  const profile = profileSample ? { ...profileSample, ...profileEdits } : null;
  const onOpenPassword = () => setProfileDialog("password");
  const onRequestLogout = () => setProfileDialog("logout");
  const closeProfileDialog = () => setProfileDialog(null);
  const latest = useRef(locationState);
  const groups = consoleNavigation(session);
  const requestedRoute = locationState.route;
  const implicitParent = requestedRoute.kind === "route" && !new URLSearchParams(requestedRoute.search).has("tab") &&
    requestedRoute.sourceView === requestedRoute.view && Object.keys(requestedRoute.params).length === 0;
  const route = requestedRoute.kind === "root" ? resolveConsoleRoot(session, preferences.homeView) :
    implicitParent && !canAccessConsoleRoute(requestedRoute, session) ?
      firstConsoleRoute(requestedRoute.view, session) ?? requestedRoute : requestedRoute;
  const allowed = canAccessConsoleRoute(route, session);
  const profileTarget = route.view === "profile" && new URLSearchParams(route.search).has("tab") ? profileSection[route.tab] : null;
  const setupRoute = allowed && !modules.setup && hasGlobalAction(identity, "setup.read") && enrollmentPreview &&
    route.view === "enrollment" && route.tab === "fast" && /^#setup(?:\/([a-z\d-]+))?$/i.exec(route.hash);
  const label = allowed ? findConsoleNavigationItem(route.view)?.label ?? "工作台" : "工作台";
  const pageRendersTabs = modules.businessJarvis && ["shadow", "signing"].includes(route.view);
  const tabs = allowed && !pageRendersTabs ? consoleTabs(route.view, session, route.params) : [];
  const homeHref = resolveConsoleRoot(session).canonicalHref;

  useLayoutEffect(() => {
    setDesktop(null);
    setRemotePicker(null);
    setProfileDialog(null);
    setBuddyNotice(current => current?.href === route.canonicalHref ? current : null);
  }, [route.canonicalHref]);

  useEffect(() => {
    if (route.view === "agent" && buddyDraft != null) setBuddyDraft(null);
  }, [route.view, buddyDraft]);

  function openDesktop(device, { selection } = {}) {
    if (!hasAction(identity, "remote_desktop.session.manage") || !device?.id ||
        !allowed || latest.current !== locationState || desktop) return false;
    setDesktop({ device, selection, href: route.canonicalHref, returnFocus: remotePicker?.returnFocus });
    setRemotePicker(null);
    return true;
  }

  function openRemotePicker(intent = {}, { returnFocus, onPreflight, canPreflight, selection } = {}) {
    if (!hasAction(identity, "remote_desktop.session.manage") || !allowed ||
        latest.current !== locationState || remotePicker || desktop ||
        !canAccessConsoleRoute(parseConsoleRoute(consoleHref("devices")), session)) return false;
    setRemotePicker({ intent, selection, canPreflight, href: route.canonicalHref, returnFocus, onPreflight });
    return true;
  }

  function closeRemoteOverlay(setOverlay, returnFocus) {
    setOverlay(null);
    if (returnFocus) requestAnimationFrame(() => {
      if (latest.current === locationState) returnFocus();
    });
  }

  function updatePreferences(next) {
    setPreferences(current => writeConsolePreferences(localStorage, identity.user_id, { ...current, ...next }, session));
  }

  function synchronize(keepMounted = false, resetPage = false) {
    const next = parseConsoleRoute();
    const current = latest.current;
    if (next.href === current.route.href) return;
    const updated = { route: next, generation: current.generation + Number(resetPage || !keepMounted && next.path !== current.route.path) };
    latest.current = updated;
    setLocationState(updated);
  }

  useEffect(() => {
    const update = () => synchronize();
    addEventListener("popstate", update);
    addEventListener("hashchange", update);
    return () => {
      removeEventListener("popstate", update);
      removeEventListener("hashchange", update);
    };
  }, []);

  useLayoutEffect(() => {
    if (allowed && route.canonicalHref !== locationState.route.href) {
      consoleNavigate(history, route, { replace: true });
      synchronize(true);
    }
  }, [allowed, route.canonicalHref, locationState.route.href]);

  useLayoutEffect(() => {
    const anchorID = profileTarget || (routeAnchors.includes(route.hash) ? route.hash.slice(1) : null);
    const anchor = anchorID && document.getElementById(anchorID);
    if (anchor) {
      anchor.focus({ preventScroll: true });
      anchor.scrollIntoView({ block: "start" });
    } else if (locationState.generation || setupRoute || route.view === "enrollment" && route.tab === "fast") scrollTo(0, 0);
  }, [route.hash, route.view, route.tab, profileTarget, locationState.generation, Boolean(setupRoute)]);

  function navigationTarget(href) {
    const next = parseConsoleRoute(href);
    return next.kind === "route" && !next.legacyReviewRef && canAccessConsoleRoute(next, session) ? next : null;
  }

  function navigate(href, { resetPage = false, handoffDraft } = {}) {
    const next = navigationTarget(href);
    if (!next) return false;
    if (next.canonicalHref !== route.canonicalHref) {
      consoleNavigate(history, next);
      flushSync(() => {
        if (handoffDraft != null) setBuddyDraft(handoffDraft);
        synchronize(false, resetPage);
      });
    } else if (resetPage) {
      const updated = { ...latest.current, generation: latest.current.generation + 1 };
      latest.current = updated;
      setLocationState(updated);
    }
    return true;
  }

  function canLeaveFromBuddy(href) {
    if (latest.current !== locationState || !navigationTarget(href)) return false;
    return href === route.canonicalHref || !readEditingState().dirty || window.confirm("当前页面有未保存的草稿，确定离开吗？");
  }

  function navigateFromBuddy(href, resetPage) {
    return canLeaveFromBuddy(href) && navigate(href, { resetPage });
  }

  function handoffFromBuddy(input) {
    if (!canLeaveFromBuddy(agentDestination)) return false;
    return navigate(agentDestination, { handoffDraft: input });
  }

  function changeURL(href, replace = false) {
    const next = parseConsoleRoute(href);
    if (latest.current.generation !== locationState.generation || next.kind !== "route" ||
        !canAccessConsoleRoute(next, session) || next.canonicalHref === route.canonicalHref) return;
    if (next.legacyReviewRef) {
      location.assign(next.href);
      return;
    }
    consoleNavigate(history, next, { replace });
    synchronize(next.view === route.view && next.tab === route.tab);
  }

  function reportAccessFailure(status) {
    return latest.current.generation === locationState.generation && session.reportAccessFailure(status);
  }

  if (setupRoute) return <SetupFieldPreview key={route.hash} previewData={enrollmentPreview} sessionID={setupRoute[1]}
    backHref={consoleHref("enrollment", "fast")}/>;

  const commandMap = new Map();
  for (const group of groups) {
    for (const item of group.items) {
      commandMap.set(item.href, { ...item, section: group.label });
      for (const tab of consoleTabs(item.view, session, item.view === route.view ? route.params : {})) {
        if (!commandMap.has(tab.href)) commandMap.set(tab.href, { ...tab, section: item.label });
      }
    }
  }
  const deviceSearch = canAccessConsoleRoute(parseConsoleRoute(consoleHref("devices")), session) ? go =>
    <DevicePicker value={null} scopeGeneration={session.version} reportAccessFailure={reportAccessFailure}
      onChange={device => { if (device?.id) go(consoleHref("devices", null, { device_id: device.id })); }}/> : null;
  const pageKey = [locationState.generation, route.view, route.tab].join(":");
  const onAccountExpired = () => reportAccessFailure(401);
  const profileActions = { onOpenPassword, onRequestLogout, onAccountExpired, passwordRehearsed,
    preview: profile, onSavePreview: setProfileEdits };
  const agentDestination = consoleHref("agent");
  const canUseBuddy = hasAction(identity, "agent.tool.read") && Boolean(navigationTarget(agentDestination));
  const agentAccess = consoleAgentAccess(session);
  function onSelectAgentThread(id) {
    if (!agentAccess.enabled || id && !isJarvisAgentUUID(id)) return;
    setAgentThread(id);
    changeURL(id ? consoleHref("agent", null, { id }) : agentDestination);
  }
  const buddy = {
    visible: allowed && route.view !== "agent" && canUseBuddy,
    canNavigate: href => Boolean(navigationTarget(href)),
    onOpenRemotePicker: openRemotePicker,
    onNavigateReply: navigateFromBuddy,
    onHandoff: handoffFromBuddy,
    onNotice: (href, text) => setBuddyNotice({ href, text }),
    readEditingState,
    agentHref: agentAccess.enabled && isJarvisAgentUUID(agentThread) ? consoleHref("agent", null, { id: agentThread }) : agentDestination,
    session,
  };
  return <ConsoleFrame {...{ groups, identity, route, label, tabs, preferences, updatePreferences, homeHref, deviceSearch, onOpenPassword, onRequestLogout }}
    commandItems={[...commandMap.values()]} onNavigate={navigate} passwordOpen={profileDialog === "password"}
    signOutOpen={profileDialog === "logout"} onConfirmLogout={() => {
      closeProfileDialog();
      logout();
    }}
    onCloseProfileDialog={closeProfileDialog} passwordPreview={Boolean(profile)} profileDisplayName={profile?.name}
    passwordAvailable={modules.accountSecurity && hasAction(identity, "account.password.change")} onPasswordChanged={session.refreshAfterPasswordChange} {...{ onAccountExpired }}
    onPasswordRehearsed={() => setPasswordRehearsed(true)} buddy={buddy}>
    {session.message && <ConsoleNotice state="access">{session.message}</ConsoleNotice>}
    {identity.emergency_read_only && <ConsoleNotice state="access">紧急只读已启用，业务操作暂时停用。</ConsoleNotice>}
    {allowed && buddyNotice?.href === route.canonicalHref && !preferences.replyBubbles &&
      <ConsoleNotice>{buddyNotice.text}</ConsoleNotice>}
    {allowed ? <PageEditingContext.Provider value={registerEditor}>
      {!contextInDrawer(route) && <JarvisContextLink {...{ route, session }}/>}<RoutedPage key={pageKey} {...{ route, session, changeURL, reportAccessFailure,
      groups, preferences, updatePreferences, openDesktop, openRemotePicker, enrollmentPreview, peoplePreview, terminalPolicyPreview, distributionPreview,
      deviceDetailPreview, profileActions, agentPreview, buddyDraft, onSelectAgentThread, onAgentThreadLoaded: setAgentThread, navigate }}/></PageEditingContext.Provider> :
      <section className="panel phase2-page"><h1>{route.kind === "not-found" ? "页面不存在" : "访问受限"}</h1>
        <a href={homeHref}>{modules.profileOnly || !hasConsoleScope(identity) ? "返回我的" : "返回运维总览"}</a>
      </section>}
    {allowed && RemoteDesktopPickerDialog && remotePicker?.href === route.canonicalHref && <RemoteDesktopPickerDialog intent={remotePicker.intent}
      scopeGeneration={session.version} reportAccessFailure={reportAccessFailure} onPreflight={device => {
        if (remotePicker.canPreflight && !remotePicker.canPreflight()) return false;
        if (!openDesktop(device, { selection: remotePicker.selection })) return false;
        remotePicker.onPreflight?.(device);
        return true;
      }}
      onClose={() => closeRemoteOverlay(setRemotePicker, remotePicker.returnFocus)}/>}
    {allowed && RemoteDesktopDialog && desktop?.href === route.canonicalHref && <RemoteDesktopDialog device={desktop.device}
      selection={desktop.selection} canManage={hasAction(identity, "remote_desktop.session.manage")} canTakeover={hasAction(identity, "role.manage")} scopeGeneration={session.version} onClose={() => closeRemoteOverlay(setDesktop, desktop.returnFocus)}
      reportAccessFailure={reportAccessFailure}/>}
  </ConsoleFrame>;
}
