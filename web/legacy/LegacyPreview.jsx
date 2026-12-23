import React, { useEffect, useRef, useState } from "react";
import { ConsoleLayout, ConsoleNotice, allowsConsoleRoute, readConsoleRoute } from "../console-layout.jsx";
import { MultiEntryPage } from "../multi-entry.jsx";
import { ReleaseReviewPage } from "../release-review.jsx";
import { ShadowReviewPage } from "../shadow-review.jsx";
import { ManagementPage } from "../management.jsx";
import { RecoveryPage } from "./RecoveryPage.jsx";

export function LegacyPreview({ modules }) {
  const legacyModules = { ...modules, businessJarvis: false, unified: false };
  const [route, setRoute] = useState(() => ({ ...readConsoleRoute(), mount: 0 }));
  const latest = useRef(route);
  const [accessStatus, setAccessStatus] = useState(null);
  const [rejectedPath] = useState(() => document.querySelector('meta[name="deviceops-multi-entry-invalid"][content="1"]') ? route.path : null);

  function synchronize(keepMounted = false) {
    const next = readConsoleRoute();
    const current = latest.current;
    if (next.href === current.href) return;
    const updated = { ...next, mount: current.mount + (!keepMounted && next.path !== current.path ? 1 : 0) };
    latest.current = updated;
    setRoute(updated);
  }
  useEffect(() => {
    const onHistory = () => synchronize();
    addEventListener("popstate", onHistory);
    addEventListener("hashchange", onHistory);
    return () => {
      removeEventListener("popstate", onHistory);
      removeEventListener("hashchange", onHistory);
    };
  }, []);
  function changeURL(href, replace = false) {
    if (latest.current.mount !== route.mount || latest.current.href === href) return;
    if (replace) history.replaceState(null, "", href);
    else history.pushState(null, "", href);
    synchronize(true);
  }
  function reportAccessFailure(status) {
    if (latest.current.mount !== route.mount || (status !== 401 && status !== 403)) return false;
    setAccessStatus(previous => previous === 401 ? 401 : status);
    return true;
  }
  const props = { searchParams: route.search, changeURL, reportAccessFailure, unified: false };
  let page;
  if (!allowsConsoleRoute(route.view, legacyModules)) page = <ConsoleNotice state="access">当前会话无法访问此视图。</ConsoleNotice>;
  else if (route.view === "incidents") page = <MultiEntryPage {...props} invalidLink={route.path === rejectedPath}/>;
  else if (route.view === "shadow") page = <ShadowReviewPage reportAccessFailure={reportAccessFailure}/>;
  else if (route.view === "catalog" || route.view === "canary") page = <ReleaseReviewPage {...props} view={route.view}/>;
  else if (route.view === "tasks" || route.view === "devices")
    page = <ManagementPage {...props} view={route.view} globalConsole={modules.globalConsole}/>;
  else page = <RecoveryPage {...props}/>;

  return <ConsoleLayout active={route.view} modules={legacyModules} route={route}
    navigate={next => {
      if (next.href !== latest.current.href) {
        history.pushState(null, "", next.href);
        synchronize();
      }
    }}>
    {accessStatus === 401 && <ConsoleNotice state="access" loginHref={"/login?redirect=" + encodeURIComponent(route.href)}>
      请重新登录以恢复访问。
    </ConsoleNotice>}
    <React.Fragment key={route.view + ":" + route.mount}>{page}</React.Fragment>
  </ConsoleLayout>;
}
