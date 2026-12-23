import { hasGlobalAction } from "../shell/capabilities.mjs";
import React from "react";
import { consoleTabs } from "../shell/navigation.mjs";
import { DistributionBandwidth } from "./DistributionBandwidth.jsx";
import { DistributionMonitor } from "./DistributionMonitor.jsx";
import { DistributionPolicies } from "./DistributionPolicies.jsx";
import { canSeeDistribution } from "./distribution-data.mjs";
import "./distribution.css";

function DistributionHeader({ tab, session, demo, action }) {
  return <>
    <header className="organization-page-heading dp-page-heading">
      <div>
        <h1 id="distribution-title">分发与 P2P</h1>
        <p>监控就近分发、采样带宽与设备组织策略。</p>
      </div>
      <div className="dp-page-tools">
        <span className="dp-page-tag">{demo ? "原型合成数据" : "Phase 1 · 分发与 P2P"}</span>
        {action}
      </div>
    </header>
    <nav className="organization-tabs" aria-label="分发与 P2P页签">
      {consoleTabs("p2p", session).map(item => <a key={item.tab} href={item.href}
        aria-current={item.tab === tab ? "page" : undefined}>{item.label}</a>)}
    </nav>
  </>;
}

export function Distribution({ tab = "monitor", params = {}, session, changeURL, reportAccessFailure, preview }) {
  if (session.modules?.profileOnly || !canSeeDistribution(tab, session.identity)) {
    return <section className="dp-panel"><h1>访问受限</h1></section>;
  }
  const demo = hasGlobalAction(session.identity, "catalog.read") ? preview : null;
  const header = action => <DistributionHeader {...{ tab, session, demo, action }}/>;
  return <section className="organization-workspace-page dp-page" aria-labelledby="distribution-title" key={session.version}>
    {tab === "policy" ? <DistributionPolicies {...{ session, reportAccessFailure }} renderHeader={header}/> : <>
      {header()}
      {tab === "bandwidth" ? <DistributionBandwidth {...{ session, reportAccessFailure }} preview={demo?.bandwidth}/> :
        <DistributionMonitor {...{ params, session, changeURL, reportAccessFailure }} preview={demo?.monitor}/>}
    </>}
  </section>;
}
