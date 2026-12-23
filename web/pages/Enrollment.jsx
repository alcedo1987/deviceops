import React from "react";
import { consoleTabs } from "../shell/navigation.mjs";
import { EnrollmentCredentials } from "./EnrollmentCredentials.jsx";
import { EnrollmentFast } from "./EnrollmentFast.jsx";
import { EnrollmentRegister } from "./enrollment/EnrollmentRegister.jsx";
import { credentialFilterKeys, enrollmentFilters } from "./enrollment-client.mjs";
import "./enrollment-shell.css";

function EnrollmentHeader({ tab, session, children }) {
  return <>
    <header className="enrollment-shell-header">
      <div><h1 id="enrollment-shell-title">终端入网</h1><p>管理现场安全码、注册审批与自动化装机密钥。</p></div>
      {children}
    </header>
    <nav className="enrollment-shell-tabs" aria-label="终端入网页签">
      {consoleTabs("enrollment", session).map(item => <a key={item.tab} href={item.href}
        aria-current={item.tab === tab ? "page" : undefined}>{item.label}</a>)}
    </nav>
  </>;
}

export function Enrollment({ tab = "register", params = {}, session, changeURL, reportAccessFailure, previewData }) {
  const props = { params, session, changeURL, reportAccessFailure };
  const renderHeader = actions => <EnrollmentHeader {...{ tab, session }}>{actions}</EnrollmentHeader>;
  return <section className="enrollment-shell" aria-labelledby="enrollment-shell-title">
    {tab === "fast" ? <EnrollmentFast {...{ session, reportAccessFailure, renderHeader, previewData }}/> : <>
      {renderHeader()}
      {tab === "credentials" ? <EnrollmentCredentials
        key={JSON.stringify([session.version, enrollmentFilters(params, credentialFilterKeys)])} {...props}/> :
        <EnrollmentRegister key={session.version} {...props}/>}
    </>}
  </section>;
}
