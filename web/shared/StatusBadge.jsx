import React from "react";
import { statusPresentation } from "./status.mjs";
import "./shared.css";

export function StatusBadge({ domain, status, detail }) {
  const { label, tone } = statusPresentation(domain, status);
  return <span className={"shared-status shared-status--" + tone} title={detail || undefined}>
    <span className="shared-status-dot" aria-hidden="true"/>
    {label}
  </span>;
}
