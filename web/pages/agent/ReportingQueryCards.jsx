import React from "react";
import { healthFreshness, reportingDataset, reportingField } from "./reporting-query-card.mjs";

const numbers = new Intl.NumberFormat("zh-CN", { maximumFractionDigits: 2 });
const times = new Intl.DateTimeFormat("zh-CN", { dateStyle: "short", timeStyle: "medium" });
const operatorLabels = { eq: "", contains: "含 ", gte: "自 ", lt: "早于 " };

function displayValue(field, value) {
  if (value == null) return "—";
  const descriptor = field === "observed_at" ? {kind: "time"} : reportingField(field);
  if (descriptor.kind === "time") return <time dateTime={value}>{times.format(new Date(value))}</time>;
  if (descriptor.kind === "boolean") return value === true || value === "true" ? "是" : "否";
  if (typeof value === "number") return numbers.format(value) + (descriptor.unit ? " " + descriptor.unit : "");
  return value;
}

function ReportHeader({ result }) {
  return <>
    <header className="agent-query-head"><h3>{reportingDataset(result.dataset_id).title}</h3></header>
    <p className="agent-query-time">查询时间 {displayValue("observed_at", result.observed_at)}</p>
    {result.filters.length > 0 && <ul className="agent-query-filters" aria-label="生效筛选条件">
      {result.filters.map(({field, op, value}) =>
        <li key={field + ":" + op}>{reportingField(field).label} · {operatorLabels[op]}{displayValue(field, value)}</li>
      )}
    </ul>}
  </>;
}

function ReportTotals({ totals }) {
  return <p className="agent-query-total">
    {Object.entries(totals).map(([field, value]) =>
      <span key={field}>{reportingField(field).label} <b>{displayValue(field, value)}</b></span>
    )}
  </p>;
}

function ReportTable({ result }) {
  if (!result.rows.length) return null;
  return <div className="agent-query-overflow">
    <table>
      <thead><tr>{result.columns.map(({field, label}) => <th scope="col" key={field}>{label}</th>)}</tr></thead>
      <tbody>{result.rows.map((row, index) => <tr key={index}>
        {result.columns.map(({field}) => <td key={field}>{displayValue(field, row[field])}</td>)}
      </tr>)}</tbody>
    </table>
    {result.has_more && <p>当前显示 {numbers.format(result.rows.length)} 条。</p>}
  </div>;
}

function DeliveryOutcomesCard({ result, action }) {
  return <>
    <ReportTotals totals={result.totals}/>
    {action === "list" && result.rows.length === 0 && <p>当前范围内没有匹配的发布结果。</p>}
    <ReportTable result={result}/>
  </>;
}

function DeviceHealthCard({ result }) {
  if (!result.rows.length) return <p>当前范围内没有匹配的设备。</p>;
  if (result.totals.device_count > 1) return <>
    <p>找到 {numbers.format(result.totals.device_count)} 台同名设备。请用设备 ID 重新查询。</p>
    <ReportTable result={result}/>
  </>;
  return <>
    <p>{healthFreshness(result)}</p>
    <dl className="agent-reporting-facts">
      {result.columns.map(({field, label}) => <div key={field}>
        <dt>{label}</dt><dd>{displayValue(field, result.rows[0][field])}</dd>
      </div>)}
    </dl>
  </>;
}

function FaultEventsCard({ result, action }) {
  return <>
    <p>包含各严重度的故障事件。原生告警页仅显示高和严重级别。</p>
    {!result.filters.some(filter => filter.field === "occurred_at") && <p className="agent-query-time">时间范围 最近 24 小时</p>}
    <ReportTotals totals={result.totals}/>
    {action === "list" && result.rows.length === 0 && <p>当前范围内没有匹配的故障事件。</p>}
    <ReportTable result={result}/>
  </>;
}

const cards = {
  "delivery.device_outcomes": DeliveryOutcomesCard,
  "telemetry.device_health": DeviceHealthCard,
  "telemetry.fault_events": FaultEventsCard,
};

export function ReportingQueryCard({ turn }) {
  const result = turn.result_payload;
  const Card = cards[result.dataset_id];
  return <article className="agent-query-card" aria-label={reportingDataset(result.dataset_id).title}>
    <ReportHeader result={result}/>
    <Card result={result} action={turn.normalized_query.action}/>
  </article>;
}
