import React, { useLayoutEffect, useRef, useState } from "react";
import { ArrowRight, Bot, X } from "lucide-react";
import { buddyNavigation, buddyOrganizationLabel, buddyRemoteIntent } from "../../shell/buddy-query.mjs";
import { devicePlatformLabel } from "../../shared/organization-client.mjs";
import { ReportingQueryCard } from "./ReportingQueryCards.jsx";
import { reportingDataset } from "./reporting-query-card.mjs";
import { DeviceCandidatePicker } from "./DeviceCandidatePicker.jsx";
import { deviceGroupHref, deviceGroupRows, deviceQueryConditions, deviceQueryValue,
  deviceUnknownPlatformHref, deviceUnknownPlatformNote } from "./device-query-card.mjs";
import "./device-query-cards.css";

const integers = new Intl.NumberFormat("zh-CN");
const percentages = new Intl.NumberFormat("zh-CN", { style: "percent", maximumFractionDigits: 1 });
const observedTime = new Intl.DateTimeFormat("zh-CN", { dateStyle: "short", timeStyle: "medium" });

function QueryLink({ href, navigate, children }) {
  if (!href) return children;
  return <a href={href} onClick={event => {
    if (!navigate || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    navigate(href, { resetPage: true });
  }}>{children}</a>;
}

function DeviceQueryHeader({ turn, title, canWrite, busy, onAction }) {
  const result = turn.result_payload;
  const filters = deviceQueryConditions(result, turn.display);
  const observed = turn.observed_at ?? result.observed_at;
  return <>
    <header className="agent-query-head">
      <h3>{title}</h3>
      {canWrite && <button type="button" className="ops-quiet-button" disabled={busy}
        onClick={() => onAction(turn, { requery: true })}>重新查询</button>}
    </header>
    <p className="agent-query-time">查询时 <time dateTime={observed}>{observedTime.format(new Date(observed))}</time></p>
    {filters.length > 0 && <ul className="agent-query-filters" aria-label="生效筛选条件">
      {filters.map(({ field, title, value, origin }) => <li key={field}>
        <span>{title} · {value}</span>{origin && <small>{origin}</small>}
        {canWrite && !(turn.turn_kind === "remote_select" && field === "status") &&
          <button type="button" aria-label={`清除${title}条件`} disabled={busy}
          onClick={() => onAction(turn, { clear_field: field })}><X size={13} aria-hidden="true"/></button>}
      </li>)}
    </ul>}
  </>;
}

export function DeviceSummaryCard({ turn, canWrite, busy, onAction, navigate, canBrowseDevices, isLatestTurn }) {
  const result = turn.result_payload;
  const total = result.totals.device_count;
  const { fields, rows } = deviceGroupRows(result);
  const unknownNote = deviceUnknownPlatformNote(result);
  const unknownHref = (groupFields, row) => {
    const href = deviceUnknownPlatformHref(result, turn.normalized_query, groupFields, row);
    return href && canBrowseDevices?.(href) ? href : null;
  };
  const unknownDetails = unknownNote && unknownHref();
  return <article className="agent-query-card" aria-label="设备汇总">
    <DeviceQueryHeader {...{ turn, canWrite, busy, onAction }} title="设备汇总"/>
    <p className="agent-query-total"><strong>{integers.format(total)}</strong><span>台设备</span></p>
    {fields.length > 0 && <div className="agent-query-overflow"><table>
      <caption>{fields.join(",") === "platform" ? "按系统平台汇总" : "设备分布"}</caption>
      <thead><tr>
        {fields.map(field => <th key={field} scope="col">{field === "platform" ? "系统平台" : "状态"}</th>)}
        <th scope="col">设备数</th><th scope="col">占比</th>
      </tr></thead>
      <tbody>{rows.map(row => <tr key={fields.map(field => row[field]).join(":")}>
        {fields.map((field, index) => index === 0 ? <th key={field} scope="row">
          <QueryLink href={row.platform === "unknown" ? unknownHref(fields, row) : deviceGroupHref(result.filters, fields, row)}
            navigate={navigate}>
            {deviceQueryValue(field, row[field])}
          </QueryLink>
        </th> : <td key={field}>{deviceQueryValue(field, row[field])}</td>)}
        <td>{integers.format(row.device_count)}</td>
        <td>{total === 0 ? "—" : percentages.format(row.device_count / total)}</td>
      </tr>)}</tbody>
    </table></div>}
    {unknownNote && <p className="agent-query-platform-note">
      <span>{unknownNote}</span>
      {unknownDetails && <QueryLink href={unknownDetails} navigate={navigate}>
        查看未上报或其他设备<ArrowRight size={14} aria-hidden="true"/>
      </QueryLink>}
    </p>}
    <QueryRecommendations {...{turn, canWrite, busy, onAction, isLatestTurn}} recommendations={turn.display?.recommendations}/>
  </article>;
}

export function DeviceResultTable({ turn, canWrite, busy, onAction, navigate, isLatestTurn }) {
  const result = turn.result_payload;
  const total = result.totals.device_count;
  const columns = [["name", "设备名称"], ["device_id", "设备 ID"], ["platform", "系统平台"], ["status", "状态"], ["org_path", "组织路径"]];
  return <article className="agent-query-card" aria-label="设备明细">
    <DeviceQueryHeader {...{ turn, canWrite, busy, onAction }} title="设备明细"/>
    <p className="agent-query-range">{result.rows.length ? `第 1–${integers.format(result.rows.length)} 条` : "无匹配设备"}
      <span>共 {integers.format(total)} 台</span></p>
    {result.rows.length > 0 && <div className="agent-query-overflow"><table aria-label="设备明细结果">
      <thead><tr>{columns.map(([field, label]) => <th key={field} scope="col">{label}</th>)}</tr></thead>
      <tbody>{result.rows.map(row => <tr key={row.device_id}>
        {columns.map(([field]) => <td key={field}>{field === "org_path" ?
          row.org_path?.join(" / ") || "—" : deviceQueryValue(field, row[field]) || "—"}</td>)}
      </tr>)}</tbody>
    </table></div>}
    {result.has_more && <QueryLink href={buddyNavigation("devices", result.filters)} navigate={navigate}>
      查看全部 <ArrowRight size={14} aria-hidden="true"/>
    </QueryLink>}
    <QueryRecommendations {...{turn, canWrite, busy, onAction, isLatestTurn}} recommendations={turn.display?.recommendations}/>
  </article>;
}

function QueryRecommendations({ turn, recommendations, canWrite, busy, onAction, isLatestTurn }) {
  if (!canWrite || !onAction || !recommendations?.length) return null;
  const disabled = busy || !isLatestTurn || turn.recommendation_active !== true;
  return <ul className="agent-query-options agent-query-recommendations" aria-label="推荐下一步查询"
    aria-busy={busy || undefined}>
    {recommendations.map(({id, label}) => <li key={id}>
      <button type="button" className="ops-quiet-button" disabled={disabled}
        onClick={() => onAction(turn, {recommendation_id: id})}>{label}</button>
    </li>)}
  </ul>;
}

const feedbackChoices = [
  { value: "helpful", icon: "👍", label: "有帮助" },
  { value: "not_helpful", icon: "👎", label: "没解决" },
];

function QueryFeedback({ turn, onFeedback }) {
  const attempt = useRef(null);
  const [pending, setPending] = useState(false);
  const [saved, setSaved] = useState(null);
  const [failed, setFailed] = useState(false);
  const [hidden, setHidden] = useState(false);
  const recorded = turn.feedback_value ?? saved;

  useLayoutEffect(() => () => {
    const active = attempt.current;
    attempt.current = null;
    active?.abort();
  }, []);

  async function submit(value) {
    if (recorded || attempt.current || hidden) return;
    const controller = new AbortController();
    attempt.current = controller;
    setPending(true);
    setFailed(false);
    let retry = true;
    try {
      const result = await onFeedback(turn, value, controller.signal);
      if (attempt.current === controller) {
        retry = false;
        setSaved(result);
      }
    } catch (error) {
      if (attempt.current !== controller) return;
      if (error.status === 403 || error.status === 404) {
        retry = false;
        setHidden(true);
      } else if (error.name !== "AbortError") setFailed(true);
    } finally {
      if (attempt.current === controller) {
        if (retry) attempt.current = null;
        setPending(false);
      }
    }
  }

  if (hidden) return null;
  const status = recorded ? "已记录" : pending ? "正在提交反馈…" : failed ? "反馈提交失败，请重试。" : "";
  return <div className="agent-query-feedback">
    <div className="agent-query-feedback-actions" role="group" aria-label="说明反馈" aria-busy={pending || undefined}>
      {feedbackChoices.map(({value, icon, label}) => <button key={value} type="button" className="ops-quiet-button"
        aria-pressed={recorded === value} disabled={pending || Boolean(recorded)} onClick={() => submit(value)}>
        <span aria-hidden="true">{icon}</span>{label}
      </button>)}
    </div>
    {status && <p role="status">{status}</p>}
  </div>;
}

function QueryExplanation({ turn, canWrite, busy, onAction, explanationSourceVisible, isLatestTurn, onFeedback, feedbackSessionVersion }) {
  const {message, explanation} = turn.display;
  return <article className="agent-conversation-message agent-query-explanation" aria-label="Jarvis 结果说明">
    <header>
      <span className="agent-conversation-icon"><Bot size={15} aria-hidden="true"/></span>
      <strong>Jarvis</strong>
      <span className="agent-query-explanation-badge">基于上一轮结果说明</span>
      {explanationSourceVisible && <span className="agent-query-explanation-source">第 {integers.format(explanation.source_ordinal)} 轮</span>}
    </header>
    <p>{message}</p>
    <QueryRecommendations {...{turn, canWrite, busy, onAction, isLatestTurn}} recommendations={explanation.recommendations}/>
    {canWrite && onFeedback && turn.feedback_allowed === true && <QueryFeedback key={feedbackSessionVersion} {...{turn, onFeedback}}/>}
  </article>;
}

function QueryCardFallback({ turn }) {
  const total = turn.dataset_id === "devices.current" ? turn.result_payload?.totals.device_count : null;
  return <p className="agent-query-card" data-jarvis-a2ui-fallback role="status">
    {total == null ? turn.display?.message || "当前只可查看查询摘要。" : `共 ${integers.format(total)} 台设备`}
  </p>;
}

function QuerySurface({ component, children }) {
  return component ? <div data-jarvis-a2ui={component}>{children}</div> : children;
}

function IntentClarificationCard({turn, canWrite, busy, onAction}) {
  const {message, choices} = turn.display;
  return <section className="agent-query-card" aria-label="补充查询条件">
    <h3>补充查询条件</h3>
    <p>{message}</p>
    <ul className="agent-query-options">{choices.map(choice => <li key={choice.option_id}>
      <button type="button" className="ops-quiet-button" disabled={!canWrite || busy || turn.clarification_active !== true}
        onClick={() => onAction(turn, {option_id: choice.option_id})}>{choice.label}</button>
    </li>)}</ul>
  </section>;
}

export function AgentDataTurn({ turn, canWrite, busy, onAction, navigate, liveRemote, canBrowseDevices,
  onRemotePreflight, onBrowseRemote, reportAccessFailure, explanationSourceVisible, isLatestTurn, onFeedback, feedbackSessionVersion }) {
  if (turn.masked) return <p className="agent-query-card" role="status">当前账号权限已变更，原查询结果不可查看。</p>;
  if (turn.status === "pending") return <p className="agent-query-card" role="status">正在查询设备…</p>;
  if (turn.explanation_invalid) return null;
  if (turn.display?.explanation?.schema_version === 1) return <QueryExplanation
    {...{turn, canWrite, busy, onAction, explanationSourceVisible, isLatestTurn, onFeedback, feedbackSessionVersion}}/>;
  if (turn.surface_invalid) return <QueryCardFallback turn={turn}/>;
  if (turn.display?.clarify_kind === "intent") return <IntentClarificationCard {...{turn, canWrite, busy, onAction}}/>;
  if (turn.display?.clarify_kind === "release_task") return <section className="agent-query-card" aria-label="补充发布任务">
    <h3>补充发布任务</h3>
    <p>{turn.display.message}</p>
  </section>;
  if (turn.turn_kind === "remote_select") {
    if (!liveRemote || !canWrite || !turn.result_payload) return <p className="agent-query-card"
      data-remote-desktop-history role="status">{turn.display?.message || "已发起远控选台。"}</p>;
    const platform = buddyRemoteIntent(turn.result_payload.filters)?.platform;
    const title = platform ? `选择 ${devicePlatformLabel(platform)} 设备` : "选择设备";
    return <QuerySurface component={turn.surface_component}>
      <DeviceCandidatePicker key={turn.id} {...{turn, title, reportAccessFailure}}
        onPreflight={onRemotePreflight} onBrowse={onBrowseRemote}>
        <DeviceQueryHeader {...{turn, title, canWrite, busy, onAction}}/>
      </DeviceCandidatePicker>
    </QuerySurface>;
  }
  if (turn.display?.clarify_kind === "organization") return <QuerySurface component={turn.surface_component}><section className="agent-query-card" aria-label="选择目标组织">
    <h3>选择目标组织</h3>
    {turn.display.message && <p>{turn.display.message}</p>}
    <ul className="agent-query-options">{turn.display.options.map(option => <li key={option.project_id + ":" + option.org_node_id}>
      {canWrite ? <button type="button" className="ops-quiet-button" disabled={busy}
        onClick={() => onAction(turn, { organization: { project_id: option.project_id, org_node_id: option.org_node_id } })}>
        {buddyOrganizationLabel(option)}
      </button> : <span>{buddyOrganizationLabel(option)}</span>}
    </li>)}</ul>
  </section></QuerySurface>;
  if (turn.result_payload) {
    if (reportingDataset(turn.dataset_id)) return <QuerySurface component={turn.surface_component}>
      <ReportingQueryCard turn={turn}/>
    </QuerySurface>;
    const Card = turn.normalized_query?.action === "aggregate" ? DeviceSummaryCard : DeviceResultTable;
    return <QuerySurface component={turn.surface_component}>
      <Card {...{ turn, canWrite, busy, onAction, navigate, canBrowseDevices, isLatestTurn }}/>
    </QuerySurface>;
  }
  return <p className="agent-query-card" role="status">{turn.display?.message || "暂时无法完成设备查询，请调整条件后重试。"}</p>;
}
