import { hasAction } from "../shell/capabilities.mjs";
import React, { useCallback, useEffect, useRef, useState } from "react";
import { Check, ExternalLink, ListTree, Plus, Upload } from "lucide-react";
import { AtomicText } from "../shared/AtomicText.jsx";
import { DataTable } from "../shared/DataTable.jsx";
import { Overlay } from "../shared/OverlayHost.jsx";
import { Pagination } from "../shared/Pagination.jsx";
import { RoundSelect } from "../shared/RoundSelect.jsx";
import { usePageEditing } from "../shell/page-editing.jsx";
import { DEVICE_PLATFORMS } from "../shared/organization-client.mjs";
import { useDebouncedValue } from "../shared/useDebouncedValue.mjs";
import { usePagedCollection } from "../shared/usePagedCollection.mjs";
import { OrganizationSelectionDialog } from "./OrganizationSelectionDialog.jsx";
import { SetupCodePreview } from "./SetupCodePreview.jsx";
import { SetupKitUpload } from "./SetupKitUpload.jsx";
import { approveSetupSessions, loadSetupCodePage, loadSetupSessionPage, readSetupSession, revokeSetupCode,
  setupApprovalPayload, validSetupOrganization } from "./setup-client.mjs";

const stages = [
  ["pull", "拉取套件"], ["verify", "校验 SHA-256"], ["install", "安装并启动 DeviceAgent 服务"],
  ["pending", "等待运维审批"], ["complete", "首条心跳回连成功"],
];
const filtersList = [["", "全部会话"], ["active", "装机中"], ["pending", "审批与首跳"], ["failed", "装机异常"], ["complete", "已完成"]];
const platformOptions = [{ value: "", label: "全部平台" }, ...Object.entries(DEVICE_PLATFORMS)
  .filter(([value]) => ["windows", "macos", "linux", "android"].includes(value)).map(([value, label]) => ({ value, label }))];
const eventLabels = {
  redeemed: "安全码已兑换", code_redeemed: "安全码已兑换", artifact_claimed: "已领取装机套件",
  artifact_delivered: "套件传输完成", handoff_claimed: "已领取安装引导", android_paired: "Android 已配对",
  stage_reported: "安装阶段已上报", enrollment_pending: "注册已提交", approved: "运维审批已提交",
  auto_approved: "已自动批准", complete: "首条认证心跳已回连", first_heartbeat: "首条认证心跳已回连",
  failed: "装机未完成",
};
const clock = new Intl.DateTimeFormat("zh-CN", { dateStyle: "short", timeStyle: "medium" });
const emptyFilters = { stage: "", organization: null, code: "", platform: "", q: "" };
const orgLabel = node => node?.path.map(pair => pair.value).join(" / ") || node?.name;
const rowKey = row => row.install_session_id;
const isPending = row => row.stage === "pending" && !row.approved_at;
const phaseLabel = row => row.stage === "failed" ? "装机异常" :
  row.stage === "pending" && row.approved_at ? "已批准 · 等首条认证心跳" :
    row.stage === "complete" ? "已完成" : stages.find(([key]) => key === row.stage)?.[1];
const labelForDevice = row => row.device_name || row.device_id || "尚未注册";
const timeLabel = value => clock.format(new Date(value));

function Tag({ tone = "neutral", children }) {
  return <span className={"shared-status shared-status--" + tone}><span className="shared-status-dot" aria-hidden="true"/>{children}</span>;
}

function useVisiblePoll(refresh, enabled = true) {
  useEffect(() => {
    if (!enabled) return;
    let timer;
    let controller;
    function stop() { clearInterval(timer); controller?.abort(); }
    function sync() {
      stop();
      if (document.hidden) return;
      controller = new AbortController();
      timer = setInterval(() => refresh(controller.signal), 4000);
    }
    sync();
    document.addEventListener("visibilitychange", sync);
    return () => { stop(); document.removeEventListener("visibilitychange", sync); };
  }, [refresh, enabled]);
}

function CollectionTable({ collection, name, rows, columns, idKey, empty }) {
  return <DataTable {...{ name, rows, columns, idKey, empty }} loading={collection.loading}
    error={collection.error && { message: name + "暂不可用。" }} onRetry={collection.retry} showEmptyTable/>;
}

function PageControl({ collection, name, onChange }) {
  return collection.total > 0 && <Pagination listKey={name} numbered page={collection.page} pageSize={collection.pageSize}
    total={collection.total} disabled={collection.loading} onChange={page => { onChange?.(); collection.changePage(page); }}/>;
}

function Progress({ row }) {
  const phase = row.stage === "failed" ? row.last_stage : row.stage;
  const step = stages.findIndex(([key]) => key === phase) + 1;
  const tone = row.stage === "failed" ? "danger" : row.stage === "complete" ? "success" : row.stage === "pending" ? "warning" : "info";
  const label = phaseLabel(row);
  return <span className="fast-enrollment-progress">
    <span className="fast-enrollment-segments" role="progressbar" aria-label={"装机进度 " + labelForDevice(row)}
      aria-valuemin={0} aria-valuemax={5} aria-valuenow={step || undefined} aria-valuetext={step ? step + " / 5 · " + label : label}>
      {stages.map(([key, name], index) => <i key={key} title={name}
        data-tone={index + 1 === step ? tone : index + 1 < step ? "success" : undefined}/>)}</span>
    <span className="fast-enrollment-progress-caption"><code>{step || "—"}/5</code><Tag tone={tone}>{label}</Tag></span>
  </span>;
}

function LogDrawer({ id, close, reportAccessFailure }) {
  const [detail, setDetail] = useState(null);
  const [failure, setFailure] = useState(false);
  const reading = useRef(null);
  const refresh = useCallback(async signal => {
    if (reading.current || signal.aborted) return;
    const controller = new AbortController();
    reading.current = controller;
    try {
      const result = await readSetupSession(id, AbortSignal.any([signal, controller.signal, AbortSignal.timeout(5000)]));
      if (!controller.signal.aborted && !signal.aborted) { setDetail(result); setFailure(false); }
    } catch (error) {
      if (!controller.signal.aborted && !signal.aborted) {
        if ([401, 403, 404].includes(error.status)) setDetail(null);
        if (error.status === 401 || error.status === 403) reportAccessFailure?.(error.status);
        setFailure(true);
      }
    } finally { if (reading.current === controller) reading.current = null; }
  }, [id, reportAccessFailure]);
  useEffect(() => {
    const controller = new AbortController();
    void refresh(controller.signal);
    return () => { controller.abort(); reading.current?.abort(); reading.current = null; };
  }, [refresh]);
  useVisiblePoll(refresh);
  const failureEvent = detail?.events?.findLast(event => event.stage_after === "failed");
  const row = detail && { ...detail.session, last_stage: detail.session.last_stage ?? failureEvent?.stage_before };
  return <Overlay open kind="right-drawer" title="装机日志" subtitle={id} className="fast-enrollment-drawer" onClose={close}>
    <div className="fast-enrollment-overlay-body">
      {failure && <p role="alert">暂无法核对装机日志。</p>}
      {!row && !failure && <p role="status">正在读取装机日志…</p>}
      {row && <>
        <dl className="fast-enrollment-facts">
          <div><dt>目标设备组织</dt><dd>{row.organization}</dd></div>
          <div><dt>终端</dt><dd>{labelForDevice(row)}</dd></div>
          <div><dt>安全码编号</dt><dd><AtomicText value={row.code_id} displayValue={row.code_id.slice(0, 8)} copyable={false}/></dd></div>
          {row.kit && <><div><dt>装机套件</dt><dd>{row.kit.name} · {row.kit.version}</dd></div>
            <div><dt>制品 SHA-256</dt><dd><AtomicText value={row.kit.sha256} copyLabel="复制装机套件 SHA-256"/></dd></div></>}
          <div><dt>当前进度</dt><dd><Progress row={row}/></dd></div>
        </dl>
        <h3>五步装机日志</h3>
        <ol className="fast-enrollment-log-stages" aria-label="五步装机日志">
          {stages.map(([key, label], index) => {
            const phase = row.stage === "failed" ? row.last_stage : row.stage;
            const current = stages.findIndex(([stage]) => stage === phase);
            const done = index < current || row.stage === "complete";
            const relevant = detail.events.filter(event => event.stage_after === key);
            return <li key={key} aria-current={key === phase ? "step" : undefined}>
              <span className="fast-enrollment-stage-dot" data-tone={done ? "success" : undefined}
                aria-hidden="true">{done ? <Check size={14}/> : index + 1}</span><div><strong>{label}</strong>
                {relevant.length ? relevant.map(event => <div className="fast-enrollment-log-line" key={event.event_id}>
                  <time dateTime={event.occurred_at}>{timeLabel(event.occurred_at)}</time><Tag>记录</Tag>
                  <span>{eventLabels[event.event_type] || "状态已记录"}</span>
                </div>) : <small>{index <= current ? "暂无此阶段的日志" : "等待前序阶段"}</small>}</div></li>;
          })}
        </ol>
      </>}
    </div>
    <footer className="en-fast-footer"><button type="button" onClick={close}>关闭</button></footer>
  </Overlay>;
}

function ConfirmAction({ intent, common, close, finished, fail }) {
  const cancel = useRef(null);
  const mutation = useRef(null);
  const [busy, setBusy] = useState(false);
  const [stopped, setStopped] = useState(false);
  const [error, setError] = useState("");
  const [override, setOverride] = useState(null);
  const [choosing, setChoosing] = useState(false);
  const revoke = intent.kind === "revoke";
  const rows = intent.rows ?? [];
  const single = rows.length === 1;
  const title = revoke ? "吊销装机安全码" : single ? "核对并批准入网" : "批量批准入网";
  useEffect(() => () => mutation.current?.abort(), []);

  async function submit(event) {
    event.preventDefault();
    if (mutation.current || stopped) return;
    const form = new FormData(event.currentTarget);
    const shortCodes = Object.fromEntries(rows.filter(row => row.requires_short_code).map(row => [rowKey(row),
      String(form.get("short_code:" + rowKey(row)) ?? "").trim()]));
    const body = revoke ? null : setupApprovalPayload(rows, String(form.get("reason") ?? "").trim(), shortCodes, override);
    if (!revoke && !body) { setError("请核对设备、原因和设备端短码。"); return; }
    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    setError("");
    try {
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]);
      if (revoke) await revokeSetupCode(intent.code, signal);
      else await approveSetupSessions(body, signal);
      if (!controller.signal.aborted) finished(revoke ? "安全码已吊销。" : "已批准，等待首条认证心跳。");
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error.status === 401) common.reportAccessFailure?.(401);
      if ([403, 404, 409].includes(error.status) || !error.status || error.status >= 500) {
        setStopped(true);
        setError(error.status === 409 ? "状态已变化。请关闭并刷新后核对。" : "暂无法确认处理结果。请关闭并刷新后核对。");
        fail();
      } else setError("未完成操作。请核对申请与表单内容。");
    } finally {
      if (!controller.signal.aborted) { mutation.current = null; setBusy(false); }
    }
  }

  return <>
    <Overlay open preventOutside initialFocusRef={cancel} title={title} className="en-fast-dialog"
      onClose={() => { if (!busy) close(); }}>
      <form onSubmit={submit} aria-busy={busy}>
        <div className="fast-enrollment-overlay-body">
          {revoke ? <p>吊销编号 <code>{intent.code.code_id.slice(0, 8)}</code> 的安全码。未领取的装机材料将失效。</p> : <>
            <p>批准后仍须等待终端发送首条认证心跳。</p>
            <ul className="fast-enrollment-approval-list">{rows.map(row => <li key={rowKey(row)}>
              <strong>{labelForDevice(row)}</strong><small>{override ? orgLabel(override) : row.organization}</small>
              {row.requires_short_code && <label className="shared-picker-field">
                {single ? "设备端短码" : labelForDevice(row) + " · 设备端短码"}
                <input name={"short_code:" + rowKey(row)} autoComplete="off" required maxLength={64} disabled={busy || stopped}/></label>}
            </li>)}</ul>
            {single && !stopped && <button type="button" disabled={busy} onClick={() => setChoosing(true)}>修改组织归属</button>}
            <label className="shared-picker-field">处理原因
              <textarea name="reason" rows={3} required maxLength={250} disabled={busy || stopped}/></label>
          </>}
          {error && <p className="shared-notice shared-notice--error" role="alert">{error}</p>}
        </div>
        <footer className="en-fast-footer">
          <button ref={cancel} type="button" disabled={busy} onClick={close}>{stopped ? "关闭" : "取消"}</button>
          {!stopped && <button type="submit" disabled={busy} className={revoke ? "fast-enrollment-danger" : "en-fast-primary"}>
            {busy ? "正在提交…" : revoke ? "确认吊销" : "确认批准"}</button>}
        </footer>
      </form>
    </Overlay>
    {choosing && <OrganizationSelectionDialog title="修改组织归属" target={override} common={common}
      allowProjectRoot={false} selectable={validSetupOrganization} close={() => setChoosing(false)}
      confirm={node => { setOverride(node); setChoosing(false); }}/>}
  </>;
}

export function EnrollmentFastLive({ session, renderHeader, reportAccessFailure }) {
  const [filters, setFilters] = useState(emptyFilters);
  const [intent, setIntent] = useState(null);
  const [selected, setSelected] = useState([]);
  const [grouped, setGrouped] = useState(false);
  const [notice, setNotice] = useState("");
  const [now, setNow] = useState(Date.now);
  const q = useDebouncedValue(filters.q.trim());
  const scopeGeneration = session.version;
  const codes = usePagedCollection({ listKey: "setup-live-codes", source: loadSetupCodePage, scopeGeneration });
  const sessions = usePagedCollection({ listKey: "setup-live-sessions", source: loadSetupSessionPage, scopeGeneration,
    filters: { stage: filters.stage, org_node_id: filters.organization?.id, code_id: filters.code, platform: filters.platform, q } });
  const canManageCodes = hasAction(session.identity, "setup.issue");
  const canApprove = hasAction(session.identity, "setup.approve");
  const canUpload = hasAction(session.identity, "setup.kit.upload");
  const common = { scopeGeneration, reportAccessFailure };
  useVisiblePoll(codes.refreshSilent);
  useVisiblePoll(sessions.refreshSilent);
  useEffect(() => {
    const timer = setInterval(() => { if (!document.hidden) setNow(Date.now()); }, 1000);
    return () => clearInterval(timer);
  }, []);
  const status = codes.error?.status ?? sessions.error?.status;
  useEffect(() => {
    if (status === 401 || status === 403) reportAccessFailure?.(status);
  }, [status, reportAccessFailure]);

  const selectableRows = sessions.items.filter(isPending);
  const selectedRows = selectableRows.filter(row => selected.includes(rowKey(row)));
  usePageEditing(canApprove && selectedRows.length > 0, canApprove && selectedRows.length > 0);
  const close = () => setIntent(null);
  const resetList = () => { codes.retry(); sessions.retry(); setSelected([]); };
  function filter(values) {
    setFilters(previous => ({ ...previous, ...values }));
    setSelected([]);
  }
  function finish(text) {
    close(); resetList(); setNotice(text);
  }

  const codeColumns = [
    { key: "code", header: "安全码编号", renderCell: row => <code title={row.code_id}>{row.code_id.slice(0, 8)}</code> },
    { key: "organization", header: "目标设备组织" },
    { key: "kit_mode", header: "关联装机包", renderCell: row => row.kit_mode === "auto" ? "按平台匹配" : "指定装机包" },
    { key: "approval_mode", header: "审批策略", renderCell: row => row.approval_mode === "auto" ? "自动批准" : "需人工审批" },
    { key: "expires_at", header: "有效期", renderCell: row => <time dateTime={row.expires_at}>{timeLabel(row.expires_at)}</time> },
    { key: "limit", header: "已用 / 配额", renderCell: row => <code>{row.used} / {row.max_uses}</code> },
    { key: "state", header: "状态", renderCell: row => <Tag tone={row.revoked_at || Date.parse(row.expires_at) <= now ? "neutral" : "success"}>
      {row.revoked_at ? "已吊销" : Date.parse(row.expires_at) <= now ? "已过期" : row.used === row.max_uses ? "配额用完" : "活跃"}</Tag> },
    { key: "actions", header: "操作", renderCell: row => <div className="fast-enrollment-actions">
      <button type="button" className="fast-enrollment-link" onClick={() => {
        filter({ ...emptyFilters, code: row.code_id }); document.getElementById("fast-session-panel")?.scrollIntoView({ block: "nearest" });
      }}>筛选终端</button>{canManageCodes && !row.revoked_at && Date.parse(row.expires_at) > now &&
      <button type="button" className="fast-enrollment-danger" onClick={() => setIntent({ kind: "revoke", code: row })}>吊销</button>}</div> },
  ];
  const sessionColumns = [
    ...(canApprove ? [{ key: "selection", header: "选择", renderCell: row => isPending(row) ? <input type="checkbox"
      aria-label={"选择 " + labelForDevice(row)} checked={selected.includes(rowKey(row))}
      onChange={event => setSelected(event.target.checked ? [...selected, rowKey(row)] : selected.filter(id => id !== rowKey(row)))}/> : "—" }] : []),
    { key: "device_id", header: "现场终端", renderCell: row => <div className="fast-enrollment-cell">
      <strong>{labelForDevice(row)}</strong><small><code title={rowKey(row)}>{rowKey(row).slice(0, 8)}</code></small></div> },
    { key: "organization", header: "目标组织 / 安全码", renderCell: row => <div className="fast-enrollment-cell">
      <span>{row.organization}</span><code title={row.code_id}>{row.code_id.slice(0, 8)}</code></div> },
    { key: "platform", header: "平台 / 版本", renderCell: row => <div className="fast-enrollment-cell">
      <strong>{DEVICE_PLATFORMS[row.platform]}</strong><code>{row.kit?.version ?? "—"}</code></div> },
    { key: "progress", header: "五步装机进度", renderCell: row => <Progress row={row}/> },
    { key: "updated_at", header: "更新时间", renderCell: row => <time dateTime={row.updated_at}>{timeLabel(row.updated_at)}</time> },
    { key: "actions", header: "操作", renderCell: row => <div className="fast-enrollment-actions">
      {canApprove && isPending(row) && <button type="button" onClick={() => setIntent({ kind: "approve", rows: [row] })}>批准入网</button>}
      <button type="button" className="fast-enrollment-link" onClick={() => setIntent({ kind: "log", id: rowKey(row) })}>查看日志</button></div> },
  ];
  const groups = Object.groupBy(sessions.items, row => row.org_node_id);
  const visibleCodes = codes.items.map(row => ({ value: row.code_id, label: row.code_id.slice(0, 8) }));
  if (filters.code && !visibleCodes.some(row => row.value === filters.code)) visibleCodes.unshift({ value: filters.code, label: filters.code.slice(0, 8) });
  const actions = canManageCodes || canUpload ? <div className="fast-enrollment-actions fast-enrollment-heading-actions">
    {canUpload && <button type="button" onClick={() => setIntent({ kind: "upload" })}><Upload size={15} aria-hidden="true"/>上传装机包</button>}
    {canManageCodes && <button type="button" className="fast-enrollment-primary" onClick={() => setIntent({ kind: "create" })}>
      <Plus size={15} aria-hidden="true"/>生成装机安全码</button>}
  </div> : null;

  return <>
    {renderHeader?.(actions)}
    <section className="enrollment-fast" aria-label="快速装机">
      <section className="panel fast-enrollment-card" aria-labelledby="fast-enrollment-title">
        <h2 id="fast-enrollment-title">装机安全码池</h2>
        <div className="fast-enrollment-access">
          <div><small>正式装机入口</small><strong>/setup</strong></div>
          <a href="/setup" target="_blank" rel="noopener noreferrer"><ExternalLink size={15} aria-hidden="true"/>打开现场装机页</a>
        </div>
        {notice && <p className="shared-notice" role="status">{notice}</p>}
        <div className="fast-enrollment-codes"><CollectionTable collection={codes} name="装机安全码" idKey="code_id"
          rows={codes.items} columns={codeColumns} empty="当前范围暂无装机安全码。"/></div>
        <PageControl collection={codes} name="装机安全码"/>
      </section>
      <section className="panel fast-enrollment-card" id="fast-session-panel" aria-labelledby="fast-session-title">
        <h2 id="fast-session-title">正在装机的终端</h2>
        <div className="fast-enrollment-statuses" role="group" aria-label="并发装机状态">
          {filtersList.map(([value, label]) => <button key={value} type="button" aria-pressed={filters.stage === value}
            onClick={() => filter({ stage: value })}>{label}{sessions.data?.counts?.[value || "all"] != null &&
              <Tag>{sessions.data.counts[value || "all"]}</Tag>}</button>)}</div>
        <div className="fast-enrollment-filters" aria-label="装机终端筛选">
          <button type="button" className="fast-enrollment-org" aria-label="按目标组织筛选" title={orgLabel(filters.organization)}
            onClick={() => setIntent({ kind: "organization" })}><ListTree size={15} aria-hidden="true"/>
            <span>{orgLabel(filters.organization) || "全部目标组织"}</span></button>
          {filters.organization && <button type="button" onClick={() => filter({ organization: null })}>重置组织</button>}
          <RoundSelect label="按安全码筛选" value={filters.code} onChange={value => filter({ code: value })}
            options={[{ value: "", label: "全部安全码" }, ...visibleCodes]}/>
          <RoundSelect label="按平台筛选" value={filters.platform} onChange={value => filter({ platform: value })} options={platformOptions}/>
          <input type="search" aria-label="搜索装机终端" placeholder="搜索设备或会话编号" value={filters.q} maxLength={64}
            onChange={event => filter({ q: event.target.value })}/>
        </div>
        <div className="fast-enrollment-batch">
          <div className="fast-enrollment-switch" role="group" aria-label="装机监控视图">
            <button type="button" aria-pressed={!grouped} onClick={() => setGrouped(false)}>平铺列表</button>
            <button type="button" aria-pressed={grouped} onClick={() => setGrouped(true)}>按机构分组</button>
          </div>
          {canApprove && <div className="fast-enrollment-actions">
            {selectableRows.length > 0 && <label><input type="checkbox" checked={selectedRows.length === selectableRows.length}
              onChange={event => setSelected(event.target.checked ? selectableRows.map(rowKey) : [])}/>选择本页可批量审批终端</label>}
            <button type="button" className="fast-enrollment-primary" disabled={!selectedRows.length}
              onClick={() => setIntent({ kind: "approve", rows: selectedRows })}>批量批准入网</button>
          </div>}
        </div>
        <div className="fast-enrollment-sessions">
          {grouped && sessions.items.length ? Object.entries(groups).map(([id, rows]) => <section className="fast-enrollment-group" key={id}>
            <header className="fast-enrollment-card-header"><h3>{rows[0].organization}</h3></header>
            <CollectionTable collection={sessions} rows={rows} name={rows[0].organization + "装机进度"} columns={sessionColumns}
              idKey="install_session_id" empty="当前范围暂无装机记录。"/>
          </section>) : <CollectionTable collection={sessions} rows={sessions.items} columns={sessionColumns} name="装机进度"
            idKey="install_session_id" empty="当前范围暂无装机记录。"/>}
        </div>
        <PageControl collection={sessions} name="装机进度" onChange={() => setSelected([])}/>
      </section>
    </section>
    {intent?.kind === "create" && canManageCodes && <SetupCodePreview session={session} live close={close}
      onIssued={() => { codes.refreshSilent(); setNotice("已签发装机安全码。明文仅在签发回执显示。"); }} reportAccessFailure={reportAccessFailure}/>}
    {intent?.kind === "upload" && canUpload && <SetupKitUpload live canWrite={canUpload} identity={session.identity} common={common}
      OrganizationDialog={OrganizationSelectionDialog} close={close} saved={() => finish("装机包已入库。")}/>}
    {intent?.kind === "organization" && <OrganizationSelectionDialog title="筛选目标设备组织" common={common}
      target={filters.organization} allowProjectRoot={false} selectable={validSetupOrganization}
      close={close} confirm={node => { filter({ organization: node }); close(); }}/>}
    {intent?.kind === "log" && <LogDrawer id={intent.id} close={close} reportAccessFailure={reportAccessFailure}/>}
    {(intent?.kind === "approve" || intent?.kind === "revoke") && <ConfirmAction {...{ intent, common, close }} finished={finish}
      fail={() => { codes.refreshSilent(); sessions.refreshSilent(); }}/>}
  </>;
}
