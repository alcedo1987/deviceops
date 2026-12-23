import { hasAction, hasGlobalAction } from "../shell/capabilities.mjs";
import React, { useEffect, useRef, useState } from "react";
import { Check, ChevronDown, ExternalLink, ListTree, Plus, Upload } from "lucide-react";
import { AtomicText } from "../shared/AtomicText.jsx";
import { DataTable } from "../shared/DataTable.jsx";
import { Overlay } from "../shared/OverlayHost.jsx";
import { Pagination } from "../shared/Pagination.jsx";
import { RoundSelect } from "../shared/RoundSelect.jsx";
import { consoleHref } from "../shell/route.mjs";
import { usePageEditing } from "../shell/page-editing.jsx";
import { EnrollmentFastLive } from "./EnrollmentFastLive.jsx";
import { OrganizationSelectionDialog } from "./OrganizationSelectionDialog.jsx";
import { SetupCodePreview } from "./SetupCodePreview.jsx";
import { SetupKitUpload } from "./SetupKitUpload.jsx";
import "./enrollment-fast.css";

const steps = ["拉取套件", "校验 SHA-256", "安装并启动 DeviceAgent 服务", "等待运维审批", "首条心跳回连成功"];
const stageDetails = {
  pull: [1, "拉取套件中", "info"], verify: [2, "校验 SHA-256", "info"], install: [3, "安装服务中", "info"],
  pending: [4, "等待运维审批", "warning"], failed: [2, "装机异常", "danger"], complete: [5, "已完成", "success"],
};
const stageFilters = [["", "全部并发", "info"], ["active", "装机中", "info"], ["pending", "待审批", "warning"],
  ["failed", "装机异常", "danger"], ["complete", "已完成", "success"]];
const platforms = ["Windows", "macOS", "Linux", "Android"];
const defaultFilters = { stage: "", org: null, code: "", platform: "", query: "" };
const initialPage = { page: 1, pageSize: 10 };
const toneForLog = { 信息: "info", 警告: "warning", 严重: "danger" };
const formatCode = value => value?.replace(/^(.{3})(.{3})$/, "$1-$2");
const setupHref = id => consoleHref("enrollment", "fast", {}, id ? `#setup/${encodeURIComponent(id)}` : "#setup");
const groupByOrganization = rows => rows.reduce((groups, row) => {
  (groups[row.nodeID] ??= []).push(row);
  return groups;
}, Object.create(null));
const organizationName = node => node?.path.map(pair => pair.value).join(" / ") || node?.name;
const matchesStage = (row, stage) => !stage || (stage === "active" ? ["pull", "verify", "install"].includes(row.stage) : row.stage === stage);

function FastTag({ tone = "neutral", children }) {
  return <span className={`shared-status shared-status--${tone}`}><span className="shared-status-dot" aria-hidden="true"/>{children}</span>;
}

function CodeCountdown({ seconds }) {
  return <time className="fast-enrollment-timer">{String(Math.floor(seconds / 60)).padStart(2, "0")}:{String(seconds % 60).padStart(2, "0")}</time>;
}

function SessionProgress({ row }) {
  const [step, status, tone] = stageDetails[row.stage];
  return <span className="fast-enrollment-progress">
    <span className="fast-enrollment-segments" role="progressbar" aria-label={`装机进度 ${row.device}`}
      aria-valuemin={0} aria-valuemax={5} aria-valuenow={step} aria-valuetext={`${step} / 5 · ${status}`}>
      {steps.map((label, index) => <i key={label} title={label}
        data-tone={index + 1 === step ? tone : index + 1 < step ? "success" : undefined}/>)}</span>
    <span className="fast-enrollment-progress-caption"><code>{step}/5</code><FastTag tone={tone}>{status}</FastTag></span>
    {row.failure && <span className="fast-enrollment-failure">{row.failure}</span>}
  </span>;
}

function SessionStages({ row }) {
  const [step, , tone] = stageDetails[row.stage];
  return <ol className="fast-enrollment-log-stages" aria-label="五步装机日志">
    {steps.map((title, index) => {
      const number = index + 1;
      const completed = row.stage === "complete" || number < step;
      const entries = row.logs.filter(entry => entry.stage === number);
      return <li key={title} aria-current={number === step ? "step" : undefined}>
        <span className="fast-enrollment-stage-dot" data-tone={completed ? "success" : number === step ? tone : undefined} aria-hidden="true">
          {completed ? <Check size={14}/> : number}
        </span>
        <div><strong>{title}</strong>{entries.length ? entries.map(entry => <div className="fast-enrollment-log-line" key={`${entry.time}:${entry.message}`}>
          <time>{entry.time}</time><FastTag tone={toneForLog[entry.level]}>{entry.level}</FastTag><span>{entry.message}</span>
        </div>) : <small>等待前序阶段</small>}</div>
      </li>;
    })}
  </ol>;
}

function SessionDialog({ row, code, onClose }) {
  const [, status, tone] = stageDetails[row.stage];
  return <Overlay open kind="right-drawer" className="fast-enrollment-drawer" title={`装机日志 · ${row.device}`}
    subtitle={`${row.id} · ${row.platform} · ${row.time}`} onClose={onClose}>
    <div className="fast-enrollment-overlay-body">
      <dl className="fast-enrollment-facts">
        <div><dt>目标设备组织</dt><dd>{row.organization}</dd></div>
        <div><dt>申请 / IP</dt><dd><code>{row.id}</code> · <code>{row.ip}</code></dd></div>
        <div><dt>套件</dt><dd>{row.kit.name} · {row.kit.version}</dd></div>
        <div><dt>安全码</dt><dd><code>{formatCode(code?.value) ?? "—"}</code> <FastTag tone={tone}>{status}</FastTag></dd></div>
      </dl>
      <h3>五步装机日志</h3><SessionStages row={row}/>
    </div>
    <footer className="en-fast-footer">
      <button type="button" onClick={onClose}>关闭</button>
      <a className="en-fast-primary" href={setupHref(row.id)}><ExternalLink size={15} aria-hidden="true"/>预览 /setup</a>
    </footer>
  </Overlay>;
}

function DemoConfirmation({ intent, onClose, onConfirm }) {
  const cancel = useRef(null);
  const revoking = intent.kind === "revoke";
  return <Overlay open preventOutside initialFocusRef={cancel} className="en-fast-dialog" onClose={onClose}
    title={revoking ? "吊销装机安全码" : intent.rows.length === 1 ? "批准入网" : "批量批准入网"} subtitle="原型合成数据 · 本机演示">
    <div className="fast-enrollment-overlay-body">
      {revoking ? <p>确认吊销 <code>{formatCode(intent.code.value)}</code>？吊销后，此安全码不可用于发起新的装机请求。</p> : <>
        <p>将批准 {intent.rows.length} 台终端入网。首次心跳后，它们会自动归入各自的目标设备组织。</p>
        <ul className="fast-enrollment-approval-list">{intent.rows.map(row => <li key={row.id}><code>{row.device}</code><small>{row.organization}</small></li>)}</ul>
      </>}
    </div>
    <footer className="en-fast-footer">
      <button ref={cancel} type="button" onClick={onClose}>取消</button>
      <button className={revoking ? "fast-enrollment-danger" : "en-fast-primary"} type="button" onClick={onConfirm}>
        {revoking ? "确认吊销" : "确认批准"}</button>
    </footer>
  </Overlay>;
}

function SessionTable({ rows, columns, name }) {
  const [pagination, setPagination] = useState(initialPage);
  const { page, pageSize } = pagination;
  return <>
    <DataTable {...{ name, columns }} rows={rows.slice((page - 1) * pageSize, page * pageSize)}
      showEmptyTable empty="当前筛选条件下暂无装机终端。"/>
    {rows.length > 0 && <Pagination listKey={name} numbered total={rows.length} {...pagination} onChange={setPagination}/>}
  </>;
}

export function EnrollmentFast({ session, reportAccessFailure, previewData, renderHeader }) {
  if (session.modules?.setup === true) return <EnrollmentFastLive {...{ session, reportAccessFailure, renderHeader }}/>;
  return <EnrollmentFastPreview {...{ session, reportAccessFailure, previewData, renderHeader }}/>;
}

function EnrollmentFastPreview({ session, reportAccessFailure, previewData, renderHeader }) {
  const demo = hasGlobalAction(session.identity, "setup.read") ? previewData : null;
  const canWrite = !!demo && hasAction(session.identity, "setup.issue");
  const [started] = useState(Date.now);
  const [now, setNow] = useState(started);
  const [filters, setFilters] = useState(defaultFilters);
  const [grouped, setGrouped] = useState(false);
  const [selected, setSelected] = useState([]);
  const [codePage, setCodePage] = useState(initialPage);
  const [intent, setIntent] = useState(null);
  const [revoked, setRevoked] = useState([]);
  const [approved, setApproved] = useState([]);
  const [notice, setNotice] = useState("");
  const common = { scopeGeneration: session.version, reportAccessFailure };
  const codes = demo?.codes ?? [];
  const sessions = (demo?.sessions ?? []).map(row => approved.includes(row.id) ? {
    ...row, stage: "complete", logs: [...row.logs, { stage: 4, time: row.time, level: "信息", message: "运维审批通过（演示）" },
      { stage: 5, time: row.time, level: "信息", message: "首条心跳回连成功（演示）" }],
  } : row);
  const elapsed = Math.floor(Math.max(0, now - started) / 1000);
  const codeFor = id => codes.find(code => code.id === id);
  const orgLabel = organizationName(filters.org);
  const query = filters.query.trim().toLocaleLowerCase();
  const matches = sessions.filter(row => (!filters.org || row.organizationIDs.includes(filters.org.id)) &&
    (!filters.code || row.codeID === filters.code) && (!filters.platform || row.platform === filters.platform) &&
    (!query || [row.id, row.device, row.ip, row.platform, row.kit.version, row.organization, formatCode(codeFor(row.codeID)?.value)]
      .some(value => value?.toLocaleLowerCase().includes(query))));
  const rows = matches.filter(row => matchesStage(row, filters.stage));
  const pending = rows.filter(row => row.stage === "pending");
  const selectedRows = pending.filter(row => selected.includes(row.id));
  usePageEditing(selectedRows.length > 0, selectedRows.length > 0);
  const selectionKey = JSON.stringify([filters, grouped]);

  useEffect(() => {
    if (!demo) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [demo]);

  function filter(values) {
    setFilters(previous => ({ ...previous, ...values }));
    setSelected([]);
  }

  function focusCode(code) {
    filter({ ...defaultFilters, code: code.id });
    document.getElementById("fast-session-panel")?.scrollIntoView({ block: "nearest" });
  }

  function onConfirm() {
    if (!canWrite || !intent) return;
    if (intent.kind === "revoke") {
      setRevoked(previous => [...previous, intent.code.id]);
      setNotice("演示安全码已吊销。");
    } else {
      setApproved(previous => [...previous, ...intent.rows.map(row => row.id)]);
      setNotice(`已模拟批准 ${intent.rows.length} 台终端入网。`);
    }
    setSelected([]);
    setIntent(null);
  }

  const close = () => setIntent(null);
  const codeColumns = [
    { key: "code", header: "安全码", renderCell: code => <strong><AtomicText value={formatCode(code.value)} copyable={false}/></strong> },
    { key: "organization", header: "目标设备组织", renderCell: code => <span title={code.organization}>{code.organization}</span> },
    { key: "package", header: "关联装机包", renderCell: code => code.kit ? <div className="fast-enrollment-cell">
      <span title={code.kit.name}>{code.kit.name}</span><small>{code.kit.version} · {code.kit.platform}</small>
    </div> : "自动匹配 · 四平台" },
    { key: "approval", header: "审批策略", renderCell: code => <FastTag tone={code.approval === "auto" ? "success" : "warning"}>
      {code.approval === "auto" ? "自动批准" : "需人工审批"}</FastTag> },
    { key: "expiry", header: "有效期倒计时", renderCell: code => code.seconds > elapsed && !revoked.includes(code.id) ?
      <CodeCountdown seconds={code.seconds - elapsed}/> : "—" },
    { key: "quota", header: "已用 / 配额", renderCell: code => <code>{code.used} / {code.limit}</code> },
    { key: "state", header: "状态", renderCell: code => revoked.includes(code.id) ? <FastTag>已吊销</FastTag> :
      code.seconds <= elapsed ? <FastTag>已过期</FastTag> : <FastTag tone="success">活跃</FastTag> },
    { key: "actions", header: "操作", renderCell: code => <div className="fast-enrollment-actions">
      <button type="button" className="fast-enrollment-link" onClick={() => focusCode(code)}>筛选终端</button>
      {code.seconds > elapsed && !revoked.includes(code.id) && <>
        <span className="fast-enrollment-copy"><AtomicText value={formatCode(code.value)} copyLabel={`复制安全码 ${formatCode(code.value)}`}/></span>
        {canWrite && <button type="button" className="fast-enrollment-danger" onClick={() => setIntent({ kind: "revoke", code })}>吊销</button>}
      </>}
    </div> },
  ];
  const sessionColumns = [
    { key: "selection", header: "选择", renderCell: row => canWrite && row.stage === "pending" ? <input type="checkbox" aria-label={`选择 ${row.device}`}
      checked={selected.includes(row.id)} onChange={event => setSelected(event.target.checked ? [...selected, row.id] : selected.filter(id => id !== row.id))}/> : "—" },
    { key: "device", header: "现场终端", renderCell: row => <div className="fast-enrollment-cell"><strong>{row.device}</strong>
      <small><code>{row.id}</code> · <code>{row.ip}</code></small></div> },
    { key: "organization", header: "目标组织 / 安全码", renderCell: row => <div className="fast-enrollment-cell">
      <span title={row.organization}>{row.organization}</span><code>{formatCode(codeFor(row.codeID)?.value) ?? "—"}</code></div> },
    { key: "platform", header: "平台 / 版本", renderCell: row => <div className="fast-enrollment-cell">
      <strong>{row.platform}</strong><code>v{row.kit.version}</code></div> },
    { key: "progress", header: "五步装机进度", renderCell: row => <SessionProgress row={row}/> },
    { key: "time", header: "更新时间", renderCell: row => <time>{row.time}</time> },
    { key: "actions", header: "操作", renderCell: row => <div className="fast-enrollment-actions">
      {canWrite && row.stage === "pending" && <button type="button" onClick={() => setIntent({ kind: "approve", rows: [row] })}>批准入网</button>}
      <button type="button" className="fast-enrollment-link" onClick={() => setIntent({ kind: "log", row })}>查看日志</button>
      <a className="fast-enrollment-link" href={setupHref(row.id)}>预览 /setup</a>
    </div> },
  ];
  const actions = canWrite ? <div className="fast-enrollment-actions fast-enrollment-heading-actions">
    <button type="button" onClick={() => setIntent({ kind: "upload" })}><Upload size={15} aria-hidden="true"/>上传装机包</button>
    <button type="button" className="fast-enrollment-primary" onClick={() => setIntent({ kind: "create" })}>
      <Plus size={15} aria-hidden="true"/>生成装机安全码</button>
  </div> : null;

  return <>
    {renderHeader?.(actions)}
    <section className="enrollment-fast" aria-label="快速装机">
      <section className="panel fast-enrollment-card" aria-labelledby="fast-enrollment-title">
        <header className="fast-enrollment-card-header">
          <h2 id="fast-enrollment-title">装机安全码池</h2>
          <div className="fast-enrollment-actions">
            <span className="fast-enrollment-phase">Phase 2 · C-1</span>
            {demo && <a className="fast-enrollment-preview" href={setupHref()}>
              <ExternalLink size={15} aria-hidden="true"/>打开现场装机页预览（/setup）</a>}
          </div>
        </header>
        <div className="fast-enrollment-access">
          <div><small>正式装机入口</small><strong>{demo ? demo.setupPath : "/setup"}</strong></div>
          {demo ? <div className="fast-enrollment-actions"><FastTag tone="success">防爆破限流</FastTag>
            <span className="fast-enrollment-copy"><AtomicText value={demo.setupPath} copyLabel="复制链接"/></span></div> :
            <a href={consoleHref("enrollment", "register")} aria-label="注册审批">前往注册审批</a>}
        </div>
        {demo && <p className="fast-enrollment-demo">原型合成数据 · 本机演示</p>}
        {notice && <p role="status" className="shared-notice">{notice}</p>}
        <div className="fast-enrollment-codes"><DataTable name="装机安全码"
          rows={codes.slice((codePage.page - 1) * codePage.pageSize, codePage.page * codePage.pageSize)} columns={codeColumns}
          selectedKey={filters.code || undefined} showEmptyTable empty="装机安全码查询随 Phase 2 开放。"/></div>
        {codes.length > 0 && <Pagination listKey="装机安全码" numbered total={codes.length} {...codePage} onChange={setCodePage}/>}
      </section>
      <section className="panel fast-enrollment-card" id="fast-session-panel" aria-labelledby="fast-session-title">
        <h2 id="fast-session-title">正在装机的终端</h2>
        <div className="fast-enrollment-statuses" role="group" aria-label="并发装机状态">
          {stageFilters.map(([value, title, tone]) => <button key={value} type="button" disabled={!demo}
            aria-pressed={filters.stage === value} onClick={() => filter({ stage: value })}>
            {title}<FastTag tone={tone}>{demo ? matches.filter(row => matchesStage(row, value)).length : "—"}</FastTag></button>)}
        </div>
        <div className="fast-enrollment-filters" aria-label="装机终端筛选">
          <button type="button" aria-label="按目标组织筛选" title={orgLabel} disabled={!demo?.loadOrganizations}
            className="fast-enrollment-org" onClick={() => setIntent({ kind: "organization" })}>
            <ListTree size={15} aria-hidden="true"/><span>{orgLabel || "全部目标组织"}</span><ChevronDown size={14} aria-hidden="true"/>
          </button>
          {filters.org && <button type="button" className="fast-enrollment-link" onClick={() => filter({ org: null })}>重置</button>}
          <RoundSelect label="按安全码筛选" disabled={!demo} value={filters.code} onChange={value => filter({ code: value })}
            options={[{ value: "", label: "全部安全码" }, ...codes.map(row => ({ value: row.id, label: formatCode(row.value) }))]}/>
          <RoundSelect label="按平台筛选" disabled={!demo} value={filters.platform} onChange={value => filter({ platform: value })}
            options={[{ value: "", label: "全部平台" }, ...platforms.map(value => ({ value, label: value }))]}/>
          <input type="search" aria-label="搜索装机终端" placeholder="搜索主机名、IP 或申请 ID" disabled={!demo}
            value={filters.query} onChange={event => filter({ query: event.target.value })}/>
        </div>
        <div className="fast-enrollment-batch">
          <div className="fast-enrollment-switch" role="group" aria-label="装机监控视图">
            {[[false, "平铺列表"], [true, "按机构分组"]].map(([value, label]) => <button key={label} type="button" disabled={!demo}
              aria-pressed={grouped === value} onClick={() => setGrouped(value)}>{label}</button>)}
          </div>
          {canWrite && <div className="fast-enrollment-actions">
            {pending.length > 0 && <label><input type="checkbox" checked={selectedRows.length === pending.length}
              onChange={event => setSelected(event.target.checked ? pending.map(row => row.id) : [])}/>选择全部匹配的待审终端</label>}
            <button type="button" className="fast-enrollment-primary" disabled={!selectedRows.length}
              onClick={() => setIntent({ kind: "approve", rows: selectedRows })}>批量批准入网</button>
          </div>}
        </div>
        <div className="fast-enrollment-sessions">
          {grouped && rows.length ? Object.entries(groupByOrganization(rows)).map(([id, group]) => <section className="fast-enrollment-group" key={id}>
            <header className="fast-enrollment-card-header"><h3><ListTree size={15} aria-hidden="true"/>{group[0].organization}</h3>
              <div className="fast-enrollment-actions"><FastTag tone="info">{group.length} 台并发</FastTag>
                <FastTag tone="warning">{group.filter(row => row.stage === "pending").length} 台待审批</FastTag>
                <FastTag tone="danger">{group.filter(row => row.stage === "failed").length} 台异常</FastTag></div>
            </header>
            <SessionTable key={selectionKey} name={`${group[0].organization}装机进度`} rows={group} columns={sessionColumns}/>
          </section>) : <SessionTable key={selectionKey} name="装机进度" rows={rows} columns={sessionColumns}/>}
        </div>
      </section>
    </section>
    {intent?.kind === "create" && <SetupCodePreview {...{ session, reportAccessFailure, close }} showCredentials={hasAction(session.identity, "enrollment.catalog.read")}/>}
    {intent?.kind === "upload" && <SetupKitUpload identity={session.identity} common={common} OrganizationDialog={OrganizationSelectionDialog}
      close={close} saved={() => { close(); setNotice("演示装机包已入库。"); }}/>}
    {intent?.kind === "organization" && <OrganizationSelectionDialog title="筛选目标设备组织" target={filters.org} close={close}
      common={{ ...common, loadNodes: demo.loadOrganizations }} confirm={org => { filter({ org }); close(); }}/>}
    {intent?.kind === "log" && <SessionDialog row={intent.row} code={codeFor(intent.row.codeID)} onClose={close}/>}
    {(intent?.kind === "revoke" || intent?.kind === "approve") && <DemoConfirmation {...{ intent, onConfirm }} onClose={close}/>}
  </>;
}
