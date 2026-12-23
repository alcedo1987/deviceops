import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Filter, Folder } from "lucide-react";
import { consoleHref } from "../../shell/route.mjs";
import { usePageEditing } from "../../shell/page-editing.jsx";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { DataTable } from "../../shared/DataTable.jsx";
import { DEVICE_PLATFORMS } from "../../shared/organization-client.mjs";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { statusPresentation } from "../../shared/status.mjs";
import { usePagedCollection } from "../../shared/usePagedCollection.mjs";
import { OrganizationSelectionDialog } from "../OrganizationSelectionDialog.jsx";
import { enrollmentApprovalPayload, enrollmentFilterKeys, enrollmentFilters, enrollmentOrganization,
  enrollmentPermissions, enrollmentStatuses, readEnrollmentPage, validOrganizationOverride, writeEnrollment } from "../enrollment-client.mjs";
import "./enrollment-register.css";

const legacyFields = [["device_id", "设备 ID"], ["installer_key_id", "装机密钥 ID"], ["batch_label", "批次"],
  ["label_key", "标签键"], ["label_value", "标签值"]];
const actionLabels = { approve: "批准", reject: "拒绝", revoke: "吊销" };
const clock = new Intl.DateTimeFormat("zh-CN", { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
const calendar = new Intl.DateTimeFormat("zh-CN", { dateStyle: "short" });
const platformLabel = row => DEVICE_PLATFORMS[row.Platform?.toLowerCase()] || row.Platform || "未登记";
const sourceLabel = row => row.InstallerKeyID ? "自动化装机密钥" : "未登记";
const requestLabel = row => Number.isSafeInteger(row.ID) && row.ID > 0 ? `#${row.ID}` : "";

function RegistrationStatus({ status }) {
  const { label, tone } = statusPresentation("enrollment", status);
  return <span className={`shared-status shared-status--${tone}`}><span className="shared-status-dot" aria-hidden="true"/>
    {enrollmentStatuses[status] ?? label}</span>;
}

function RegistrationTime({ value }) {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value)) || value.startsWith("0001-")) return "—";
  const date = new Date(value);
  const day = calendar.format(date);
  const time = clock.format(date);
  return <time dateTime={value} title={`${day} ${time}`}>{day !== calendar.format(new Date()) && <small>{day}</small>}{time}</time>;
}

function RegistrationDialog({ intent, session, decide, close, onResult, reportAccessFailure }) {
  const { type, ids, row, requireShortCode } = intent;
  const [actionType, setActionType] = useState(type);
  const [confirmation, setConfirmation] = useState(null);
  const [organizationPicker, setOrganizationPicker] = useState(false);
  const [target, setTarget] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [stopped, setStopped] = useState(false);
  const action = useRef(null);
  useLayoutEffect(() => () => action.current?.abort(), []);

  const approval = actionType === "approve";
  const showSummary = actionType === "details" || approval;
  const mutation = confirmation ?? actionType;
  const label = actionLabels[mutation];
  const title = actionType === "details" ? "注册申请详情" : approval ? ids.length === 1 ? "核对并审批注册" : "批量批准注册" :
    actionType === "reject" ? (intent.bulk ? "批量拒绝注册" : "拒绝本次注册") : "吊销注册申请";
  const original = row && enrollmentOrganization(row).label;
  const organizationPath = target?.path.map(pair => pair.value).join(" / ") || original;
  const subtitle = row ? [row.DeviceID, requestLabel(row)].filter(Boolean).join(" · ") : `${ids.length} 台设备`;

  function closeDialog() {
    if (!busy) close(stopped);
  }

  function closeConfirmation() {
    if (busy) return;
    if (stopped && confirmation) close(true);
    else if (confirmation) { setConfirmation(null); setError(""); }
    else closeDialog();
  }

  async function submit(event) {
    event.preventDefault();
    if (action.current || stopped) return;
    const form = new FormData(event.currentTarget);
    const shortCode = String(form.get("short_code") ?? "").trim();
    const reason = String(form.get("reason") ?? "").trim();
    const body = mutation === "approve"
      ? enrollmentApprovalPayload(ids, { shortCode, requireShortCode, organization: target })
      : reason && { ...(mutation === "reject" && { device_ids: ids }), reason };
    if (!body) {
      setError("请核对表单，补齐设备端短码、目标组织或处理原因。");
      return;
    }
    setBusy(true);
    setError("");
    const controller = new AbortController();
    action.current = controller;
    try {
      const { result } = await writeEnrollment(mutation, ids, body, controller.signal);
      if (controller.signal.aborted) return;
      const count = mutation === "approve" ? result.approved : mutation === "reject" ? result.rejected : Number(result.revoked === true);
      if (!Number.isSafeInteger(count) || count < 1) throw new Error("注册操作响应无法验证。");
      onResult(`${label}注册完成 · ${count} 条`);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure.status === 401) reportAccessFailure?.(401);
      if (failure.code === "CONTROLLED_VALUE_REJECTED" || failure.code === "INVALID_ORG_OVERRIDE") {
        setError("所选组织未通过受控路径校验，请重新选择。");
      } else if (failure.status === 403) {
        setError("当前账号无权处理此申请或将其变更到所选组织。请重新核对目标归属。");
      } else if (failure.code === "ENROLLMENT_CODE_OR_STATE_MISMATCH") {
        setError("短码不符，或设备已离开待审批状态。请核对设备端短码和当前队列。");
      } else if (failure.code === "SHORT_CODE_REQUIRED") {
        setError("请输入设备端展示的短码。");
      } else if (failure.status === 409 || failure.status >= 500 || !failure.status) {
        setStopped(true);
        setError(failure.status === 409 ? "注册状态已变化。请关闭并刷新列表核对。" : "暂无法确认处理结果。请关闭并刷新列表核对后再操作。");
      } else {
        setError("注册操作未完成。请核对申请和表单内容。");
      }
    } finally {
      if (!controller.signal.aborted && action.current === controller) {
        action.current = null;
        setBusy(false);
      }
    }
  }

  const reasonForm = <form onSubmit={submit}>
    <div className="registration-dialog-body">
      <p>{mutation === "revoke" ? "设备将失去当前入网凭据，需重新申请入网。" : "将拒绝以下终端的本次注册。"}</p>
      <ul className="registration-decision-devices">{ids.map(id => <li key={id}>{id}</li>)}</ul>
      <label className="shared-picker-field"><span>原因</span>
        <textarea name="reason" rows={3} required maxLength={250} disabled={busy || stopped}/></label>
      {error && <p role="alert" className="shared-notice shared-notice--error">{error}</p>}
    </div>
    <footer className="en-fast-footer registration-dialog-footer">
      <button type="button" disabled={busy} onClick={closeConfirmation}>{stopped ? "关闭并刷新" : "取消"}</button>
      {!stopped && <button type="submit" className="registration-danger" disabled={busy}>{busy ? "正在提交…" : `确认${label}`}</button>}
    </footer>
  </form>;

  return <>
    <Overlay open title={title} subtitle={showSummary ? subtitle : undefined} onClose={closeDialog}
      className="en-fast-dialog registration-dialog" preventOutside={!showSummary}>
      {showSummary ? <form onSubmit={submit}>
        <div className="registration-dialog-body">
          {row ? <>
            <dl className="registration-facts">
              <div><dt>设备名称</dt><dd>{row.Hostname || row.DeviceID}</dd></div>
              <div><dt>平台</dt><dd>{platformLabel(row)}</dd></div>
              <div><dt>注册来源</dt><dd>{sourceLabel(row)}</dd></div>
              <div><dt>当前状态</dt><dd><RegistrationStatus status={row.Status}/></dd></div>
            </dl>
            <div className="registration-organization">
              <div><span>目标设备组织</span><strong>{organizationPath}</strong>
                {target && <span>原预设 {original}</span>}</div>
              {approval && !stopped && <button type="button" className="registration-control" disabled={busy} onClick={() => setOrganizationPicker(true)}>
                <Folder size={15} aria-hidden="true"/>修改组织归属
              </button>}
            </div>
            {approval && requireShortCode && <label className="shared-picker-field"><span>设备短码</span>
              <input name="short_code" required maxLength={64} autoComplete="off" disabled={busy || stopped}/></label>}
            {approval && !requireShortCode && row.ShortCode && <div className="registration-organization">
              <div><span>现场短码</span><AtomicText value={row.ShortCode} copyLabel="复制现场短码"/></div>
            </div>}
            {!approval && row.Reason && <p>处理原因 · {row.Reason}</p>}
          </> : <ul className="registration-decision-devices">{ids.map(id => <li key={id}>{id}</li>)}</ul>}
          {!confirmation && error && <p role="alert" className="shared-notice shared-notice--error">{error}</p>}
        </div>
        <footer className="en-fast-footer registration-dialog-footer">
          <button type="button" disabled={busy} onClick={closeDialog}>{stopped ? "关闭并刷新" : approval ? "取消" : "关闭"}</button>
          {approval && !stopped && <>
            {decide && row && <button type="button" className="registration-danger" disabled={busy}
              onClick={() => { setError(""); setConfirmation("reject"); }}>拒绝</button>}
            <button type="submit" className="en-fast-primary" disabled={busy}>{busy ? "正在提交…" : "批准入网"}</button>
          </>}
          {!approval && decide && row?.Status === "active" && <button type="button" className="registration-danger"
            onClick={() => setActionType("revoke")}>吊销</button>}
        </footer>
      </form> : reasonForm}
    </Overlay>
    {organizationPicker && <OrganizationSelectionDialog title="修改组织归属" target={target}
      close={() => setOrganizationPicker(false)} confirm={node => { setTarget(node); setOrganizationPicker(false); }}
      common={{ scopeGeneration: session.version, reportAccessFailure }} allowProjectRoot={false} selectable={validOrganizationOverride}/>}
    {confirmation && <Overlay open title="拒绝本次注册" onClose={closeConfirmation} preventOutside
      className="en-fast-dialog registration-dialog">{reasonForm}</Overlay>}
  </>;
}

export function EnrollmentRegister({ params, session, changeURL, reportAccessFailure }) {
  const filters = enrollmentFilters(params, enrollmentFilterKeys);
  const collection = usePagedCollection({ listKey: "enrollment-register", source: readEnrollmentPage,
    filters, scopeGeneration: session.version });
  const { approve, decide } = enrollmentPermissions(session.identity, collection.data?.canWrite);
  const requireShortCode = collection.data?.requireShortCode === true;
  const [intent, setIntent] = useState(null);
  const [notice, setNotice] = useState("");
  const [organization, setOrganization] = useState(null);
  const [treeOpen, setTreeOpen] = useState(false);
  const [advanced, setAdvanced] = useState(() => legacyFields.some(([key]) => filters[key]));
  const [selection, setSelection] = useState([]);
  const pending = collection.items.filter(row => row.Status === "pending");
  const selected = pending.filter(row => selection.includes(row.DeviceID));
  const hasSelection = pending.length > 0 && (decide || approve && !requireShortCode);
  usePageEditing(hasSelection && selected.length > 0, hasSelection && selected.length > 0);
  const selectedOrganization = organization?.id === filters.org_node_id ? organization : null;
  const organizationPath = selectedOrganization?.path.map(pair => pair.value).join(" / ") || selectedOrganization?.name || "当前组织筛选";
  const status = filters.status || "pending";

  useEffect(() => {
    if (collection.error?.status === 401 || collection.error?.status === 403) reportAccessFailure?.(collection.error.status);
  }, [collection.error, reportAccessFailure]);

  function apply(next) {
    setSelection([]);
    const href = consoleHref("enrollment", "register", enrollmentFilters(next, enrollmentFilterKeys));
    if (href) changeURL(href);
    else setNotice("请核对筛选参数。关键词最多 256 字节，且不能含控制字符。");
  }

  function open(type, rows, bulk = false) {
    if (!rows.length || (type === "approve" && !approve) || (type === "reject" && !decide)) return;
    setNotice("");
    setIntent({ type, row: rows.length === 1 ? rows[0] : null, ids: rows.map(row => row.DeviceID), bulk,
      requireShortCode: type === "approve" && requireShortCode });
  }

  function reload() {
    setSelection([]);
    collection.retry();
  }

  const columns = [
    { key: "selection", header: "选择", renderCell: row => hasSelection && row.Status === "pending" ?
      <input type="checkbox" aria-label={`选择 ${row.DeviceID}`} checked={selection.includes(row.DeviceID)}
        onChange={event => setSelection(previous => event.target.checked ? [...previous, row.DeviceID] : previous.filter(id => id !== row.DeviceID))}/> : "—" },
    { key: "DeviceID", header: "设备 / 申请编号", renderCell: row => <div className="registration-device">
      {row.can_link_device ? <a href={consoleHref("devices", "running", { device_id: row.DeviceID })}>
        <AtomicText value={row.DeviceID} copyable={false}/></a> : <AtomicText value={row.DeviceID} copyable={false}/>}
      {row.Hostname && row.Hostname !== row.DeviceID && <span className="registration-clamp" title={row.Hostname}>{row.Hostname}</span>}
      {requestLabel(row) && <code>{requestLabel(row)}</code>}
    </div> },
    { key: "target_org", header: "目标设备组织", renderCell: row => {
      const org = enrollmentOrganization(row);
      return <div className="registration-device"><span className="registration-clamp" title={org.label}>{org.label}</span>
        {!org.complete && row.LabelKey && row.LabelValue && <small>仅登记标签</small>}</div>;
    } },
    { key: "Platform", header: "平台", renderCell: row => platformLabel(row) },
    { key: "source", header: "来源", renderCell: row => <div className="registration-device">
      <span>{sourceLabel(row)}</span>{row.InstallerKeyID && <AtomicText value={row.InstallerKeyID} copyable={false}/>}
      {row.BatchLabel && <span className="registration-clamp" title={row.BatchLabel}>{row.BatchLabel}</span>}
    </div> },
    { key: "FirstSeenAt", header: "申请时间", renderCell: row => <RegistrationTime value={row.FirstSeenAt}/> },
    { key: "Status", header: "状态", renderCell: row => <RegistrationStatus status={row.Status}/> },
    { key: "actions", header: "操作", renderCell: row => row.Status === "pending" && approve ?
      <button type="button" className="registration-control" onClick={() => open("approve", [row])}>审批</button> :
      <button type="button" className="registration-control" onClick={() => open("details", [row])}>查看详情</button> },
  ];

  return <div className="registration-workspace">
    <nav className="registration-statuses" aria-label="注册状态筛选">
      {Object.keys(enrollmentStatuses).map(key => <a className="registration-status" key={key}
        href={consoleHref("enrollment", "register", { ...filters, status: key })} aria-current={status === key ? "page" : undefined}>
        <RegistrationStatus status={key}/><strong>{collection.data?.counts[key]?.toLocaleString("zh-CN") ?? "—"}</strong>
      </a>)}
    </nav>
    <section className="panel registration-results" aria-labelledby="enrollment-register-title">
      <h2 id="enrollment-register-title">注册申请</h2>
      {session.modules?.setup === true && <p className="registration-note">
        通过现场安全码发起的申请在<a href={consoleHref("enrollment", "fast")}>快速装机</a>中管理。
      </p>}
      <form key={JSON.stringify(filters)} className="registration-filters" aria-label="搜索注册记录" onSubmit={event => {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        apply({ ...filters, ...Object.fromEntries(Array.from(form, ([key, value]) => [key, value.trim()])) });
      }}>
        <label className="shared-picker-field registration-query"><span className="shared-sr-only">搜索注册记录</span><input
          name="q" type="search" defaultValue={filters.q || ""} maxLength={256} placeholder="搜索设备 ID 或主机名"/></label>
        <button type="submit" className="registration-control">搜索</button>
        <button type="button" className="registration-control" onClick={() => setTreeOpen(true)}>
          <Folder size={15} aria-hidden="true"/>按设备组织筛选
        </button>
        {filters.org_node_id && <><span className="registration-filter-path" title={organizationPath}>{organizationPath}</span>
          <button type="button" className="registration-link" onClick={() => {
            setOrganization(null); apply({ ...filters, org_node_id: undefined });
          }}>清除组织筛选</button></>}
        <button type="button" className="registration-control" aria-expanded={advanced} onClick={() => setAdvanced(!advanced)}>
          <Filter size={14} aria-hidden="true"/>{advanced ? "收起高级筛选" : "高级筛选"}
        </button>
        {hasSelection && selected.length > 0 && <>
          {approve && !requireShortCode && <button type="button" className="registration-control"
            aria-label="批量批准" onClick={() => open("approve", selected, true)}>批量批准（{selected.length}）</button>}
          {decide && <button type="button" className="registration-control registration-danger"
            aria-label="批量拒绝" onClick={() => open("reject", selected, true)}>批量拒绝（{selected.length}）</button>}
        </>}
        {advanced && <div className="registration-advanced">
          {legacyFields.map(([key, label]) => <label key={key} className="shared-picker-field"><span>{label}</span>
            <input name={key} defaultValue={filters[key] || ""} maxLength={256}/></label>)}
          <button type="button" className="registration-link" onClick={() => { setOrganization(null); apply({ status }); }}>清除筛选</button>
        </div>}
      </form>
      {requireShortCode && approve && status === "pending" && <p className="registration-note">待审批设备需逐台核对端侧短码。</p>}
      {notice && <p role="status" className="shared-notice">{notice}</p>}
      <DataTable name="注册记录" idKey="DeviceID" columns={columns} rows={collection.items}
        loading={collection.loading} error={collection.error} onRetry={reload} empty="当前筛选范围暂无注册记录。"/>
      {collection.data && <Pagination numbered listKey="注册审批" page={collection.page} pageSize={collection.pageSize}
        total={collection.total} onChange={next => { setSelection([]); collection.changePage(next); }}/>}
    </section>
    {treeOpen && <OrganizationSelectionDialog title="按设备组织筛选" target={selectedOrganization}
      close={() => setTreeOpen(false)} confirm={node => {
        setOrganization(node); setTreeOpen(false); apply({ ...filters, org_node_id: node.id });
      }} common={{ scopeGeneration: session.version, reportAccessFailure }}/>}
    {intent && <RegistrationDialog {...{ intent, session, decide, reportAccessFailure }}
      close={fresh => { setIntent(null); if (fresh) reload(); }}
      onResult={message => { setIntent(null); setNotice(message); reload(); }}/>}
  </div>;
}
