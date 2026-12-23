import React, { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { ArrowRight, FolderTree, KeyRound, Plus } from "lucide-react";
import { createReceiptVault } from "../administration-client.mjs";
import { consoleHref } from "../shell/route.mjs";
import { AtomicText } from "../shared/AtomicText.jsx";
import { DataTable } from "../shared/DataTable.jsx";
import { Overlay } from "../shared/OverlayHost.jsx";
import { Pagination } from "../shared/Pagination.jsx";
import { RoundSelect } from "../shared/RoundSelect.jsx";
import { StatusBadge } from "../shared/StatusBadge.jsx";
import { statusPresentation } from "../shared/status.mjs";
import { usePagedCollection } from "../shared/usePagedCollection.mjs";
import { InstallerKeyReceipt } from "./InstallerKeyReceipt.jsx";
import { OrganizationSelectionDialog } from "./OrganizationSelectionDialog.jsx";
import { credentialFilterKeys, credentialReadLimit, enrollmentFilters, enrollmentPermissions, installerKeyReceipt,
  readCredentialCatalog, readCredentialEvents, validOrganizationOverride, writeCredential } from "./enrollment-client.mjs";
import "./enrollment-credentials.css";

const fields = [["batch_label", "批次标签"], ["label_key", "标签键"], ["label_value", "标签值"]];
const labels = { create: "创建", rotate: "轮换", revoke: "吊销" };
const eventLabels = { create: "创建装机密钥", revoke: "吊销装机密钥", rotate: "轮换装机密钥", rotate_old: "轮换旧密钥", rotate_new: "签发轮换密钥" };
const statusOptions = [{ value: "", label: "全部状态" }, ...["active", "expired", "exhausted", "revoked"].map(value =>
  ({ value, label: statusPresentation("credential", value).label }))];
const keyIdHelp = "仅支持英文字母、数字、点、下划线和连字符，最多 128 个字符。留空自动生成。";
const displayTime = value => Number.isFinite(Date.parse(value)) ? new Date(value).toLocaleString("zh-CN", { hour12: false }) : "—";

function KeyExpiry({ value }) {
  if (!Number.isFinite(Date.parse(value))) return "—";
  const date = new Date(value);
  return <time className="credential-expiry" dateTime={value} title={displayTime(value)}>
    <span>{date.toLocaleDateString("sv-SE")}</span><span>{date.toLocaleTimeString("zh-CN", { hour12: false, hour: "2-digit", minute: "2-digit" })}</span>
  </time>;
}

function KeyAudit({ id, session, close, reportAccessFailure }) {
  const events = usePagedCollection({ listKey: "installer-key-events", scopeGeneration: session.version,
    source: readCredentialEvents, targetId: id });
  useEffect(() => {
    const status = events.error?.status;
    if (status === 401 || status === 403) reportAccessFailure?.(status);
  }, [events.error, reportAccessFailure]);
  return <Overlay open title="装机密钥审计" subtitle={id} onClose={close} className="en-fast-dialog credential-dialog credential-audit">
    <div className="credential-dialog-body"><DataTable name="装机密钥审计" rows={events.items} idKey="ID" loading={events.loading} error={events.error} onRetry={events.retry}
      showEmptyTable empty="暂无审计事件。"
      columns={[
        { key: "CreatedAt", header: "发生时间", atomic: true, renderCell: row => displayTime(row.CreatedAt) },
        { key: "Action", header: "操作", renderCell: row => Object.hasOwn(eventLabels, row.Action) ? eventLabels[row.Action] : row.Action },
        { key: "Actor", header: "执行方", renderCell: row => row.Actor || "—" },
        { key: "Reason", header: "说明", renderCell: row => row.Reason || "—" },
      ]}/></div>
    <footer className="en-fast-footer"><button type="button" onClick={close}>关闭审计</button></footer>
  </Overlay>;
}

function KeyActionDialog({ intent, close, submit, busy, error, session, reportAccessFailure }) {
  const { action, row } = intent;
  const originalHours = Math.round((Date.parse(row?.expires_at) - Date.parse(row?.created_at)) / 3_600_000);
  const hours = Number.isFinite(originalHours) && originalHours >= 1 && originalHours <= 8760 ? originalHours : 720;
  const helpId = useId();
  const [target, setTarget] = useState(null);
  const [organizationOpen, setOrganizationOpen] = useState(false);
  const [labelKey, setLabelKey] = useState(row?.label_key ?? "");
  const [labelValue, setLabelValue] = useState(row?.label_value ?? "");
  const targetPath = target?.path.map(pair => pair.value).join(" / ");
  const settings = action !== "revoke" && <fieldset className="credential-form-fields" disabled={busy}>
    <label className="shared-picker-field"><span>密钥 ID（选填）</span><input name="id" maxLength={128}
      placeholder="留空时自动生成" pattern={"(?!\\.{1,2}$)[A-Za-z0-9._\\-]+"} title={keyIdHelp} aria-describedby={helpId}/></label>
    <label className="shared-picker-field"><span>批次标签</span>
      <input name="batch_label" defaultValue={row?.batch_label ?? ""} maxLength={128} placeholder="例如 门诊楼终端安装批次"/>
    </label>
    <small className="credential-span" id={helpId}>{keyIdHelp}</small>
    <section className="credential-target credential-span">
      <div><strong>目标设备组织</strong><p>{targetPath || (labelKey && labelValue ? `${labelKey}=${labelValue}` : "请选择目标组织")}</p></div>
      <button type="button" className="credential-button" onClick={() => setOrganizationOpen(true)}>
        <FolderTree size={15} aria-hidden="true"/>选择目标设备组织
      </button>
      <small>密钥仅保存所选节点的末级注册标签。完整归属可在注册审批时核对或纠正。</small>
      <details className="credential-label-fields">
        <summary>手动设置注册标签</summary>
        <div className="credential-form-fields">
          <label className="shared-picker-field"><span>标签键</span><input name="label_key" value={labelKey} maxLength={64}
            onChange={event => { setTarget(null); setLabelKey(event.target.value); }}/></label>
          <label className="shared-picker-field"><span>标签值</span><input name="label_value" value={labelValue} maxLength={128}
            onChange={event => { setTarget(null); setLabelValue(event.target.value); }}/></label>
        </div>
      </details>
    </section>
    <label className="shared-picker-field"><span>有效期（小时）</span><input name="ttl_hours" type="number" required
      defaultValue={hours} min={1} max={8760} step={1}/></label>
    <label className="shared-picker-field"><span>注册次数上限（0 为不限）</span><input name="max_enrollments" type="number" required
      defaultValue={row?.max_enrollments ?? 0} min={0} max={2147483647} step={1}/></label>
    <label className="enrollment-checkbox credential-span"><input name="require_approval" type="checkbox" defaultChecked={row?.require_approval ?? true}/>需要审批</label>
  </fieldset>;
  return <>
    <Overlay open title={`${labels[action]}装机密钥`} subtitle={action === "create" ? "指定注册标签、审批方式与注册次数。" : row.id}
      onClose={close} preventOutside={action !== "create" || busy} className={`en-fast-dialog credential-dialog${action === "revoke" ? " credential-confirm" : ""}`}>
      <form onSubmit={event => { event.preventDefault(); submit(new FormData(event.currentTarget)); }}>
        <div className="credential-dialog-body">
          {action !== "create" && <p className="credential-warning">{action === "rotate" ? "轮换会签发新密钥，并停止旧密钥接受新注册。" :
            "吊销会停止此密钥接受新注册。"}已入网设备继续使用独立的设备凭据。</p>}
          {action === "create" && settings}
          {action !== "create" && <label className="shared-picker-field"><span>原因</span>
            <textarea name="reason" rows={2} maxLength={250} required disabled={busy} placeholder="请输入原因，记录到装机密钥审计。"/>
          </label>}
          {action === "rotate" && <details className="credential-label-fields"><summary>调整新密钥设置</summary>{settings}</details>}
          {error && <p role="alert" className="shared-notice shared-notice--error">{error}</p>}
        </div>
        <footer className="en-fast-footer">
          <button type="button" disabled={busy} onClick={close}>取消</button>
          <button className={action === "revoke" ? "credential-danger" : "en-fast-primary"} type="submit" disabled={busy}>
            {busy ? "正在提交…" : `确认${labels[action]}`}
          </button>
        </footer>
      </form>
    </Overlay>
    {organizationOpen && <OrganizationSelectionDialog title="选择装机密钥的目标设备组织" target={target} allowProjectRoot={false}
      selectable={validOrganizationOverride} common={{ scopeGeneration: session.version, reportAccessFailure }}
      close={() => setOrganizationOpen(false)} confirm={node => {
        if (!validOrganizationOverride(node)) return;
        const pair = node.path.at(-1);
        setTarget(node);
        setLabelKey(pair.key);
        setLabelValue(pair.value);
        setOrganizationOpen(false);
      }}/>}
  </>;
}

function writeBody(form, intent) {
  const value = name => String(form.get(name) ?? "").trim();
  const reason = value("reason");
  if (intent.action !== "create" && !reason) return null;
  if (intent.action === "revoke") return { reason };
  const id = value("id"), labelKey = value("label_key"), labelValue = value("label_value");
  const ttl = Number(value("ttl_hours")), max = Number(value("max_enrollments"));
  if (id && (!/^[A-Za-z0-9._-]{1,128}$/.test(id) || id === "." || id === ".." || id === intent.row?.id) ||
      !Number.isInteger(ttl) || ttl < 1 || ttl > 8760 || !Number.isInteger(max) || max < 0 || max > 2147483647 ||
      Boolean(labelKey) !== Boolean(labelValue)) return null;
  return { id, ttl_seconds: ttl * 3600, max_enrollments: max, batch_label: value("batch_label"),
    label_key: labelKey, label_value: labelValue, require_approval: form.has("require_approval"), ...(reason && { reason }) };
}

export function EnrollmentCredentials({ params, session, changeURL, reportAccessFailure }) {
  const filters = enrollmentFilters(params, credentialFilterKeys);
  const catalog = usePagedCollection({ listKey: "installer-key-catalog", filters, source: readCredentialCatalog,
    scopeGeneration: session.version });
  const canManage = enrollmentPermissions(session.identity, catalog.data?.canWrite).manageKeys;
  const [position, setPosition] = useState({ page: 1, pageSize: 10 });
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("");
  const [intent, setIntent] = useState(null);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [audit, setAudit] = useState(null);
  const [hasReceipt, setHasReceipt] = useState(false);
  const [busy, setBusy] = useState(false);
  const [writeSucceeded, setWriteSucceeded] = useState(false);
  const [vault] = useState(createReceiptVault);
  const writing = useRef(null);
  const refreshCatalog = useRef(catalog.retry);
  refreshCatalog.current = catalog.retry;
  const clearReceipt = useCallback(() => { vault.clear(); setHasReceipt(false); }, [vault]);

  useLayoutEffect(() => {
    function conceal() { flushSync(clearReceipt); }
    function visibility() { if (document.visibilityState === "hidden") conceal(); }
    function refocus() {
      if (document.visibilityState === "hidden" || writing.current) return;
      conceal();
      refreshCatalog.current();
    }
    addEventListener("blur", conceal);
    addEventListener("focus", refocus);
    addEventListener("pagehide", conceal);
    document.addEventListener("visibilitychange", visibility);
    return () => {
      writing.current?.abort();
      vault.clear();
      removeEventListener("blur", conceal);
      removeEventListener("focus", refocus);
      removeEventListener("pagehide", conceal);
      document.removeEventListener("visibilitychange", visibility);
    };
  }, [clearReceipt, vault]);

  useEffect(() => {
    if (catalog.error?.status === 401 || catalog.error?.status === 403) {
      clearReceipt();
      reportAccessFailure?.(catalog.error.status);
    }
  }, [catalog.error, reportAccessFailure, clearReceipt]);

  function open(action, row) {
    if (!canManage || writing.current) return;
    clearReceipt();
    setError("");
    setNotice("");
    setWriteSucceeded(false);
    setIntent({ action, row });
  }

  async function submit(form) {
    if (!canManage || !intent || writing.current) return;
    const body = writeBody(form, intent);
    if (!body) {
      setError("请核对新密钥 ID、有效期和次数上限，并成对填写注册标签。");
      return;
    }
    clearReceipt();
    setBusy(true);
    setError("");
    const ticket = vault.ticket();
    const controller = new AbortController();
    writing.current = controller;
    try {
      const { action, row } = intent;
      const { result } = await writeCredential(action, row?.id, body, controller.signal);
      if (controller.signal.aborted) return;
      let message = `${labels[action]}装机密钥完成。`;
      if (action === "revoke") {
        if (result.revoked !== true || result.id !== row.id) throw new Error("密钥吊销响应无法验证。");
      } else {
        const receipt = installerKeyReceipt(result, { oldId: action === "rotate" ? row.id : undefined });
        if (!receipt) throw new Error("一次性回执响应无法验证。");
        if (vault.publish(ticket, receipt)) setHasReceipt(true);
        else message += "一次性回执已因页面失焦清空。";
      }
      setIntent(null);
      setNotice(message);
      setWriteSucceeded(true);
      setPosition(current => ({ ...current, page: 1 }));
      catalog.retry();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure.status === 401 || failure.status === 403) {
        clearReceipt();
        reportAccessFailure?.(failure.status);
      } else if (failure.status === 400) {
        setError("表单未通过校验，请核对密钥 ID、有效期、配额和处理原因。");
      } else {
        setIntent(null);
        setNotice(failure.status === 404 ? "密钥已不存在或已吊销，请核对刷新后的状态。" :
          "暂无法确认处理结果。请核对刷新后的密钥列表，再决定是否操作。");
        catalog.retry();
      }
    } finally {
      if (!controller.signal.aborted) {
        writing.current = null;
        setBusy(false);
      }
    }
  }

  const columns = [
    { key: "id", header: "密钥 ID", renderCell: row => <strong className="credential-key-id"><AtomicText value={row.id}/></strong> },
    { key: "batch_label", header: "注册标签与批次", renderCell: row => <div className="credential-cell">
      <AtomicText value={row.label_key && row.label_value ? `${row.label_key}=${row.label_value}` : "—"} copyable={false}/>
      {row.batch_label && <small title={row.batch_label}>{row.batch_label}</small>}</div> },
    { key: "require_approval", header: "审批策略", atomic: true, renderCell: row => <span
      className={`shared-status shared-status--${row.require_approval ? "warning" : "info"}`}>
      <span className="shared-status-dot" aria-hidden="true"/>{row.require_approval ? "需审批" : "自动通过"}
    </span> },
    { key: "enroll_count", header: "已注册 / 上限", atomic: true, renderCell: row => <code>{row.enroll_count} / {row.max_enrollments || "不限"}</code> },
    { key: "expires_at", header: "到期时间", atomic: true, renderCell: row => <KeyExpiry value={row.expires_at}/> },
    { key: "status", header: "状态", atomic: true, renderCell: row => <StatusBadge domain="credential" status={row.status}/> },
    { key: "actions", header: "操作", atomic: true, renderCell: row => <div className="credential-actions">
      {canManage && !row.revoked && <button type="button" onClick={() => open("rotate", row)}>轮换</button>}
      <button type="button" onClick={() => { clearReceipt(); setAudit(row.id); }}>审计</button>
      {canManage && !row.revoked && <button className="credential-danger" type="button" onClick={() => open("revoke", row)}>吊销</button>}
    </div> },
  ];
  const keyword = query.trim().toLocaleLowerCase();
  const records = catalog.items.filter(row => (!status || row.status === status) && (!keyword ||
    [row.id, row.batch_label, row.label_key, row.label_value].some(value =>
      typeof value === "string" && value.toLocaleLowerCase().includes(keyword))));
  const currentPage = Math.min(position.page, Math.max(1, Math.ceil(records.length / position.pageSize)));
  const first = (currentPage - 1) * position.pageSize;
  function applyLocalFilter(setter, value) {
    setter(value);
    setPosition(previous => ({ ...previous, page: 1 }));
  }

  return <section className="credential-page" aria-labelledby="credential-title">
    <div className="credential-scenario">
      <KeyRound size={17} aria-hidden="true"/>
      <p>用于工厂预装镜像、无屏终端或自动化脚本写入 <code>config.json</code> 后首次入网。获批后，终端将换发并保存单设备专属令牌。吊销密钥只停止新注册。</p>
      <a className="credential-button" href={consoleHref("enrollment", "fast")}>
        <ArrowRight size={14} aria-hidden="true"/>快速装机（/setup + 安全码）
      </a>
    </div>
    <section className="panel credential-card" aria-label="自动化装机密钥列表">
      <header className="credential-heading"><h2 id="credential-title">自动化装机密钥</h2>
        {canManage && <button type="button" className="credential-button credential-primary" disabled={busy} onClick={() => open("create")}>
          <Plus size={15} aria-hidden="true"/>创建装机密钥
        </button>}
      </header>
      <div className="credential-filters">
        <input type="search" aria-label="搜索装机密钥" placeholder="搜索已载入的密钥 ID、批次或注册标签" maxLength={256}
          value={query} onChange={event => applyLocalFilter(setQuery, event.target.value)}/>
        <RoundSelect label="装机密钥状态" value={status} className="credential-status-filter"
          options={statusOptions.filter(option => option.value !== "revoked" || filters.include_revoked === "true")}
          onChange={value => applyLocalFilter(setStatus, value)}/>
      </div>
      <details className="credential-label-fields" open={credentialFilterKeys.some(key => filters[key]) || undefined}>
        <summary>高级筛选</summary>
        <form className="credential-filters credential-advanced" aria-label="装机密钥筛选" onSubmit={event => {
          event.preventDefault();
          const form = new FormData(event.currentTarget);
          const values = enrollmentFilters(Object.fromEntries(Array.from(form, ([key, value]) => [key, value.trim()])), credentialFilterKeys);
          const href = consoleHref("enrollment", "credentials", values);
          if (href) changeURL(href);
          else setNotice("筛选字段超出允许范围，请核对后重试。");
        }}>
          {fields.map(([key, label]) => <label key={key} className="shared-picker-field"><span>{label}</span>
            <input name={key} defaultValue={filters[key] || ""} maxLength={256}/></label>)}
          <label className="enrollment-checkbox"><input name="include_revoked" value="true" type="checkbox"
            defaultChecked={filters.include_revoked === "true"}/>显示已吊销</label>
          <button type="submit" className="credential-button">筛选</button>
        </form>
      </details>
      {catalog.total >= credentialReadLimit && <p className="shared-notice">当前最多显示最近 {credentialReadLimit} 条密钥，可缩小筛选范围。</p>}
      {notice && <p role="status" className="shared-notice">{notice}</p>}
      {writeSucceeded && catalog.error && <p role="alert" className="shared-notice shared-notice--error">写入已成功，列表刷新失败。请重试读取以核对状态。</p>}
      <DataTable name="装机密钥" columns={columns} rows={records.slice(first, first + position.pageSize)} loading={catalog.loading}
        error={catalog.error} onRetry={catalog.retry} empty="当前筛选范围暂无装机密钥。" showEmptyTable/>
      {catalog.data && <Pagination listKey="装机密钥" numbered page={currentPage} pageSize={position.pageSize}
        total={records.length} onChange={setPosition}/>}
    </section>
    {intent && <KeyActionDialog {...{ intent, busy, error, submit, session, reportAccessFailure }} close={() => { if (!busy) setIntent(null); }}/>}
    {audit && <KeyAudit id={audit} session={session} close={() => setAudit(null)} reportAccessFailure={reportAccessFailure}/>}
    {hasReceipt && <InstallerKeyReceipt vault={vault} close={clearReceipt}/>}
  </section>;
}
