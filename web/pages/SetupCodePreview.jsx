import React, { useEffect, useRef, useState } from "react";
import { ListTree, Plus } from "lucide-react";
import { AtomicText } from "../shared/AtomicText.jsx";
import { artifactMismatchReasons, loadFileCatalog } from "../shared/file-catalog-client.mjs";
import { Overlay } from "../shared/OverlayHost.jsx";
import { Pagination } from "../shared/Pagination.jsx";
import { RoundSelect, selectOptions } from "../shared/RoundSelect.jsx";
import { DEVICE_PLATFORMS } from "../shared/organization-client.mjs";
import { usePagedCollection } from "../shared/usePagedCollection.mjs";
import { consoleHref } from "../shell/route.mjs";
import { OrganizationSelectionDialog } from "./OrganizationSelectionDialog.jsx";
import { SetupKitUpload } from "./SetupKitUpload.jsx";
import { issueSetupCode, loadSetupKits, setupCanAuto, setupIssuePayload, validSetupOrganization } from "./setup-client.mjs";
import "./enrollment.css";

const packageModes = { auto: "按终端系统自动匹配（推荐）", single: "指定单一装机包" };
const platforms = ["windows", "macos", "linux", "android"];
const purpose = "installer_bundle";
const organizationName = node => node?.path.map(item => item.value).join(" / ") || node?.name;

function fileSize(bytes) {
  if (bytes >= 1048576) return (bytes / 1048576).toFixed(1) + " MB";
  if (bytes >= 1024) return (bytes / 1024).toFixed(1) + " KB";
  return bytes + " B";
}

function SingleSetupKit({ target, file, onPick, common, live }) {
  const catalog = usePagedCollection({
    listKey: "setup-kit-preview", scopeGeneration: common.scopeGeneration,
    targetId: target?.id, enabled: !!target, source: live ? loadSetupKits : loadFileCatalog, filters: { purpose },
  });
  const failure = catalog.error?.status;
  const { reportAccessFailure } = common;
  useEffect(() => {
    if (failure === 401 || failure === 403) reportAccessFailure?.(failure);
  }, [failure, reportAccessFailure]);
  const requirement = { purpose, targetScope: { labels: target?.path, requireOrganizationMatch: true } };
  const kits = live ? catalog.items : catalog.items.filter(row => artifactMismatchReasons(row, requirement).length === 0);
  const active = failure === 401 || failure === 403 ? null : file;
  const options = active && !kits.some(row => row.file_id === active.file_id) ? [active, ...kits] : kits;
  const pages = catalog.page > 1 || catalog.total > catalog.pageSize;
  return <>
    <div className="en-fast-kit-select">
      <RoundSelect label="指定装机包" value={active?.file_id ?? ""} disabled={!target || catalog.loading || !!catalog.error || !options.length}
        onChange={id => onPick(options.find(row => row.file_id === id) ?? null)}
        options={[{ value: "", label: "请选择装机包" }, ...options.map(row => ({
          value: row.file_id, label: `${row.file_name} · ${row.artifact_version || "版本未登记"}`,
        }))]}/>
    </div>
    {!target && <small className="en-fast-intro">请先选择目标设备组织。</small>}
    {catalog.loading && <small className="en-fast-intro" role="status">正在读取装机套件…</small>}
    {catalog.error && <div className="en-fast-kit-actions" role="alert">暂无法读取装机套件。
      <button type="button" onClick={catalog.retry}>重试</button>
    </div>}
    {target && !catalog.loading && !catalog.error && !kits.length &&
      <small className="en-fast-intro" role="status">{pages ? "本页没有适用装机包，可继续翻页查找。" : "当前组织暂无可选装机包。"}</small>}
    {pages && <Pagination listKey="装机套件" compact page={catalog.page} pageSize={catalog.pageSize} total={catalog.total}
      disabled={catalog.loading} onChange={catalog.changePage}/>}
    {active && <dl className="en-fast-kit-summary" aria-label="已选装机包">
      <div><dt>版本 / 大小</dt><dd>{active.artifact_version || "版本未登记"} · {fileSize(active.file_size)}</dd></div>
      <div><dt>SHA-256</dt><dd><AtomicText value={active.sha256} copyLabel="复制完整 SHA-256"/></dd></div>
    </dl>}
  </>;
}

export function SetupCodePreview({ session, close, reportAccessFailure, showCredentials, live = false, onIssued }) {
  const [target, setTarget] = useState(null);
  const [file, setFile] = useState(null);
  const [mode, setMode] = useState("auto");
  const [approval, setApproval] = useState("manual");
  const [ttl, setTTL] = useState(live ? "15" : "30");
  const [quota, setQuota] = useState("8");
  const [organizationOpen, setOrganizationOpen] = useState(false);
  const [uploadOpen, setUploadOpen] = useState(false);
  const [catalogRevision, setCatalogRevision] = useState(0);
  const [uploadNotice, setUploadNotice] = useState("");
  const [autoKits, setAutoKits] = useState(null);
  const [kitError, setKitError] = useState(false);
  const [receipt, setReceipt] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const writing = useRef(null);
  const finish = useRef(null);
  const common = { scopeGeneration: session.version, reportAccessFailure };
  const canAuto = !live || setupCanAuto(session.identity);
  const payload = live && setupIssuePayload({ target, file, mode, approval, ttl: Number(ttl), quota: Number(quota), identity: session.identity });
  const ready = !!payload && (mode !== "auto" || autoKits?.some(Boolean)) && !busy && !uncertain;

  useEffect(() => () => writing.current?.abort(), []);
  useEffect(() => {
    if (!live || !target || mode !== "auto") return;
    const controller = new AbortController();
    setAutoKits(null);
    setKitError(false);
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(8000)]);
    Promise.all(platforms.map(platform => loadSetupKits({ targetId: target.id, filters: { platform } }, signal))).then(results => {
      if (!controller.signal.aborted) setAutoKits(results.map(result => result.items[0] ?? null));
    }, failure => {
      if (!controller.signal.aborted) {
        setKitError(true);
        if (failure.status === 401 || failure.status === 403) reportAccessFailure?.(failure.status);
      }
    });
    return () => controller.abort();
  }, [live, target, mode, catalogRevision, reportAccessFailure]);

  function chooseTarget(node) {
    if (node?.id !== target?.id) {
      setTarget(node);
      setFile(null);
      setUploadNotice("");
      setAutoKits(null);
    }
    setOrganizationOpen(false);
  }

  function uploadSaved(record) {
    setUploadOpen(false);
    setCatalogRevision(previous => previous + 1);
    const matches = target && artifactMismatchReasons(record, {
      purpose, targetScope: { labels: target.path, requireOrganizationMatch: true },
    }).length === 0;
    if (matches) {
      setMode("single");
      setFile(record);
    }
    setUploadNotice(matches ? "装机包已入库并选中。" :
      "装机包已入库。选择适用的目标设备组织后，可在装机包列表中选用。");
  }

  async function issue(event) {
    event.preventDefault();
    if (!ready || writing.current) return;
    const controller = new AbortController();
    writing.current = controller;
    setBusy(true);
    setError("");
    try {
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]);
      const result = await issueSetupCode(payload, signal);
      if (controller.signal.aborted) return;
      setReceipt(result);
      onIssued?.();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure.status === 401) reportAccessFailure?.(401);
      if (!failure.status || failure.status >= 500) {
        setUncertain(true);
        setError("无法确认签发结果。关闭后请刷新安全码列表核对，再决定是否重新签发。");
      } else setError("签发未完成。请重新核对装机包、组织和当前授权。");
    } finally {
      if (!controller.signal.aborted) { writing.current = null; setBusy(false); }
    }
  }

  if (receipt) return <Overlay open title="装机安全码已签发" subtitle="安全码明文仅在此处显示一次。"
    className="en-fast-dialog" initialFocusRef={finish} onClose={close}>
    <div className="en-fast-form">
      <dl className="en-fast-kit-summary">
        <div><dt>装机安全码</dt><dd><AtomicText value={receipt.code} copyLabel="复制装机安全码"/></dd></div>
        <div><dt>现场入口</dt><dd><a href="/setup" target="_blank" rel="noopener noreferrer">/setup</a></dd></div>
        <div><dt>有效期</dt><dd><time dateTime={receipt.expiresAt}>{new Date(receipt.expiresAt).toLocaleString("zh-CN")}</time></dd></div>
      </dl>
      <p className="en-fast-intro">请仅向本次装机的受权人员提供安全码。关闭后无法再次查看明文。</p>
    </div>
    <footer className="en-fast-footer"><button ref={finish} type="button" onClick={close}>完成</button></footer>
  </Overlay>;

  return <>
    <Overlay open title="生成装机安全码" subtitle="为目标设备组织选择套件及审批策略。"
      className="en-fast-dialog" onClose={() => { if (!busy) close(); }}>
      <form onSubmit={issue} aria-busy={busy}>
      <div className="en-fast-form">
        <div className="en-fast-field">
          <span>目标设备组织</span>
          <button className="en-fast-org-select" type="button" aria-haspopup="dialog" disabled={busy || uncertain}
            onClick={() => setOrganizationOpen(true)}><ListTree size={16} aria-hidden="true"/>
            {organizationName(target) || "请选择目标设备组织"}
          </button>
          <small className="en-fast-intro">{live ? "批准时归入目标节点，真实认证首跳后装机完成。" : "终端首次心跳后自动归入该节点。"}</small>
        </div>
        <div className="en-fast-field">
          <span>装机安装包</span>
          <div className="en-fast-kit-modes" role="group" aria-label="装机包匹配方式">
            {Object.entries(packageModes).map(([value, label]) => <button key={value} type="button" disabled={busy || uncertain}
              aria-pressed={mode === value} onClick={() => setMode(value)}>{label}</button>)}
          </div>
          {mode === "auto" ? <ul className="en-fast-kit-list" aria-label="装机套件平台">
            {platforms.map((platform, index) => {
              const kit = autoKits?.[index];
              const fallback = live ? target && !autoKits && !kitError ? "正在读取…" : "暂无匹配套件" :
                target ? "等待自动匹配能力开放" : "暂无匹配套件";
              return <li key={platform}><span>{DEVICE_PLATFORMS[platform]}</span>
                <strong title={kit?.file_name}>{kit?.file_name ?? fallback}</strong><code>{kit?.artifact_version ?? "—"}</code></li>;
            })}
          </ul> : <SingleSetupKit key={catalogRevision} {...{ target, file, common, live }} onPick={setFile}/>}
          <div className="en-fast-kit-actions">
            <button type="button" aria-haspopup="dialog" disabled={busy || uncertain} onClick={() => {
              setUploadNotice("");
              setUploadOpen(true);
            }}><Plus size={15} aria-hidden="true"/>上传新装机包</button>
          </div>
          {kitError && mode === "auto" && <p className="en-fast-intro" role="alert">无法核对装机包。 <button type="button"
            onClick={() => setCatalogRevision(value => value + 1)}>重试</button></p>}
          {uploadNotice && <p className="en-fast-intro" role="status">{uploadNotice}</p>}
        </div>
        <div className="en-fast-grid">
          <label className="en-fast-field">审批策略
            <RoundSelect label="审批策略" value={approval} onChange={setApproval} disabled={busy || uncertain}
              options={selectOptions(canAuto ? { manual: "需人工审批", auto: "自动批准" } : { manual: "需人工审批" })}/>
          </label>
          <label className="en-fast-field">有效期（分钟）
            <input type="number" min="1" max="60" required value={ttl} disabled={busy || uncertain} onChange={event => setTTL(event.target.value)}/>
          </label>
          <label className="en-fast-field">使用次数配额
            <input type="number" min="1" max="100" required value={quota} disabled={busy || uncertain} onChange={event => setQuota(event.target.value)}/>
          </label>
        </div>
        {error && <p role="alert" className="shared-notice shared-notice--error">{error}</p>}
        {!live && <div className="en-fast-note" id="en-fast-availability">
          <p>当前后端不签发临时安全码。自动匹配及 <code>/setup</code> 将随 Phase 2 开放。</p>
          <div className="en-fast-kit-actions">
            <a href={consoleHref("enrollment", "fast")}>查看快速装机规划</a>
            {showCredentials && <a href={consoleHref("enrollment", "credentials")}>前往自动化装机密钥</a>}
          </div>
        </div>}
      </div>
      <footer className="en-fast-footer">
        <button type="button" onClick={close} disabled={busy}>{uncertain ? "关闭" : "取消"}</button>
        <button type="submit" className="en-fast-primary" aria-describedby={live ? undefined : "en-fast-availability"}
          disabled={!ready}>{busy ? "正在签发…" : "确认生成"}</button>
      </footer>
      </form>
    </Overlay>
    {organizationOpen && <OrganizationSelectionDialog {...{ target, common }} allowProjectRoot={!live}
      selectable={live ? validSetupOrganization : undefined}
      close={() => setOrganizationOpen(false)} confirm={chooseTarget}/>}
    {uploadOpen && <SetupKitUpload identity={session.identity} {...{ target, common, live }} canWrite={live}
      OrganizationDialog={OrganizationSelectionDialog} close={() => setUploadOpen(false)} saved={uploadSaved}/>}
  </>;
}
