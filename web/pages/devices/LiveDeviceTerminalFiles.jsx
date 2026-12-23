import { hasDeviceAction } from "../../shell/capabilities.mjs";
import React, { useCallback, useEffect, useRef, useState } from "react";
import { Download, Send, Shield } from "lucide-react";
import { DataTable } from "../../shared/DataTable.jsx";
import { Overlay, useOverlayActive } from "../../shared/OverlayHost.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { usePagedCollection } from "../../shared/usePagedCollection.mjs";
import { readDeviceTerminalPolicies } from "../../terminal-policy-client.mjs";
import {
  canListTerminalFiles, canPullAccessFailure, pullReasonError, readTerminalFileListing,
  shouldResetListing, startTerminalFileListing, startTerminalFilePull, terminalFileError,
} from "../../terminal-file-client.mjs";
import { terminalFileRecordCache, terminalFileScopeKey } from "../../terminal-file-polling.mjs";
import { useTerminalFileAction, useTerminalFileClock, useTerminalFileQuery } from "../../useTerminalFileQuery.mjs";
import { LiveTerminalFileRecords } from "../LiveTerminalFileRecords.jsx";
import { MB, previewSize } from "./terminal-file-preview.mjs";
import "./device-terminal-files.css";

const firstPage = { page: 1, pageSize: 10 };
const pendingListing = status => status === "queued" || status === "reading";
const maximumEntries = 50;
const fileTime = value => value ? new Date(value).toLocaleString("zh-CN", { hour12: false }) : "—";
const ruleSummary = rule => `${rule.maxMB} MB · 留存 ${rule.retentionHours} 小时`;

function PullConfirmation({ device, rule, entries, total, onClose, onSubmit, busy, requestError }) {
  const reasonInput = useRef(null);
  const forceZIP = entries.length > 1;
  const [zip, setZIP] = useState(forceZIP);
  const [reason, setReason] = useState("");
  const [validation, setValidation] = useState("");
  const submit = event => {
    event.preventDefault();
    const error = pullReasonError(reason);
    setValidation(error);
    if (error) reasonInput.current?.focus();
    else onSubmit({ zip: forceZIP || zip, reason: reason.trim() });
  };
  return <Overlay open preventOutside title="发起拉取" subtitle="确认目标、白名单规则与拉取原因。"
    className="dd-file-dialog" onClose={onClose} initialFocusRef={reasonInput}>
    <form onSubmit={submit}>
      <div className="dd-file-summary">
        <strong>{device.name || device.id} · {device.id}</strong>
        <span>{rule.name} · {previewSize(total)} / {rule.maxMB} MB</span>
      </div>
      <ul className="terminal-pull-audit dd-file-confirm-list">
        {entries.map(entry => <li key={entry.id}><span>{entry.name}</span><code>{previewSize(entry.bytes)}</code></li>)}
      </ul>
      <label className="dd-file-check"><input type="checkbox" checked={forceZIP || zip} disabled={forceZIP || busy}
        onChange={event => setZIP(event.target.checked)}/>自动打包为 ZIP</label>
      {forceZIP && <p className="dd-file-muted">多文件拉取统一打包为一个 ZIP 文件。</p>}
      <label className="dd-file-cause"><span>拉取原因（留审计）</span>
        <textarea ref={reasonInput} rows={3} maxLength={480} required disabled={busy} value={reason}
          aria-invalid={Boolean(validation)} onChange={event => {
            setReason(event.target.value);
            setValidation("");
          }}/>
      </label>
      {(validation || requestError) && <p className="dd-file-error" role="alert">{validation || requestError}</p>}
      <footer className="terminal-pull-footer">
        <button type="button" className="terminal-pull-secondary" onClick={onClose}>取消</button>
        <button type="submit" className="terminal-pull-primary" disabled={busy}><Send size={15} aria-hidden="true"/>确认拉取</button>
      </footer>
    </form>
  </Overlay>;
}

export function LiveDeviceTerminalFiles({ device, session, canWrite, reportAccessFailure }) {
  const scope = terminalFileScopeKey(session);
  const [policyID, setPolicyID] = useState("");
  const [query, setQuery] = useState("");
  const [listing, setListing] = useState(null);
  const [selected, setSelected] = useState(() => new Set());
  const [page, setPage] = useState(firstPage);
  const [confirmation, setConfirmation] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [submitError, setSubmitError] = useState("");
  const [notice, setNotice] = useState("");
  const lastListingAttempt = useRef(null);
  const lastPullAttempt = useRef(null);
  const overlay = useOverlayActive();
  const capability = canListTerminalFiles(device, canWrite);
  const source = useCallback(({ page, pageSize, targetId }, signal) =>
    readDeviceTerminalPolicies(targetId, { page, pageSize }, signal), []);
  const policies = usePagedCollection({ source, targetId: device.id, scopeGeneration: session.version,
    enabled: hasDeviceAction(session.identity, device, "terminal_policy.applicable.read") });
  const policy = policies.items.find(row => row.id === policyID) ?? policies.items[0];
  const epoch = JSON.stringify([scope, device.id, policy?.id, policy?.revision, query, capability]);
  const currentListing = listing?.epoch === epoch ? listing : null;

  function clearDirectory() {
    setListing(null);
    setSelected(new Set());
    setPage(firstPage);
    setConfirmation(false);
  }

  function accessFailure(failure) {
    if (canPullAccessFailure(failure)) reportAccessFailure?.(failure.status);
  }

  useEffect(() => {
    if (policies.error) accessFailure(policies.error);
  }, [policies.error]);

  const request = useTerminalFileAction(epoch, accessFailure);
  const now = useTerminalFileClock(request.visible);
  useEffect(() => {
    setBusy(false);
    if (!request.visible) {
      setSelected(new Set());
      setConfirmation(false);
    }
  }, [epoch, request.visible]);

  function reset(failure) {
    if (!shouldResetListing(failure)) return false;
    setError(failure.message);
    clearDirectory();
    if (["POLICY_REVISION_CHANGED", "TERMINAL_FILE_POLICY_NOT_FOUND"].includes(failure.code)) policies.retry();
    return true;
  }

  const results = useTerminalFileQuery(currentListing && capability ? JSON.stringify([epoch, currentListing.id]) : null, {
    read: signal => readTerminalFileListing(device.id, currentListing.id, policy, signal)
      .then(value => ({ ...value, wallTime: Date.now() })),
    active: result => pendingListing(result.status),
    expiry: (result, clock, ignored) => result.status === "ready" && !ignored.has(result.id) ?
      { key: result.id, delay: Math.max(0, result.expiresAt - result.wallTime - (clock - result.receivedAt)) } : null,
    blocked: confirmation || overlay,
    onError: failure => { accessFailure(failure); reset(failure); },
  });
  const listingData = results.data;
  const liveListing = () => listingData?.status === "ready" && listingData.expiresAt > Date.now();
  const withinTTL = listingData?.status === "ready" &&
    listingData.expiresAt > listingData.wallTime + Math.max(0, now - listingData.receivedAt);
  const entries = withinTTL ? listingData.entries : [];
  const chosen = entries.filter(entry => selected.has(entry.id));
  const total = chosen.reduce((size, entry) => Math.min(Number.MAX_SAFE_INTEGER, size + entry.bytes), 0);
  const overLimit = total > (policy?.maxMB ?? 0) * MB;
  const canPull = capability && chosen.length > 0 && chosen.length <= maximumEntries && !overLimit;

  useEffect(() => {
    if (confirmation && (!withinTTL || !canPull)) setConfirmation(false);
  }, [confirmation, withinTTL, canPull]);

  function choosePolicy(id) {
    if (policy?.id === id) return;
    request.abort();
    clearDirectory();
    setPolicyID(id);
    setError("");
    setNotice("");
  }

  function select(entry, checked) {
    setSelected(previous => {
      const next = new Set(previous);
      if (checked && next.size < maximumEntries) next.add(entry.id);
      if (!checked) next.delete(entry.id);
      return next;
    });
  }

  function attempt(ref, signature) {
    if (ref.current?.signature !== signature) ref.current = { signature, key: crypto.randomUUID() };
    return ref.current.key;
  }

  function list(event) {
    event.preventDefault();
    if (!capability || !policy || busy || pendingListing(listingData?.status)) return;
    clearDirectory();
    setBusy(true);
    setNotice("");
    setError("");
    const key = attempt(lastListingAttempt, JSON.stringify([scope, device.id, policy.id, policy.revision, query.trim()]));
    void request.run(signal => startTerminalFileListing(device.id, { policyID: policy.id, query, key }, signal), value => {
      setBusy(false);
      lastListingAttempt.current = null;
      setListing({ ...value, epoch });
    }, failure => {
      setBusy(false);
      if (!reset(failure)) setError(failure.message);
    });
  }

  function closeConfirmation() {
    request.abort();
    setBusy(false);
    setConfirmation(false);
    setSubmitError("");
  }

  function pull({ zip, reason }) {
    if (busy || !canPull || !currentListing || !liveListing()) return;
    const entryIDs = chosen.map(entry => entry.id).sort();
    const data = { policyID: policy.id, listingID: currentListing.id, entryIDs, zip, reason };
    const key = attempt(lastPullAttempt, JSON.stringify([epoch, data]));
    setBusy(true);
    setSubmitError("");
    void request.run(signal => startTerminalFilePull(device.id, { ...data, key }, signal), value => {
      lastPullAttempt.current = null;
      closeConfirmation();
      setSelected(new Set());
      setNotice("已登记拉取作业。");
      terminalFileRecordCache.invalidate(scope, value.id);
    }, failure => {
      setBusy(false);
      if (!reset(failure)) setSubmitError(failure.message);
    });
  }

  const columns = [
    { key: "selected", header: "选择", renderCell: entry => <input type="checkbox" aria-label={`选择 ${entry.name}`}
      disabled={!capability || selected.size >= maximumEntries && !selected.has(entry.id)}
      checked={selected.has(entry.id)} onChange={event => select(entry, event.target.checked)}/> },
    { key: "name", header: "文件名", renderCell: entry => <span title={entry.name}>{entry.name}</span> },
    { key: "size", header: "大小", renderCell: entry => previewSize(entry.bytes) },
    { key: "modified", header: "修改时间", renderCell: entry => <code>{fileTime(entry.modifiedAt)}</code> },
  ];
  const policyColumns = [
    { key: "name", header: "规则名称", renderCell: rule => <button type="button" className="dd-file-button" title={rule.name} aria-pressed={rule.id === policy?.id}
      onClick={() => choosePolicy(rule.id)}>{rule.name}</button> },
    { key: "extensions", header: "允许扩展名", renderCell: rule => rule.extensions.join("、") },
    { key: "limits", header: "单次上限 / 留存", renderCell: rule => ruleSummary(rule) },
  ];
  const listingPending = currentListing && (!listingData && !results.error || pendingListing(listingData?.status));
  const listingMessage = listingData?.status === "failed" ? terminalFileError(listingData.errorCode, "终端未能完成目录列举。") :
    listingData?.status === "expired" || listingData?.status === "ready" && !withinTTL ? "目录会话已过期，请重新列举。" : "";

  return <div className="dd-file-pane">
    <div className="dd-file-notice terminal-pull-info"><Shield size={17} aria-hidden="true"/>
      <p>仅允许拉取白名单目录中的只读文件，每次拉取均写入审计。</p>
    </div>
    <section className="panel terminal-pull-card dd-file-source" aria-labelledby="dd-file-allowlist">
      <header><h2 id="dd-file-allowlist">白名单文件</h2></header>
      <div className="dd-file-policies">
        <DataTable name="适用的拉取白名单策略" rows={policies.items} columns={policyColumns} showEmptyTable
          loading={policies.loading} error={policies.error} onRetry={policies.retry} empty="此设备当前没有适用的启用策略。"/>
      </div>
      {policies.total > policies.pageSize && <Pagination listKey="适用的拉取白名单策略" page={policies.page}
        pageSize={policies.pageSize} total={policies.total} onChange={next => {
          request.abort();
          clearDirectory();
          policies.changePage(next);
        }}/>}
      {!canWrite ? <p className="dd-file-muted">当前权限仅可查看适用规则与拉取记录。</p> :
        !capability ? <p className="dd-file-muted">{device.status === "online" ?
          "此终端未声明受控文件拉取能力。" : "设备离线，恢复连接后可列举文件。"}</p> : policy && <>
          <form className="dd-file-tools" onSubmit={list}>
            <input type="search" aria-label="筛选白名单文件" placeholder="关键词或 *.log" maxLength={100} value={query}
              onChange={event => {
                request.abort();
                clearDirectory();
                setError("");
                setQuery(event.target.value);
              }}/>
            <button className="dd-file-button" type="submit" disabled={busy || Boolean(listingPending)}>列举文件</button>
          </form>
          {listingPending && <p className="dd-file-muted" role="status">等待终端返回白名单文件…</p>}
          {listingMessage && <p className="dd-file-muted" role="status">{listingMessage}</p>}
          {error && <p className="dd-file-error" role="alert">{error}</p>}
          {!error && results.error && !results.stale && <div className="dd-file-tools" role="alert">
            <span>{results.error.message}</span><button className="dd-file-button" type="button" onClick={results.refresh}>重试</button>
          </div>}
          {results.stale && <p className="dd-file-muted" role="status">暂未取得最新目录状态。</p>}
          {withinTTL && <>
            {listingData.truncated && <p className="dd-file-muted" role="status">条目数已达上限，请缩小筛选范围。</p>}
            <div className="dd-file-entries">
              <DataTable name="白名单文件" columns={columns} rows={entries.slice((page.page - 1) * page.pageSize, page.page * page.pageSize)}
                showEmptyTable empty="暂无匹配文件。"/>
            </div>
            {!!entries.length && <Pagination numbered listKey="白名单文件" {...page} total={entries.length} onChange={setPage}/>}
            <div className="dd-file-select-summary">
              <span className={overLimit ? "dd-file-error" : "dd-file-muted"}>已选 {chosen.length} 项 · {previewSize(total)}
                {overLimit && ` · 超出 ${policy.maxMB} MB 上限`}</span>
              <button type="button" className="dd-file-button dd-file-button-primary" disabled={!canPull || busy}
                onClick={() => { if (liveListing()) setConfirmation(true); }}><Download size={15} aria-hidden="true"/>发起拉取</button>
            </div>
          </>}
        </>}
    </section>
    {notice && <p className="terminal-pull-notice" role="status">{notice}</p>}
    <LiveTerminalFileRecords {...{ session, reportAccessFailure }} deviceID={device.id} blocked={confirmation}/>
    {confirmation && policy && canPull && <PullConfirmation {...{ device, rule: policy, entries: chosen, total, busy }}
      onClose={closeConfirmation} onSubmit={pull} requestError={submitError}/>}
  </div>;
}
