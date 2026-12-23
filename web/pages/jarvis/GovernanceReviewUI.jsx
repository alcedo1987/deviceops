import { hasAction } from "../../shell/capabilities.mjs";
import React, { useEffect, useRef, useState } from "react";
import { DataTable } from "../../shared/DataTable.jsx";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { RoundSelect } from "../../shared/RoundSelect.jsx";
import { governanceError } from "./governance-review.mjs";

export const canGovern = (session, domain) => hasAction(session.identity, "governance." + domain + ".write");

export function useReviewAccess(error, report) {
  useEffect(() => {
    if (error?.status === 401 || error?.status === 403) report?.(error.status);
  }, [error, report]);
}

export function useReviewRead(key, load, reportAccessFailure) {
  const [state, setState] = useState(null);
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    if (!key) return;
    const controller = new AbortController();
    Promise.resolve().then(() => {
      if (!controller.signal.aborted) return load(controller.signal);
    }).then(data => {
      if (!controller.signal.aborted) setState({ key, revision, data });
    }, error => {
      if (!controller.signal.aborted) setState({ key, revision, error });
    });
    return () => controller.abort();
  }, [key, revision]);
  const current = key && state?.key === key && state.revision === revision ? state : null;
  useReviewAccess(current?.error, reportAccessFailure);
  return { data: current?.data, error: current?.error, loading: !!key && !current,
    retry: () => setRevision(value => value + 1) };
}

export function ReadNotice({ read, name }) {
  if (read.loading) return <p role="status">正在读取{name}…</p>;
  if (!read.error) return null;
  return <div role="alert" className="jv-note">
    <span>{read.error.status === 404 ? "记录不可见或已不存在。" : `${name}暂不可读取。`}</span>
    <button type="button" onClick={read.retry}>重试</button>
  </div>;
}

export function ReviewTable({ label, collection, columns, idKey = "id", empty }) {
  const error = collection.error ? { message: `${label}暂不可读取。` } : undefined;
  return <>
    <DataTable name={label} rows={collection.items} columns={columns} idKey={idKey} loading={collection.loading}
      error={error} onRetry={collection.retry} empty={empty}/>
    {!collection.loading && !error && (collection.items.length > 0 || collection.page > 1) && <Pagination listKey={label}
      page={collection.page} pageSize={collection.pageSize} total={collection.total} hasNext={collection.hasNext}
      onChange={collection.changePage} capped={collection.capped}/>}
  </>;
}

export function Facts({ entries }) {
  return <dl className="jv-facts">{entries.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value ?? "—"}</dd></div>)}</dl>;
}

export function ReviewDate({ value }) {
  const date = typeof value === "number" ? new Date(value * 1000) : new Date(value);
  if (value == null || !Number.isFinite(date.getTime())) return <>—</>;
  return <time className="shared-atomic-value" dateTime={date.toISOString()}>{date.toLocaleString("zh-CN", { hour12: false })}</time>;
}

export function SelectField({ label, options = [], ...props }) {
  return <label>{label}<RoundSelect label={label} {...props}
    options={[{ value: "", label: "请选择" }, ...options.map(([value, label]) => ({ value, label }))]}/></label>;
}

export function ReviewMutation({ title, subtitle, drawer = false, kind = drawer ? "drawer" : "dialog", className,
  confirmLabel = "确认", cancelLabel = "取消", close, confirm, done, reload, reportAccessFailure, disabled, children }) {
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState(null);
  const controller = useRef(null);
  useEffect(() => () => controller.current?.abort(), []);

  function dismiss() {
    if (controller.current) return;
    if (failure) reload?.();
    close();
  }

  async function submit(event) {
    if (event.target !== event.currentTarget) return;
    event.preventDefault();
    if (controller.current || disabled || failure) return;
    const data = new FormData(event.currentTarget);
    const current = new AbortController();
    controller.current = current;
    setBusy(true);
    try {
      const result = await confirm(data, current.signal);
      if (!current.signal.aborted) done(result);
    } catch (error) {
      if (current.signal.aborted) return;
      if (error?.status === 401 || error?.status === 403) reportAccessFailure?.(error.status);
      setFailure(governanceError(error));
    } finally {
      if (controller.current === current) controller.current = null;
      if (!current.signal.aborted) setBusy(false);
    }
  }

  return <Overlay open title={title} subtitle={subtitle} className={[drawer && "jv-drawer", className].filter(Boolean).join(" ")}
    kind={kind} onClose={dismiss}>
    <form className="jv-form" onSubmit={submit}>
      <fieldset disabled={busy || !!failure}>{children}</fieldset>
      {failure && <p role="alert" className="jv-note">{failure}</p>}
      <div className="jv-actions jv-mutation-footer">
        <button type="button" disabled={busy} onClick={dismiss}>{cancelLabel}</button>
        {failure ? <button type="button" onClick={dismiss}>刷新并核对</button> :
          <button type="submit" disabled={busy || disabled}>{busy ? "正在提交…" : confirmLabel}</button>}
      </div>
    </form>
  </Overlay>;
}
