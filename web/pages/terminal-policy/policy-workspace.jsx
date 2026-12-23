import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { listTerminalPolicies, policyReasonError } from "../../terminal-policy-client.mjs";
import { DataTable } from "../../shared/DataTable.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { useDebouncedValue } from "../../shared/useDebouncedValue.mjs";
import { usePagedCollection } from "../../shared/usePagedCollection.mjs";

const emptyRows = [];
const firstPage = { page: 1, pageSize: 10 };

export function usePolicySearch() {
  const [value, change] = useState("");
  const q = useDebouncedValue(value.trim());
  return { value, change, q };
}

export function PolicySearch({ label, search }) {
  return <input type="search" className="terminal-policy-search" aria-label={label} placeholder={label}
    maxLength={64} value={search.value} onChange={event => search.change(event.target.value)}/>;
}

export function usePolicyCollection(kind, { live, generation, reportAccessFailure } = {}, previewRows = emptyRows,
  filters, enabled = true) {
  const [position, setPosition] = useState(firstPage);
  const source = useCallback(({ page, pageSize, filters }, signal) =>
    listTerminalPolicies(kind, { page, pageSize, ...filters }, signal), [kind]);
  const remote = usePagedCollection({ source, scopeGeneration: generation, filters, enabled: live === true && enabled });
  useEffect(() => {
    if ([401, 403].includes(remote.error?.status) && remote.error.code !== "CROSS_ORIGIN") {
      reportAccessFailure?.(remote.error.status);
    }
  }, [remote.error, reportAccessFailure]);
  if (live) return remote;
  const page = Math.min(position.page, Math.max(1, Math.ceil(previewRows.length / position.pageSize)));
  const first = (page - 1) * position.pageSize;
  return { ...position, page, items: previewRows.slice(first, first + position.pageSize), total: previewRows.length,
    changePage: setPosition, retry: () => {} };
}

export function PolicyTable({ collection, name, columns, idKey, empty, compact = false }) {
  const { items, total, page, pageSize, changePage, error, loading, retry } = collection;
  if (loading) return <p className="shared-notice" role="status">正在读取{name}…</p>;
  if (error) return <div className="shared-notice shared-notice--error" role="alert">
    {name}暂不可用。 <button className="terminal-policy-secondary" type="button" onClick={retry}>重试</button>
  </div>;
  return <>
    <DataTable {...{ name, columns, idKey, empty }} rows={items} showEmptyTable/>
    {(page > 1 || total > pageSize) && <Pagination numbered={!compact} compact={compact} listKey={name} {...{ page, pageSize, total }} onChange={changePage}/>}
  </>;
}

export function usePolicyForm({ onCommit, onClose, onReload }) {
  const [reason, setReason] = useState("");
  const [issue, setIssue] = useState(null);
  const [pending, setPending] = useState(false);
  const active = useRef(null);
  const submitter = useRef(null);
  useLayoutEffect(() => () => active.current?.abort(), []);
  useLayoutEffect(() => {
    if (issue && !pending && document.activeElement === document.body) submitter.current?.focus();
  }, [issue, pending]);

  async function run(operation) {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    setIssue(null);
    setPending(true);
    try {
      const message = await operation(controller.signal);
      if (!controller.signal.aborted && typeof message === "string" && message) setIssue({ message });
    } catch (failure) {
      if (!controller.signal.aborted) setIssue(failure);
    } finally {
      if (!controller.signal.aborted) {
        active.current = null;
        setPending(false);
      }
    }
  }

  function submit(event) {
    event.preventDefault();
    submitter.current = event.nativeEvent.submitter;
    const message = policyReasonError(reason);
    if (message) { setIssue({ message }); return; }
    void run(signal => onCommit(reason.trim(), signal));
  }

  return {
    reason, issue, pending, submit, setReason,
    close: () => { if (!active.current) onClose(); },
    reload: onReload && issue?.code === "TERMINAL_POLICY_REVISION_CONFLICT" ? () => void run(onReload) : null,
  };
}

export function PolicyFormIssue({ id, className, form }) {
  return form.issue && <div id={id} className={className} role="alert">
    {form.issue.message}
    {form.reload && <button className="terminal-policy-secondary" type="button" onClick={form.reload}>读取最新版本</button>}
  </div>;
}
