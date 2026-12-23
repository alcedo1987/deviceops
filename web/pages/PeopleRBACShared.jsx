import React, { useCallback, useEffect, useRef, useState } from "react";
import { Folder } from "lucide-react";
import { OrganizationTree } from "../shared/OrganizationTree.jsx";
import { Overlay } from "../shared/OverlayHost.jsx";
import { Pagination } from "../shared/Pagination.jsx";
import { usePagedCollection } from "../shared/usePagedCollection.mjs";
import { hasGlobalAction } from "../shell/capabilities.mjs";
import { listRBAC, rbacMutation, submitRBAC } from "./people-rbac-client.mjs";

export const hasRBAC = (session, action) => hasGlobalAction(session.identity, action);
const inScope = (local, session) => session.scopeSignal ? AbortSignal.any([local, session.scopeSignal]) : local;
const accessDenied = status => status === 401 || status === 403;

export function useRBACPage(kind, session, reportAccessFailure, filters = {}, enabled = true) {
  const source = useCallback(({ page, pageSize, filters: query }, signal) =>
    listRBAC(kind, { page, pageSize, ...query }, inScope(signal, session)), [kind, session.scopeSignal]);
  const page = usePagedCollection({ listKey: "rbac-" + kind, source, filters, scopeGeneration: session.version, enabled });
  useEffect(() => {
    if (accessDenied(page.error?.status)) reportAccessFailure?.(page.error.status);
  }, [page.error, reportAccessFailure]);
  return page;
}

export function useRBACRead(read, session, reportAccessFailure) {
  const [entry, setEntry] = useState(null);
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    if (!read) return;
    const controller = new AbortController();
    const signal = inScope(controller.signal, session);
    read(signal).then(data => {
      if (!signal.aborted) setEntry({ read, revision, signal, data });
    }, error => {
      if (signal.aborted) return;
      setEntry({ read, revision, signal, error });
      if (accessDenied(error.status)) reportAccessFailure?.(error.status);
    });
    return () => controller.abort();
  }, [read, revision, session.scopeSignal, reportAccessFailure]);
  const current = entry?.read === read && entry?.revision === revision && !entry?.signal.aborted ? entry : null;
  return { data: current?.data, error: current?.error, loading: Boolean(read && !current), retry: () => setRevision(n => n + 1) };
}

export function ReadNotice({ state }) {
  if (state.loading) return <p role="status" className="people-muted">正在读取权限数据…</p>;
  if (state.error) return <p role="alert" className="shared-notice shared-notice--error">
    {state.error.message} <button type="button" className="people-ghost" onClick={state.retry}>重试</button>
  </p>;
  return null;
}

export function RBACPager({ name, state }) {
  return state.data && state.total > 0 && <Pagination listKey={name} page={state.page} pageSize={state.pageSize}
    total={state.total} onChange={state.changePage} numbered/>;
}

export function RBACDialog({ title, subtitle, kind, fields, session, reportAccessFailure, onClose, onSaved,
  onConflict, submitLabel = "保存", ready = true, children, className = "" }) {
  const [status, setStatus] = useState({ loading: false, error: "" });
  const active = useRef(null);
  const previous = useRef(null);
  useEffect(() => () => active.current?.abort(), []);
  function close() {
    if (!active.current) onClose();
  }
  async function save(event) {
    event.preventDefault();
    if (!ready || active.current || session.scopeSignal?.aborted ||
        kind !== "emergencyReadOnly" && session.identity.emergency_read_only) return;
    let mutation;
    try {
      mutation = rbacMutation(kind, fields, session.identity.authz_version);
    } catch (error) {
      setStatus({ loading: false, error: error.message });
      return;
    }
    const body = JSON.stringify(mutation);
    if (previous.current?.body !== body) previous.current = { body, key: crypto.randomUUID() };
    const controller = new AbortController();
    active.current = controller;
    const signal = inScope(controller.signal, session);
    setStatus({ loading: true, error: "" });
    try {
      const receipt = await submitRBAC(mutation, previous.current.key, signal);
      if (!signal.aborted) {
        onSaved(receipt);
        session.refresh();
      }
    } catch (error) {
      if (signal.aborted) return;
      setStatus({ loading: false, error: error.message, conflict: error.code === "RBAC_CONFLICT" });
      if (error.status === 401) reportAccessFailure?.(401);
    } finally {
      if (active.current === controller) active.current = null;
    }
  }
  return <Overlay open title={title} subtitle={subtitle} preventOutside={status.loading} onClose={close}
    className={"people-role-dialog people-rbac-dialog " + className}>
    <form onSubmit={save} className="people-role-form">
      {children}
      {status.error && <p role="alert" className="shared-notice shared-notice--error">{status.error}</p>}
      <footer className="people-role-dialog-footer">
        <button type="button" className="people-role-button" disabled={status.loading} onClick={close}>取消</button>
        {status.conflict ? <button type="button" className="people-role-button people-role-primary" onClick={() => {
          onConflict?.();
          onClose();
          session.refresh();
        }}>重新读取</button> :
          <button type="submit" className="people-role-button people-role-primary"
            disabled={!ready || status.loading || kind !== "emergencyReadOnly" && session.identity.emergency_read_only}>
            {status.loading ? "正在保存…" : submitLabel}</button>}
      </footer>
    </form>
  </Overlay>;
}

function DepartmentBranch({ parentId, selection, onSelect, session, reportAccessFailure, depth = 0, epoch, omitId }) {
  const page = useRBACPage("organizations", session, reportAccessFailure, { parentId, epoch });
  return <>
    <ReadNotice state={page}/>
    {page.data && page.items.length === 0 && depth === 0 && <p className="people-muted">尚无部门。</p>}
    {page.items.filter(org => org.id !== omitId).map(org =>
      <DepartmentNode key={org.id} {...{ org, selection, onSelect, session, reportAccessFailure, depth, epoch, omitId }}/>)}
    <RBACPager name={depth ? "子部门" : "部门"} state={page}/>
  </>;
}

function DepartmentNode({ org, selection, onSelect, session, reportAccessFailure, depth, epoch, omitId }) {
  const [open, setOpen] = useState(false);
  return <>
    <div className="people-department-row" style={{ "--department-depth": depth }} data-active={selection?.id === org.id}>
      {org.has_children ? <button type="button" className="people-department-toggle" aria-expanded={open}
        aria-label={(open ? "收起 " : "展开 ") + org.name} onClick={() => setOpen(value => !value)}>{open ? "▾" : "▸"}</button> :
        <span className="people-department-toggle" aria-hidden="true">·</span>}
      <button type="button" className="people-department-name" aria-pressed={selection?.id === org.id}
        onClick={() => onSelect(org)}><Folder size={14} aria-hidden="true"/><span>{org.name}</span></button>
      <span className="people-department-count">{org.member_count}</span>
    </div>
    {open && depth < 30 && <DepartmentBranch parentId={org.id} depth={depth + 1}
      {...{ selection, onSelect, session, reportAccessFailure, epoch, omitId }}/>}
  </>;
}

export function DepartmentPicker({ selection, onSelect, session, reportAccessFailure, epoch = 0, rootLabel = "", omitId }) {
  return <div className="people-department-tree">
    {rootLabel && <div className="people-department-row" data-active={!selection}>
      <button type="button" className="people-department-name" aria-pressed={!selection} onClick={() => onSelect(null)}>
        <Folder size={14} aria-hidden="true"/>{rootLabel}
      </button>
    </div>}
    <DepartmentBranch parentId="" {...{ selection, onSelect, session, reportAccessFailure, epoch, omitId }}/>
  </div>;
}

export function DeviceScopePicker({ value, onChange, session, reportAccessFailure }) {
  return <section className="people-rbac-device-tree" aria-label="授权设备组织">
    <OrganizationTree value={value} onChange={onChange} compact scopeGeneration={session.version}
      selectable={entry => entry.policy_bindable === true} reportAccessFailure={reportAccessFailure}/>
  </section>;
}
