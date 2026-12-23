import React, { useId, useRef, useState } from "react";
import { ChevronDown, Ellipsis, Plus } from "lucide-react";
import { Overlay } from "../../shared/OverlayHost.jsx";
import "./agent-history.css";

const buckets = [
  { key: "active", label: "活跃" },
  { key: "archived", label: "已归档" },
];

function ThreadActions({ thread, onClose, onChangeBucket, onDelete, busy, live }) {
  const close = useRef(null);
  const cancel = useRef(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  return <Overlay open title="会话操作" subtitle={thread.title} onClose={onClose}
    initialFocusRef={close} className="agent-thread-dialog">
    <div className="agent-thread-dialog-main">
      <button className="agent-history-button" type="button" disabled={busy} onClick={async () => {
        if (!live) onClose();
        const success = await onChangeBucket(live ? thread : thread.id);
        if (live && success) onClose();
      }}>{thread.archived ? "取消归档" : "归档"}</button>
      {onDelete && <button className="agent-history-button agent-thread-danger" type="button"
        onClick={() => setConfirmDelete(true)}>删除</button>}
    </div>
    <footer className="agent-thread-dialog-footer">
      <button className="agent-history-button" type="button" ref={close} onClick={onClose}>关闭菜单</button>
    </footer>
    {onDelete && <Overlay open={confirmDelete} preventOutside title="删除会话"
      onClose={() => setConfirmDelete(false)} initialFocusRef={cancel} className="agent-thread-dialog">
      <div className="agent-thread-delete-message">
        <strong>{thread.title}</strong>
        <p>确认删除这条历史会话？</p>
      </div>
      <footer className="agent-thread-dialog-footer">
        <button className="agent-history-button" type="button" ref={cancel}
          onClick={() => setConfirmDelete(false)}>取消</button>
        <button className="agent-history-button agent-thread-danger" type="button"
          disabled={busy} onClick={() => onDelete(thread)}>确认删除</button>
      </footer>
    </Overlay>}
  </Overlay>;
}

export function AgentHistory({
  threads, bucket, onBucketChange, keyword, onKeywordChange, selectedID, onSelect,
  onCreate, onArchive, onRestore, onDeleteArchived, canCreate, mobileOpen, onToggleMobile, live, counts, busy, onNext,
}) {
  const id = useId();
  const archivedBucket = useRef(null);
  const mobileToggle = useRef(null);
  const [actionID, setActionID] = useState(null);
  const archived = threads.filter(thread => thread.archived);
  const active = threads.filter(thread => !thread.archived);
  const current = bucket === "archived" ? archived : active;
  const query = keyword.trim().toLowerCase();
  const results = live ? threads : current.filter(thread => [thread.title, thread.viewLabel, thread.time, thread.searchText]
    .some(value => typeof value === "string" && value.toLowerCase().includes(query)));
  const empty = current.length || query ? "没有匹配会话" :
    bucket === "archived" ? "暂无已归档会话" : canCreate ? "暂无活跃会话，可新建会话" : "暂无活跃会话";
  const actionThread = actionID == null ? null : results.find(thread => thread.id === actionID);
  const actionFor = thread => (live ? thread.manageable !== true : thread.manageable === false) ?
    null : thread.archived ? onRestore : onArchive;
  const changeBucket = actionThread && actionFor(actionThread);

  async function deleteArchived(thread) {
    const success = await onDeleteArchived(live ? thread : thread.id);
    if (live && !success) return;
    setActionID(null);
    requestAnimationFrame(() => {
      const target = archivedBucket.current?.getClientRects().length ? archivedBucket.current : mobileToggle.current;
      target?.focus({ preventScroll: true });
    });
  }

  return <section className="agent-history-card" aria-labelledby={id + "-heading"}>
    <header className="agent-history-heading">
      <h2 id={id + "-heading"}>历史会话</h2>
      <button ref={mobileToggle} type="button" className="agent-history-button agent-history-toggle"
        aria-controls={id + "-body"} aria-expanded={mobileOpen} onClick={onToggleMobile}>
        <ChevronDown size={16} aria-hidden="true"/>切换历史会话
      </button>
      {canCreate && <button type="button" className="agent-history-button" onClick={onCreate} disabled={busy}>
        <Plus size={16} aria-hidden="true"/>新建会话
      </button>}
    </header>
    <div className="agent-history-body" id={id + "-body"} data-mobile-open={mobileOpen || undefined}>
      <div className="agent-history-buckets" role="group" aria-label="会话分桶">
        {buckets.map(({ key, label }) => <button key={key} type="button" className="agent-history-button"
          ref={key === "archived" ? archivedBucket : undefined} aria-pressed={bucket === key} onClick={() => onBucketChange(key)}>
          {label}（{counts?.[key] ?? (key === "archived" ? archived.length : active.length)}）
        </button>)}
      </div>
      <input type="search" maxLength={100} value={keyword} onChange={event => onKeywordChange(event.target.value)}
        placeholder="搜索会话或设备" aria-label="过滤历史会话"/>
      <div className="agent-history-results">
        {results.length ? <ul>
          {results.map(thread => <li key={thread.id} className="agent-history-row">
            <button className="agent-thread-button" type="button" aria-current={thread.id === selectedID || undefined} onClick={() => onSelect(thread.id)}>
              <strong title={thread.title}>{thread.title}</strong>
              <span className="agent-thread-meta">
                <span title={thread.viewLabel}>{thread.viewLabel || "未关联页面"}</span>
                {(thread.time || thread.updated_at) && <span>{thread.time || new Date(thread.updated_at).toLocaleDateString("zh-CN")}</span>}
              </span>
            </button>
            {actionFor(thread) && <button className="agent-history-button agent-thread-menu" type="button"
              title="会话操作" aria-label="会话操作" aria-haspopup="dialog" onClick={() => setActionID(thread.id)}>
              <Ellipsis size={16} aria-hidden="true"/>
            </button>}
          </li>)}
        </ul> : <p role="status" className="agent-history-empty">{empty}</p>}
        {onNext && <button className="agent-history-button" type="button" onClick={onNext}>下一页会话</button>}
      </div>
    </div>
    {actionThread && changeBucket && <ThreadActions {...{ busy, live }} thread={actionThread}
      onClose={() => setActionID(null)} onChangeBucket={changeBucket}
      onDelete={actionThread.archived && onDeleteArchived ? deleteArchived : undefined}/>}
  </section>;
}
