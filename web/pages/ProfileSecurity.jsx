import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { LockKeyhole, LogOut, Monitor, Smartphone } from "lucide-react";
import { readAccountSessions, revokeAccountSession } from "../account-security-client.mjs";
import { Overlay } from "../shared/OverlayHost.jsx";
import { Pagination } from "../shared/Pagination.jsx";
import { usePagedCollection } from "../shared/usePagedCollection.mjs";
import "./profile-security.css";

const demoSessions = {
  admin: [
    { name: "值班工作台", agent: "Safari · macOS", seen: "今天 10:24" },
    { name: "巡检便携端", agent: "Chrome · Android", seen: "昨天 10:21", mobile: true },
  ],
  operator: [
    { name: "现场运维终端", agent: "Chrome · Android", seen: "今天 10:29", mobile: true },
  ],
};

function SessionBadge({ active, children }) {
  return <span className="profile-session-badge" data-active={active || undefined}>{children}</span>;
}

function SessionConfirmation({ title, description, confirm, onClose, onConfirm, busy, error }) {
  const cancel = useRef(null);
  function close() {
    if (!busy) onClose();
  }
  return <Overlay open title={title} onClose={close} initialFocusRef={cancel} preventOutside className="profile-session-dialog">
    <p className="profile-session-confirm-copy">{description}</p>
    {error && <p className="profile-session-confirm-copy" role="alert">{error}</p>}
    <footer className="profile-session-confirm-actions">
      <button className="profile-security-button" type="button" ref={cancel} onClick={close} disabled={busy}>取消</button>
      <button className="profile-security-button profile-security-danger" type="button" onClick={onConfirm} disabled={busy}>
        {busy ? "正在下线…" : confirm}
      </button>
    </footer>
  </Overlay>;
}

export function ProfileSignOutDialog({ onClose, onConfirm }) {
  return <SessionConfirmation title="退出当前会话" description={<>确认结束 <strong>当前浏览器</strong> 的登录会话？</>}
    confirm="确认退出" {...{ onClose, onConfirm }}/>;
}

const sessionKinds = { browser: "浏览器会话", cli: "命令行会话", legacy_human: "历史人工会话" };
const displayTime = value => {
  const date = new Date(value ?? "");
  return Number.isFinite(date.getTime()) ? date.toLocaleString("zh-CN", { hour12: false }) : "未知";
};

function LiveSessions({ onRequestLogout, onAccountExpired, generation }) {
  const collection = usePagedCollection({ listKey: "登录会话", source: readAccountSessions, scopeGeneration: generation });
  const [pending, setPending] = useState(null);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState("");
  const [notice, setNotice] = useState("");
  const writing = useRef(null);
  useLayoutEffect(() => () => writing.current?.abort(), []);
  useEffect(() => {
    if (collection.error?.status === 401) onAccountExpired();
  }, [collection.error, onAccountExpired]);

  function select(row) {
    setNotice("");
    setActionError("");
    setPending(row);
  }

  async function revoke() {
    if (!pending || writing.current) return;
    const controller = new AbortController();
    writing.current = controller;
    setBusy(true);
    setActionError("");
    try {
      await revokeAccountSession(pending.session_id, controller.signal);
      if (controller.signal.aborted) return;
      setNotice("会话已下线。");
      setPending(null);
      collection.changePage({ page: 1, pageSize: collection.pageSize });
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error.status === 401) {
        onAccountExpired();
      } else if (error.status === 404) {
        setNotice(error.message);
        setPending(null);
        collection.changePage({ page: 1, pageSize: collection.pageSize });
      } else {
        setActionError(error.message || "会话下线失败，请重试。");
      }
    } finally {
      if (!controller.signal.aborted) {
        writing.current = null;
        setBusy(false);
      }
    }
  }

  return <>
    {notice && <p className="profile-password-rehearsed" role="status">{notice}</p>}
    {collection.loading && <p className="profile-session-caption" role="status">正在读取登录会话…</p>}
    {collection.error && collection.error.status !== 401 && <p className="profile-session-caption" role="alert">
      登录会话暂不可用。 <button className="profile-security-button" type="button" onClick={collection.retry}>重试</button>
    </p>}
    {collection.data && <>
      {collection.items.length === 0 ? <p className="profile-session-caption">本页暂无活动会话。</p> :
        <ul className="profile-session-list" aria-label="登录会话">
          {collection.items.map(row => <li className="profile-session-row" key={row.session_id}>
            <span className="profile-session-icon"><Monitor size={17} aria-hidden="true"/></span>
            <div className="profile-session-label">
              <strong>{row.client_summary || sessionKinds[row.kind]}</strong>
              <span>{row.client_ip_prefix && `IP ${row.client_ip_prefix} · `}最近活跃 {displayTime(row.last_seen_at)}</span>
              <span>登录 {displayTime(row.created_at)} · 到期 {displayTime(row.expires_at)}</span>
            </div>
            <SessionBadge active>{row.current ? "当前会话" : "已登录"}</SessionBadge>
            <button className="profile-security-button profile-security-danger" type="button" aria-haspopup="dialog"
              onClick={row.current ? onRequestLogout : () => select(row)}>
              {row.current ? <><LogOut size={15} aria-hidden="true"/>退出会话</> : "下线"}
            </button>
          </li>)}
        </ul>}
      {(collection.page > 1 || collection.total > collection.pageSize) && <Pagination listKey="登录会话" compact
        page={collection.page} pageSize={collection.pageSize} total={collection.total} onChange={collection.changePage}/>}
    </>}
    {pending && <SessionConfirmation title="下线设备会话"
      description={<>确认结束 <strong>{pending.client_summary || sessionKinds[pending.kind]}</strong> 的登录会话？</>}
      confirm="确认下线" onClose={() => setPending(null)} onConfirm={revoke} busy={busy} error={actionError}/>}
  </>;
}

function PreviewSessions({ onRequestLogout, role }) {
  const [pending, setPending] = useState(null);
  const [ended, setEnded] = useState([]);
  const sessions = Object.hasOwn(demoSessions, role) ? demoSessions[role] : [];

  return <>
    <ul className="profile-session-list" aria-label="登录会话">
      <li className="profile-session-row">
        <span className="profile-session-icon"><Monitor size={17} aria-hidden="true"/></span>
        <div className="profile-session-label"><strong>当前浏览器</strong><span>本次登录 · 此浏览器</span></div>
        <SessionBadge active>当前会话</SessionBadge>
        <button className="profile-security-button profile-security-danger" type="button" aria-haspopup="dialog" onClick={onRequestLogout}>
          <LogOut size={15} aria-hidden="true"/>退出会话
        </button>
      </li>
      {sessions.map(session => {
        const active = !ended.includes(session.name);
        const Icon = session.mobile ? Smartphone : Monitor;
        return <li className="profile-session-row" key={session.name}>
          <span className="profile-session-icon"><Icon size={17} aria-hidden="true"/></span>
          <div className="profile-session-label"><strong>{session.name}</strong><span>{session.agent} · {session.seen}</span></div>
          <SessionBadge active={active}>{active ? "已登录" : "已下线"}</SessionBadge>
          {active && <button className="profile-security-button profile-security-danger" type="button"
            onClick={() => setPending(session)}>下线</button>}
        </li>;
      })}
    </ul>
    <p className="profile-session-caption">原型合成数据 · 其他设备会话用于本地演练。</p>
    {pending && <SessionConfirmation title="下线设备会话" description={<>确认结束 <strong>{pending.name}</strong> 的演示登录会话？</>}
      confirm="确认下线" onClose={() => setPending(null)} onConfirm={() => {
        setEnded(current => [...current, pending.name]);
        setPending(null);
      }}/>}
  </>;
}

export function ProfileSecurity({ onOpenPassword, onRequestLogout, onAccountExpired, passwordRehearsed, passwordChanged, preview,
  role, enabled, generation }) {
  return <section className="profile-card" id="profile-security" aria-labelledby="profile-security-title" tabIndex={-1}>
    <div className="profile-card-heading">
      <h2 id="profile-security-title">账号安全与会话管理</h2>
      <button className="profile-security-button" type="button" onClick={onOpenPassword}>
        <LockKeyhole size={15} aria-hidden="true"/>修改口令
      </button>
    </div>
    {passwordRehearsed && <p className="profile-password-rehearsed" role="status">本次评审已提交口令修改演练。</p>}
    {passwordChanged && <p className="profile-password-rehearsed" role="status">口令已修改，其他登录会话已下线。</p>}
    {preview ? <PreviewSessions {...{ onRequestLogout, role }}/> :
      enabled ? <LiveSessions {...{ onRequestLogout, onAccountExpired, generation }}/> : <>
        <p className="profile-session-caption">其他设备会话的查询与下线将随 Phase 2 开放。</p>
        <button className="profile-security-button profile-security-danger" type="button" aria-haspopup="dialog" onClick={onRequestLogout}>
          <LogOut size={15} aria-hidden="true"/>退出会话
        </button>
      </>}
  </section>;
}
