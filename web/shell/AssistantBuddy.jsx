import { hasAction } from "./capabilities.mjs";
import React, { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { ArrowRight, ChevronLeft, ChevronRight, ExternalLink, X } from "lucide-react";
import { useOverlayActive } from "../shared/OverlayHost.jsx";
import { askBuddy, buddyNavigation, buddyOrganizationLabel, buddyRemoteIntent, buddyShortcuts } from "./buddy-query.mjs";
import "./assistant-buddy.css";

const priority = {
  overview: ["todos", "devices", "files"], devices: ["devices", "remote", "files"],
  recovery: ["recovery", "todos", "devices"], enrollment: ["setup", "credentials", "todos"],
  release: ["release", "devices", "files"], files: ["files", "release", "devices"],
  events: ["recovery", "remote", "todos"], shadow: ["recovery", "devices", "todos"],
};

function RobotFace() {
  return <svg className="ops-buddy-face" viewBox="0 0 48 48" aria-hidden="true">
    <path d="M24 12V8" stroke="#6942af" strokeWidth="2"/>
    <circle cx="24" cy="6.5" r="2.5" fill="#9970d4"/>
    <rect x="5" y="21" width="7" height="10" rx="3" fill="#ac8be0"/>
    <rect x="36" y="21" width="7" height="10" rx="3" fill="#ac8be0"/>
    <rect x="9" y="13" width="30" height="24" rx="9" fill="#7953be" stroke="#5d37a2" strokeWidth="1.3"/>
    <rect x="13" y="18" width="22" height="13" rx="5" fill="#302149"/>
    <g className="ops-buddy-eyes" fill="#efe5ff">
      <rect x="18" y="22" width="4" height="5" rx="2"/>
      <rect x="26" y="22" width="4" height="5" rx="2"/>
    </g>
    <rect x="20" y="33" width="8" height="1.6" rx=".8" fill="#bea2e9"/>
    <path d="M15 38q9 6 18 0" fill="#b79ae4"/>
  </svg>;
}

export function AssistantBuddy({ visible, route, replyBubbles, canNavigate, onNavigateReply, readEditingState,
  onOpenRemotePicker, onHandoff, onNotice, session, agentHref }) {
  const id = useId();
  const host = useRef(null);
  const robot = useRef(null);
  const handle = useRef(null);
  const input = useRef(null);
  const activeRequest = useRef(null);
  const overlay = useOverlayActive();
  const [open, setOpen] = useState(false);
  const [stowed, setStowed] = useState(false);
  const [draft, setDraft] = useState("");
  const [hint, setHint] = useState("");
  const [reply, setReply] = useState(null);
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const [fading, setFading] = useState(false);
  const [loading, setLoading] = useState(false);
  const available = visible && !overlay;
  const canOffer = item => (!item.action || hasAction(session.identity, item.action)) && canNavigate(item.href);

  useEffect(() => {
    setOpen(false);
    setDraft("");
    setHint("");
  }, [route.canonicalHref, available]);

  useLayoutEffect(() => () => {
    activeRequest.current?.abort();
    activeRequest.current = null;
  }, [route.canonicalHref, available]);

  useEffect(() => {
    if (open || activeRequest.current?.clarifying) return;
    activeRequest.current?.abort();
    activeRequest.current = null;
    setLoading(false);
  }, [open, route.canonicalHref, available]);

  useEffect(() => {
    if (!available || reply && reply.destination !== route.canonicalHref) dismissReply();
  }, [available, reply, route.canonicalHref]);

  useEffect(() => {
    if (!open || !available) return;
    input.current?.focus({ preventScroll: true });
    function closeOutside(event) {
      if (!host.current?.contains(event.target)) setOpen(false);
    }
    document.addEventListener("pointerdown", closeOutside);
    return () => document.removeEventListener("pointerdown", closeOutside);
  }, [open, available]);

  useEffect(() => {
    if (!reply || !available || reply.actions.length || !fading && (hovered || focused)) return;
    const timer = setTimeout(() => {
      if (fading) setReply(null);
      else setFading(true);
    }, fading ? 220 : 9000);
    return () => clearTimeout(timer);
  }, [available, fading, focused, hovered, reply]);

  function dismissReply() {
    setReply(null);
    setHovered(false);
    setFocused(false);
    setFading(false);
  }

  function showReply(text, destination, actions = []) {
    dismissReply();
    if (replyBubbles || actions.length) setReply({ text, destination, actions });
    else onNotice(destination, text);
  }

  function deliver(result, text, organization) {
    const here = route.canonicalHref;
    const { delivery, message, target, filters, options } = result;
    if (delivery === "open_remote_picker") {
      const intent = buddyRemoteIntent(filters ?? []);
      if (intent && onOpenRemotePicker(intent, { returnFocus: () => robot.current?.focus({ preventScroll: true }) })) dismissReply();
      else showReply("当前账号无法发起远程桌面。", here);
      return;
    }
    if (delivery === "handoff_to_console") {
      return showReply(message, here, [{ label: "在 Agent 控制台继续", run: () => onHandoff(text) }]);
    }
    if (delivery === "clarify") {
      if (organization) return showReply("组织归属已变化，请重新提问。", here);
      return showReply(message, here, options.map(option => ({
        label: buddyOrganizationLabel(option), key: `${option.project_id}:${option.org_node_id}`,
        run: () => runQuery(text, option),
      })));
    }
    const href = buddyNavigation(target, filters ?? []);
    if (!href || !canNavigate(href)) return showReply("当前账号无法打开该页面。", here);
    const navigate = () => {
      if (!onNavigateReply(href, target === "devices")) return;
      showReply(message, href);
    };
    if (delivery === "auto_navigate" && onNavigateReply(href, target === "devices")) return showReply(message, href);
    showReply(message, here, [{ label: target === "devices" ? "在设备列表查看" : "打开页面", run: navigate }]);
  }

  async function runQuery(text, organization) {
    if (!text || activeRequest.current || !available) return;
    const controller = new AbortController();
    const call = { abort: () => controller.abort(), clarifying: Boolean(organization) };
    activeRequest.current = call;
    if (organization) dismissReply();
    setLoading(true);
    setHint("正在查询…");
    try {
      const result = await askBuddy({ input: text, editing: readEditingState().editing, organization }, controller.signal);
      if (controller.signal.aborted) return;
      deliver(result, text, organization);
      setOpen(false);
      setDraft("");
      setHint("");
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error.status === 401) session.reportAccessFailure?.(401);
      const message = error.status === 403 ? "当前账号无权执行该查询。" : "暂时无法查询，请重试。";
      if (organization) showReply(message, route.canonicalHref);
      else setHint(message);
    } finally {
      if (activeRequest.current === call) {
        activeRequest.current = null;
        setLoading(false);
      }
    }
  }

  if (!visible) return null;
  const quick = [...(priority[route.view] || ["todos", "devices", "recovery"]), "investigation"]
    .map(key => buddyShortcuts[key]).filter(canOffer);
  const visibleReply = available && !stowed && reply?.destination === route.canonicalHref && reply;
  const handleLabel = stowed ? "显示智能伙伴" : "收起智能伙伴";
  return <aside ref={host} className="ops-buddy" hidden={overlay} data-stowed={stowed || undefined} aria-label="Jarvis 智能伙伴"
    onKeyDown={event => {
      if (event.key !== "Escape" || !open) return;
      event.preventDefault();
      setOpen(false);
      robot.current?.focus({ preventScroll: true });
    }}>
    {visibleReply && <div className="ops-buddy-reply" data-fading={fading || undefined}
      onPointerEnter={event => { if (event.pointerType === "mouse" && !fading) setHovered(true); }}
      onPointerLeave={() => setHovered(false)} onFocus={() => setFocused(true)}
      onBlur={event => { if (!event.currentTarget.contains(event.relatedTarget)) setFocused(false); }}>
      <p role="status">{visibleReply.text}</p>
      <div className="ops-buddy-reply-actions">
        {visibleReply.actions.map(action => <button key={action.key ?? action.label} className="ops-buddy-action ops-buddy-reply-link"
          type="button" onClick={action.run}>{action.label}<ArrowRight size={14} aria-hidden="true"/></button>)}
        <button className="ops-buddy-action ops-buddy-icon-action" type="button" aria-label="关闭回复" onClick={() => {
          dismissReply();
          robot.current?.focus({ preventScroll: true });
        }}><X size={14} aria-hidden="true"/></button>
      </div>
    </div>}
    {open && !stowed && <section className="ops-buddy-card" id={id} aria-label="智能伙伴指令">
      <div className="ops-buddy-shortcuts" role="group" aria-label="智能伙伴快捷指令">
        {quick.map(item => <button key={item.label} className="ops-buddy-action" type="button"
          disabled={loading} onClick={() => runQuery(item.label)}>{item.label}</button>)}
      </div>
      <form className="ops-buddy-form" onSubmit={event => { event.preventDefault(); void runQuery(draft.trim()); }}>
        <input ref={input} type="text" maxLength={120} aria-label="向 Jarvis 发出指令" placeholder="向 Jarvis 发出指令"
          autoComplete="off" value={draft} readOnly={loading} onChange={event => { setDraft(event.target.value); setHint(""); }}/>
        <button className="ops-buddy-action ops-buddy-icon-action" type="submit"
          aria-label="发送指令" disabled={!draft.trim() || loading}>
          <ArrowRight size={15} aria-hidden="true"/>
        </button>
        <a className="ops-buddy-action ops-buddy-icon-action"
          href={agentHref}
          title="打开 Agent 控制台" aria-label="打开 Agent 控制台">
          <ExternalLink size={15} aria-hidden="true"/>
        </a>
      </form>
      {hint && <p className="ops-buddy-hint" role="status">{hint}</p>}
    </section>}
    <button ref={handle} className="ops-buddy-handle" type="button" title={handleLabel} aria-label={handleLabel} onClick={() => {
      setStowed(!stowed);
      setOpen(false);
      dismissReply();
      handle.current?.focus({ preventScroll: true });
    }}>{stowed ? <ChevronLeft size={11} aria-hidden="true"/> : <ChevronRight size={11} aria-hidden="true"/>}</button>
    {!stowed && <button ref={robot} type="button" className="ops-buddy-robot" title="Jarvis 智能伙伴" aria-label="Jarvis 智能伙伴"
      aria-expanded={open} aria-controls={open ? id : undefined} onClick={() => {
        if (!open) dismissReply();
        setOpen(!open);
      }}><RobotFace/></button>}
  </aside>;
}
