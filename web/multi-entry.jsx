import React, {useEffect, useRef, useState} from "react";
import {flushSync} from "react-dom";
import {Badge} from "@astryxdesign/core/Badge";
import { Activity, LockKeyhole, Monitor, OctagonPause, RefreshCw } from "lucide-react";
import {compareSnapshots, linkFor, multiEntryPath, readAligned, readLink} from "./multi-entry-client.mjs";
import "./multi-entry.css";

const entries={recovery:"恢复",cases:"案例",canary:"Canary",shadow:"影子值守",terminal:"TS 追踪"};
const display={UNAVAILABLE:"当前无可见来源",NO_ELIGIBLE_CASE:"暂无合格案例",APPLICABLE:"适用",INSPECT:"仅供排查",
  HOLD:"HOLD · 待人工核对",PENDING:"等待独立观察",UNKNOWN:"未知",ACTIONABLE:"可人工研判",NEEDS_EVIDENCE:"待补证",
  VERIFIED:"观察已核对",RESOLVED:"观察已关闭",HEALTHY:"独立健康已核对",PROPOSED:"待具名审批",
  APPROVED:"已审批",DISPATCHED:"已派发",EXPIRED:"已过期"};
const remoteCopy={
  STRICT_RELAY_DISABLED:"严格流保持远程 relay 关闭。",
  DEVICE_OFFLINE:"当前没有在线证据，远程入口关闭。",
  PROFILE_NOT_ADMITTED:"当前 Profile 未获远程协助准入。",
  CAPABILITY_UNAVAILABLE:"缺少可用的 VNC 能力证据。",
  INDEPENDENT_SCOPE_REQUIRED:"需匹配目标 Scope、在线能力与独立用途授权；本入口仅显示状态。",
};

const feedback = {
  loading: ["读取事件权威", "正在核对当前会话、事件引用和来源版本。"],
  invalid: ["事件引用无效", "该深链无法定位到当前授权事件。可重新读取当前版本。"],
  hidden: ["当前事件不可见", "会话或事件权限已变化，旧详情与入口引用已清空。"],
  offline: ["Dashboard 数据不可用", "如需停派，使用独立值守通道。当前页面无法确认 Stop。"],
  conflict: ["同版本摘要冲突", "相同版本返回了不同摘要，已清空事件详情与入口引用。请重新核对。"],
  clear: ["授权或权威版本已切换", "范围、权限或事件权威有变化，请按当前会话重新核对。"],
  old: ["已丢弃过期响应", "等待当前版本的事件投影。"],
};

export function MultiEntryPage({ searchParams, invalidLink, changeURL, reportAccessFailure }) {
  const [link, setLink] = useState(() => invalidLink ? null : readLink(searchParams));
  const [entry, setEntry] = useState(link?.entry ?? "recovery");
  const [view, setView] = useState(null);
  const [status, setStatus] = useState(link === null ? "invalid" : "loading");
  const watermark = useRef(null);
  const cancelRead = useRef(null);

  function scrubURL() {
    changeURL(multiEntryPath, true);
  }

  function resetView(nextLink, nextStatus, nextEntry = "recovery") {
    cancelRead.current?.();
    setLink(nextLink);
    setEntry(nextEntry);
    setView(null);
    setStatus(nextStatus);
  }

  function readCurrent(nextEntry = "recovery") {
    scrubURL();
    resetView({}, "loading", nextEntry);
  }

  useEffect(() => {
    function navigate() {
      const next = location.search && invalidLink ? null : readLink(location.search);
      watermark.current = null;
      resetView(next, next === null ? "invalid" : "loading", next?.entry);
    }

    function leave() {
      watermark.current = null;
      flushSync(() => resetView(null, "loading"));
    }

    function restore(event) {
      if (event.persisted) navigate();
    }

    addEventListener("pagehide", leave);
    addEventListener("pageshow", restore);
    return () => {
      watermark.current = null;
      removeEventListener("pagehide", leave);
      removeEventListener("pageshow", restore);
    };
  }, []);

  useEffect(() => {
    if (!link) return;
    let request;
    let blocked = false;
    const cancel = () => request?.abort();
    cancelRead.current = cancel;

    function stop(state) {
      blocked = true;
      if (state !== "conflict") watermark.current = null;
      scrubURL();
      resetView(null, state);
    }

    async function refresh() {
      if (blocked) return;
      cancel();
      const controller = new AbortController();
      request = controller;
      try {
        const next = await readAligned(link.eventID ?? "", controller.signal);
        if (controller.signal.aborted) return;
        const decision = compareSnapshots(watermark.current, next);
        if (decision === "drop") {
          setStatus(previous => previous === "loading" ? "old" : previous);
          return;
        }
        if (decision !== "accept") {
          stop(decision);
          return;
        }
        // Keep only the fields used to reject old or conflicting responses after a failed read.
        const { event_id, scope_epoch, authority_epoch, access_epoch, view_revision, digest } = next;
        watermark.current = { event_id, scope_epoch, authority_epoch, access_epoch, view_revision, digest };
        setView(next);
        setStatus("ready");
      } catch (error) {
        if (controller.signal.aborted) return;
        if ([401, 403, 404].includes(error.status)) {
          stop("hidden");
          reportAccessFailure(error.status);
        }
        else {
          setView(null);
          setStatus("offline");
        }
      }
    }

    refresh();
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") refresh();
    }, 10000);
    addEventListener("focus", refresh);
    return () => {
      cancel();
      if (cancelRead.current === cancel) cancelRead.current = null;
      clearInterval(timer);
      removeEventListener("focus", refresh);
    };
  }, [link]);

  const stale = !!view && !!link?.revision && link.revision !== view.view_revision;
  const detail = !stale ? view : null;
  const selected = detail?.sources.find(source => source.kind === entry);
  const currentURL = detail ? linkFor(detail.event_id, detail.view_revision, entry) : "";
  return <div className="multi-page">
    <header className="multi-head">
      <div><h1>多入口值守协作</h1><p>核对单目标恢复阶段与五个入口的当前裁定。</p></div>
      {status !== "invalid" && <button type="button" onClick={() => readCurrent()} className="multi-action">
        <RefreshCw size={15}/> 重新核对
      </button>}
    </header>
    {status !== "ready" && <section className="multi-card multi-warning" role="status">
      <LockKeyhole size={20}/><div><h2>{feedback[status][0]}</h2><p>{feedback[status][1]}</p></div>
      {status === "invalid" && <button type="button" className="multi-action" onClick={() => readCurrent()}>查看当前版本</button>}
    </section>}
    {stale && <section className="multi-card multi-warning" role="status">
      <LockKeyhole size={20}/><div><h2>深链版本已过期</h2><p>请求 r{link.revision}，当前 r{view.view_revision}。</p></div>
      <button className="multi-action" type="button" onClick={() => readCurrent(entry)}>查看当前版本</button>
    </section>}
    {detail && <>
      <section className="multi-card multi-banner" aria-label="当前事件">
        <Activity size={23}/><div>
          <div className="multi-ref"><code>{detail.event_id}</code><span>r{detail.view_revision}</span></div>
          <h2>{display[detail.state]}</h2><p>{detail.message}</p>
        </div><Badge label="只读" variant="purple"/>
      </section>
      <div className="multi-columns">
        <section className="multi-card multi-sources" aria-labelledby="multi-sources-title">
          <h2 id="multi-sources-title">入口状态对齐</h2>
          <div className="multi-tabs" role="group" aria-label="入口">
            {detail.sources.map(source => <button key={source.kind} type="button" aria-label={entries[source.kind]}
              aria-pressed={entry === source.kind} onClick={() => setEntry(source.kind)}>
              <strong>{entries[source.kind]}</strong>
              <small className="multi-tab-state" data-unavailable={source.state === "UNAVAILABLE"}>{display[source.state]}</small>
            </button>)}
          </div>
          <div className="multi-source" aria-live="polite">
            <strong>{entries[entry]} · {display[selected.state]}</strong>
            <p><code>{selected.event_id}</code> · r{selected.view_revision}</p>
            {selected.state === "UNAVAILABLE" && <p>当前投影未提供此来源。可切换到其他入口继续核对。</p>}
            {selected.source_revision && <p>来源 r{selected.source_revision}</p>}
            {entry === "canary" && selected.frozen && <p>冻结 {selected.frozen} · 独立健康 {selected.healthy ?? 0}/{selected.frozen}</p>}
            <a href={currentURL} aria-label="当前入口深链">当前入口深链 ↗<code>{currentURL}</code></a>
          </div>
          {entry === "recovery" && <ol className="multi-phases" aria-label="恢复六阶段">
            {detail.phases.map(phase => <li key={phase.label}><strong>{phase.label}</strong>
              <span>{phase.status}</span>
              {phase.at && <time dateTime={phase.at}>{new Date(phase.at).toLocaleString("zh-CN", { hour12: false })}</time>}
            </li>)}
          </ol>}
        </section>
        <div className="multi-side">
          <section className="multi-card"><h2><Monitor size={18}/> 远程协助</h2><p>{remoteCopy[detail.remote]}</p></section>
          <section className="multi-card"><h2><OctagonPause size={18}/> 独立值守 Stop</h2>
            <p>值守止动和原账读回分别授权。Dashboard 仅提供只读状态。</p></section>
        </div>
      </div>
    </>}
  </div>;
}
