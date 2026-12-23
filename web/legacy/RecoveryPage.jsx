import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { Check, FileText, LockKeyhole, RefreshCw, Search, ShieldCheck } from "lucide-react";
import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { states, surfaceFor } from "../catalog.mjs";
import { ConsoleDialog, ConsoleNotice } from "../console-layout.jsx";
import { CaseSidebar } from "../case-sidebar.jsx";
import { makeCaseSurface } from "../case-catalog.mjs";
import { approveRecovery, eventLink, previewPath, readCases, readDetail, readLink, readList, readOriginal, recoveryPath } from "../client.mjs";

const icon = Icon => <Icon size={16} strokeWidth={1.8} aria-hidden="true"/>;
const tones = { PROPOSED: ["待审批", "orange"], APPROVED: ["已批准", "blue"], DISPATCHED: ["已派发", "blue"],
  HEALTHY: ["HEALTHY", "success"], HOLD: ["HOLD", "error"], EXPIRED: ["已过期", "neutral"] };
const Status = ({ state }) => <Badge label={tones[state][0]} variant={tones[state][1]}/>;
const Timestamp = ({ at }) => at ? <time dateTime={at}>{new Date(at).toLocaleString("zh-CN", { hour12: false })}</time> : <>—</>;
function Timeline({ items }) {
  return <section className="section" aria-labelledby="timeline">
    <h3 id="timeline">恢复时间线</h3><ol className="timeline">{items.map((phase, index) =>
      <li key={phase.label} className={phase.at ? "recorded" : ""}>
        <span className="step">{phase.at ? icon(Check) : index + 1}</span>
        <strong>{phase.label}</strong><span>{phase.status}</span>{phase.at && <Timestamp at={phase.at}/>}
      </li>)}</ol>
  </section>;
}
function Proposal({ summary }) {
  return <section className="section"><div className="section-heading"><h3>提案摘要</h3>
    {summary.proposalState && <Badge label={summary.proposalState} variant="purple"/>}</div>
    <p>{summary.title}</p>
    {summary.rationale && <p>{summary.rationale}</p>}
    {summary.recommendation && <p>建议动作 · <code>{summary.recommendation}</code></p>}
  </section>;
}
function Evidence({ rows }) {
  return <section className="section"><h3>支持证据与缺项</h3><dl>{rows.map(row => <div key={row.label}>
    <dt>{row.label}</dt><dd>{row.value ? <code>{row.value}</code> : "暂无记录"} {row.at && <Timestamp at={row.at}/>}</dd>
  </div>)}</dl></section>;
}
function RecoverySurface({ job }) {
  // Only the typed API adapter creates messages. No markup, remote catalog,
  // callbacks or frames are accepted from the API or from the browser URL.
  const { createSurface: surface } = surfaceFor(job);
  const bind = spec => surface.dataModel[spec["@path"].slice(1)];
  const renderers = {
    RecoveryTimeline: node => <Timeline items={bind(node.items)}/>,
    ProposalSummary: node => <Proposal summary={bind(node.summary)}/>,
    EvidenceTable: node => <Evidence rows={bind(node.rows)}/>,
  };
  return surface.components[0].children.map(id => {
    const node = surface.components.find(candidate => candidate.id === id);
    return <React.Fragment key={id}>{renderers[node.component](node)}</React.Fragment>;
  });
}

function OriginalDialog({ raw, version, close }) {
  return <ConsoleDialog labelledBy="original-title" close={close}>
    <div className="section"><div className="section-heading"><h2 id="original-title">核对提案原件</h2>
      <Badge label="SHA-256 匹配" variant="success"/></div>
      <p><code>{version}</code></p><pre>{raw}</pre>
      <Button label="关闭" onClick={close} autoFocus/>
    </div>
  </ConsoleDialog>;
}

const restartAction = "restart_demo_after_approval";
const approvalInvalidated = "当前提案、批准资格或有效期已变更，请重新审阅。";
function approvalEligible(job, now = Date.now()) {
  return job?.state === "PROPOSED" && job.recommendation === restartAction &&
    (job.expires == null || now < Date.parse(job.expires));
}

function matchesApproval(snapshot, candidate) {
  const job = snapshot?.job;
  return snapshot?.canReadOriginal && approvalEligible(job) &&
    ["id", "version", "target", "targetGeneration", "recommendation", "expires"].every(key => job[key] === candidate[key]);
}

function ApprovalDialog({ job, raw, now, close, submit }) {
  const [reviewed, setReviewed] = useState(false);
  const seconds = job.expires == null ? null : Math.max(0, Math.ceil((Date.parse(job.expires) - now) / 1000));
  return <ConsoleDialog labelledBy="approval-title" className="approval-dialog" modal initialFocus="#approval-cancel" close={close}>
    <div className="section approval-body">
      <div className="section-heading"><h2 id="approval-title">确认批准恢复</h2><Badge label="SHA-256 匹配" variant="success"/></div>
      <dl>
        <div><dt>事件 ID</dt><dd><code>{job.id}</code></dd></div>
        <div><dt>目标</dt><dd><code>{job.target}</code></dd></div>
        {job.targetGeneration != null && <div><dt>目标代际</dt><dd>{job.targetGeneration}</dd></div>}
        <div><dt>固定动作</dt><dd><code>{job.recommendation}</code></dd></div>
        <div><dt>有效期</dt><dd>{seconds == null ? "账本未给出截止时间" :
          <><Timestamp at={job.expires}/> · <span>{seconds ? "剩余 " + seconds + " 秒" : "已到期"}</span></>}</dd></div>
        <div><dt>完整 SHA-256</dt><dd><code>{job.version}</code></dd></div>
      </dl>
      <h3>提案原文</h3>
      <pre tabIndex={0} aria-label="提案原文">{raw}</pre>
    </div>
    <footer className="section approval-footer">
      <CheckboxInput label="我已核对原文、完整 SHA-256、目标及有效期" value={reviewed} onChange={setReviewed}/>
      <div className="approval-actions">
        <Button id="approval-cancel" label="取消" onClick={close}/>
        <Button label="确认批准" variant="primary" isDisabled={!reviewed || seconds === 0} onClick={() => submit(reviewed)}/>
      </div>
    </footer>
  </ConsoleDialog>;
}
function CaseInspect({ job, close }) {
  const { evidence } = surfaceFor(job).createSurface.dataModel;
  const groups = [
    ["已记录的证据", evidence.filter(row => row.value), "当前恢复账本没有可核对的证据引用。"],
    ["仍缺少的证据", evidence.filter(row => !row.value), "上述三类证据均已有记录。"],
  ];
  return <ConsoleDialog labelledBy="case-inspect-title" className="case-inspect-dialog" close={close}>
    <header className="section"><h2 id="case-inspect-title">Inspect · 当前证据</h2>
      <p className="case-inspect-event"><strong>{job.title}</strong> · <code>{job.id}</code></p>
      <p>{job.message}</p>
    </header>
    {groups.map(([label, rows, empty]) => <section className="section case-evidence-group" key={label}>
      <h3>{label}</h3>
      {rows.length ? <dl>{rows.map(row => <div key={row.label}>
        <dt>{row.label}</dt><dd>{row.value ? <><code>{row.value}</code>{row.at && <> <Timestamp at={row.at}/></>}</> : "暂无记录"}</dd>
      </div>)}</dl> : <p>{empty}</p>}
    </section>)}
    <footer className="section"><Button label="关闭" onClick={close} autoFocus/></footer>
  </ConsoleDialog>;
}

function caseNotice(id, version, notice) {
  return { id, version, message: makeCaseSurface(id, { notice, cards: [] }) };
}

export function RecoveryPage({ searchParams, changeURL, reportAccessFailure, unified }) {
  const [link, setLink] = useState(() => readLink(searchParams));
  const [rows, setRows] = useState([]);
  const [detail, setDetail] = useState(null);
  const [caseView, setCaseView] = useState(null);
  const [inspect, setInspect] = useState(false);
  const caseSeen = useRef(null);
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState(() => {
    const state = new URLSearchParams(searchParams).get("state");
    return states.includes(state) ? state : "";
  });
  const [error, setError] = useState(null);
  const [original, setOriginal] = useState(null);
  const [originalError, setOriginalError] = useState("");
  const [waiting, setWaiting] = useState(true);
  const [loadingOriginal, setLoadingOriginal] = useState(false);
  const [approval, setApproval] = useState(null);
  const [approvalBusy, setApprovalBusy] = useState(false);
  const [approvalNotice, setApprovalNotice] = useState(null);
  const [approvalClock, setApprovalClock] = useState(Date.now);
  const [refresh, setRefresh] = useState(0);
  const recoveryRequest = useRef(null);
  const originalRequest = useRef(null);
  const approvalRequest = useRef(null);
  const chosen = useRef(link);
  const visibleDetail = useRef(null);
  const session = useRef(null);
  function clearOriginal() {
    originalRequest.current?.abort();
    originalRequest.current = null;
    setOriginal(null);
    setOriginalError("");
    setLoadingOriginal(false);
  }
  function clearApproval() {
    approvalRequest.current?.controller.abort();
    approvalRequest.current = null;
    setApproval(null);
    setApprovalBusy(false);
  }
  function invalidateApproval() {
    if (!approvalRequest.current) return;
    clearApproval();
    setApprovalNotice({ error: true, text: approvalInvalidated });
  }
  function clearCases() {
    setCaseView(null);
    setInspect(false);
  }
  function select(next, push = true) {
    recoveryRequest.current?.abort();
    clearOriginal();
    clearApproval();
    setApprovalNotice(null);
    clearCases();
    caseSeen.current = null;
    chosen.current = next;
    setLink(next);
    const path = eventLink(previewPath, next.id, next.version);
    if (push) changeURL(path);
  }
  function reload() {
    recoveryRequest.current?.abort();
    clearOriginal();
    clearApproval();
    setApprovalNotice(null);
    clearCases();
    setRefresh(previous => previous + 1);
  }
  function loseAccess(failure) {
    recoveryRequest.current?.abort();
    clearOriginal();
    clearApproval();
    clearCases();
    caseSeen.current = null;
    visibleDetail.current = null;
    setRows([]);
    setDetail(null);
    setWaiting(false);
    setError(failure);
  }

  useLayoutEffect(() => () => approvalRequest.current?.controller.abort(), []);

  useEffect(() => {
    function restore() {
      select(readLink(location.search), false);
      setRefresh(previous => previous + 1);
    }
    function returnToPage(event) {
      if (event.persisted) restore();
    }
    addEventListener("pageshow", returnToPage);
    return () => {
      originalRequest.current?.abort();
      removeEventListener("pageshow", returnToPage);
    };
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    recoveryRequest.current = controller;
    let pending = false;
    let closed = false;

    async function load() {
      if (pending || closed || controller.signal.aborted) return;
      pending = true;
      clearCases();
      try {
        const list = await readList(controller.signal);
        if (controller.signal.aborted) return;
        const requested = chosen.current;
        const id = requested.valid ? requested.id || list[0]?.id : "";
        let snapshot = null;
        let unavailableID = "";
        let eventError = requested.valid ? null : new Error("事件或提案版本无效。");
        if (id) {
          try { snapshot = await readDetail(id, controller.signal); }
          catch (failure) {
            if (failure.status !== 404) throw failure;
            eventError = failure;
            unavailableID = id;
          }
        }
        if (controller.signal.aborted || requested !== chosen.current) return;
        const prior = visibleDetail.current;
        if (snapshot?.job.id !== prior?.job.id || snapshot?.job.version !== prior?.job.version ||
            snapshot?.canReadOriginal !== prior?.canReadOriginal) clearOriginal();
        if (approvalRequest.current && !matchesApproval(snapshot, approvalRequest.current.job)) invalidateApproval();
        visibleDetail.current = snapshot;
        setRows(unavailableID ? list.filter(row => row.id !== unavailableID) : list);
        setDetail(snapshot);
        setError(eventError);
        if (snapshot && (!requested.version || requested.version === snapshot.job.version)) {
          const { id, version } = snapshot.job;
          const previous = caseSeen.current?.id === id ? caseSeen.current : null;
          if (!snapshot.canReadCases) {
            if (previous) setCaseView(caseNotice(id, version, "access-lost"));
            return;
          }
          if (previous && previous.version !== version) {
            setCaseView(caseNotice(id, version, "version-changed"));
            return;
          }
          try {
            const projection = await readCases(id, version, controller.signal);
            const { cards } = projection.createSurface.dataModel;
            const keys = await Promise.all(cards.map(async ({ rank, ...card }) => {
              const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(card)));
              return Array.from(new Uint8Array(digest)).join(",");
            }));
            if (controller.signal.aborted || requested !== chosen.current) return;
            const withdrawn = previous?.keys.some(key => !keys.includes(key));
            const message = withdrawn ? makeCaseSurface(id, { notice: "withdrawn", cards }) : projection;
            caseSeen.current = { id, version, keys: withdrawn ? previous.keys : keys };
            setCaseView({ id, version, message });
          } catch (failure) {
            if (controller.signal.aborted || requested !== chosen.current) return;
            if (failure.status === 401 || failure.status === 403) throw failure;
            if (failure.status === 409) setCaseView(caseNotice(id, version, "version-changed"));
            else if (failure.status === 404) setCaseView(caseNotice(id, version, "access-lost"));
            else setCaseView({ id, version, unavailable: true });
          }
        }
      } catch (failure) {
        if (controller.signal.aborted) return;
        clearOriginal();
        invalidateApproval();
        clearCases();
        visibleDetail.current = null;
        caseSeen.current = null;
        setRows([]);
        setDetail(null);
        setError(failure);
        // A revoked or expired session must explicitly reauthenticate.
        closed = reportAccessFailure(failure.status);
      } finally {
        pending = false;
        if (!controller.signal.aborted) setWaiting(false);
      }
    }
    session.current = load;
    load();
    const timer = setInterval(load, 10000);
    addEventListener("focus", load);
    function leavePage() {
      controller.abort();
      caseSeen.current = null;
      visibleDetail.current = null;
      flushSync(() => {
        clearOriginal();
        clearApproval();
        setApprovalNotice(null);
        clearCases();
        setRows([]);
        setDetail(null);
        setWaiting(true);
      });
    }
    addEventListener("pagehide", leavePage);
    return () => {
      controller.abort();
      if (recoveryRequest.current === controller) recoveryRequest.current = null;
      clearInterval(timer);
      removeEventListener("focus", load);
      removeEventListener("pagehide", leavePage);
      if (session.current === load) session.current = null;
    };
  }, [link, refresh]);

  const job = detail?.job;
  const current = job && (!link.id || link.id === job.id) && link.valid ? job : null;
  const stale = current && link.version && link.version !== current.version;
  const activeCase = current && caseView?.id === current.id && caseView.version === current.version ? caseView : null;
  const showCases = current && (detail.canReadCases || activeCase);
  const caseMessage = showCases && stale ? caseNotice(current.id, current.version, "version-changed").message : activeCase?.message;
  const draftAvailable = current && !stale && detail.canReadOriginal;
  const now = Math.max(approvalClock, Date.now());
  const canApprove = draftAvailable && approvalEligible(current, now);
  const approvalDeadline = draftAvailable && current.state === "PROPOSED" ? current.expires : null;
  const handoff = canApprove ? eventLink(recoveryPath, current.id, current.version) : "";
  const accessLost = error?.status === 401 || error?.status === 403;
  const filtered = rows.filter(row => (!filter || row.state === filter) &&
    [row.id, row.target, row.title].some(value => value.toLowerCase().includes(search.trim().toLowerCase())));

  useEffect(() => {
    if (approvalDeadline == null) return;
    const deadline = Date.parse(approvalDeadline);
    let timer;
    function tick() {
      const time = Date.now();
      setApprovalClock(time);
      if (time >= deadline) invalidateApproval();
      else timer = setTimeout(tick, Math.min(1000, deadline - time));
    }
    tick();
    return () => clearTimeout(timer);
  }, [approvalDeadline]);

  async function inspectOriginal() {
    if (!draftAvailable || loadingOriginal || approvalRequest.current) return;
    clearOriginal();
    const controller = new AbortController();
    originalRequest.current = controller;
    setLoadingOriginal(true);
    try {
      const raw = await readOriginal(current.id, current.version, controller.signal);
      if (!controller.signal.aborted) setOriginal({ raw, id: current.id, version: current.version });
    } catch (failure) {
      if (!controller.signal.aborted) {
        if (reportAccessFailure(failure.status)) {
          loseAccess(failure);
        } else {
          if (failure.status === 404) session.current?.();
          setOriginalError(failure.message);
        }
      }
    } finally {
      if (!controller.signal.aborted) setLoadingOriginal(false);
    }
  }

  function handleApprovalFailure(failure) {
    clearApproval();
    setApprovalNotice({ error: true, text: failure.message });
    if (reportAccessFailure(failure.status)) {
      loseAccess(failure);
    } else {
      if (failure.status === 404) loseAccess(failure);
      // A failed or interrupted response can follow a server-side commit.
      recoveryRequest.current?.abort();
      setRefresh(previous => previous + 1);
    }
  }

  async function prepareApproval() {
    if (!canApprove || !matchesApproval(visibleDetail.current, current) || approvalRequest.current) return;
    clearOriginal();
    const controller = new AbortController();
    const request = { controller, job: current, phase: "prepare" };
    approvalRequest.current = request;
    setApprovalBusy(true);
    setApprovalNotice(null);
    try {
      const latest = await readDetail(current.id, controller.signal);
      if (controller.signal.aborted) return;
      if (!matchesApproval(latest, current)) throw new Error(approvalInvalidated);
      const raw = await readOriginal(current.id, current.version, controller.signal);
      if (controller.signal.aborted) return;
      if (!matchesApproval(visibleDetail.current, current)) throw new Error(approvalInvalidated);
      request.phase = "review";
      setApproval({ job: current, raw });
      setApprovalBusy(false);
    } catch (failure) {
      if (!controller.signal.aborted) handleApprovalFailure(failure);
    }
  }

  async function submitApproval(reviewed) {
    const request = approvalRequest.current;
    if (!reviewed || request?.phase !== "review") return;
    const { job, controller } = request;
    if (!canApprove || !matchesApproval(visibleDetail.current, job)) {
      invalidateApproval();
      return;
    }
    request.phase = "submit";
    setApproval(null);
    setApprovalBusy(true);
    try {
      const updated = await approveRecovery(job.id, job.version, controller.signal);
      if (controller.signal.aborted) return;
      recoveryRequest.current?.abort();
      clearApproval();
      const snapshot = { ...visibleDetail.current, job: updated };
      visibleDetail.current = snapshot;
      setDetail(snapshot);
      setRows(previous => previous.map(row => row.id === updated.id ? updated : row));
      setApprovalNotice({ error: false, text: "审批已记录。当前阶段 " + updated.state + "。" });
      setRefresh(previous => previous + 1);
    } catch (failure) {
      if (!controller.signal.aborted) handleApprovalFailure(failure);
    }
  }

  return <>
        <div className="intro"><div><h1>恢复事件中心</h1><p>查看事件进度、提案摘要与独立健康记录。</p></div>
        </div>
        <div className={"grid" + (showCases ? " with-cases" : "")}>
          <section className="panel" aria-label="恢复事件列表">
            <div className="section"><div className="section-heading"><h2>事件队列 <small>{filtered.length} 项</small></h2>
              <Button label="刷新" icon={icon(RefreshCw)} variant="ghost" onClick={reload}/></div>
              <label className="search">{icon(Search)}<input aria-label="搜索事件" placeholder="搜索事件、目标或现象" value={search} onChange={e => setSearch(e.target.value)}/></label>
              <label className="filter">状态 <select aria-label="按状态筛选" value={filter} onChange={e => setFilter(e.target.value)}>
                <option value="">全部</option>{states.map(state => <option key={state} value={state}>{tones[state][0]}</option>)}
              </select></label>
            </div>
            <ul className="queue">{filtered.map(row => <li key={row.id}><button type="button" aria-current={row.id === current?.id ? "true" : undefined}
              onClick={() => select({ id: row.id, version: row.version, valid: true })}>
              <span><strong>{row.title}</strong><small>{row.id} · {row.target}</small></span><Status state={row.state}/>
            </button></li>)}</ul>
            {!waiting && !error && !filtered.length && <ConsoleNotice state="empty">当前没有可见的匹配事件。</ConsoleNotice>}
          </section>
          <article className="panel" aria-label="恢复事件详情" aria-busy={waiting}>
            {waiting && <ConsoleNotice state="loading">正在读取恢复账本…</ConsoleNotice>}
            {error && <ConsoleNotice state={accessLost ? "access" : "error"}>{error.message}</ConsoleNotice>}
            {approvalNotice && <ConsoleNotice state={approvalNotice.error ? "error" : "success"}>{approvalNotice.text}</ConsoleNotice>}
            {!waiting && !error && !current && <ConsoleNotice state="empty">暂无可显示的事件详情。</ConsoleNotice>}
            {current && <>
              <div className="section detail-head"><div className="detail-identity"><code>{current.id}</code><h2>{current.title}</h2>
                <p>{current.target}</p></div><div className="case-detail-actions"><Status state={current.state}/>
                  {showCases && <button className="case-jump" type="button" aria-controls="case-suggestions" onClick={() => {
                    const panel = document.getElementById("case-suggestions");
                    panel?.focus({ preventScroll: true });
                    panel?.scrollIntoView({block:"start"});
                  }}>案例建议 <span aria-hidden="true">↓</span></button>}</div></div>
              <div className="section message"><ShieldCheck size={16} aria-hidden="true"/><span>{current.message}</span></div>
              {canApprove && <div className="section recovery-actions">
                <Button label="批准恢复" variant="primary" isLoading={approvalBusy} onClick={prepareApproval}/>
                {!unified && <a className="recovery-handoff" href={handoff}>打开此版本的审批链接</a>}
              </div>}
              {stale && <div className="section warning" role="status">提案版本已变更。当前链接仅用于定位事件。
                <Button label="打开当前版本" onClick={() => select({ id: current.id, version: current.version, valid: true })}/></div>}
              <RecoverySurface job={current}/>
              <section className="section"><div className="section-heading"><h3>原件与版本</h3>{icon(LockKeyhole)}</div>
                <dl><div><dt>提案 SHA-256</dt><dd><code>{current.version}</code></dd></div>
                  <div><dt>提案有效期</dt><dd><Timestamp at={current.expires}/></dd></div>
                  {current.dispatchExpires && <div><dt>执行许可截止</dt><dd><Timestamp at={current.dispatchExpires}/></dd></div>}</dl>
                {draftAvailable && <Button label="核对提案原件" icon={icon(FileText)} isLoading={loadingOriginal} isDisabled={approvalBusy} onClick={inspectOriginal}/>}
                {originalError && <p className="warning" role="alert">{originalError}</p>}
              </section>
            </>}
          </article>
          {showCases && <CaseSidebar key={current.id + ":" + current.version} message={caseMessage}
            unavailable={activeCase?.unavailable} refresh={reload} inspect={() => setInspect(true)}
            openCurrent={() => select({ id: current.id, version: "", valid: true })}/>}
        </div>
    {inspect && activeCase?.message && !stale && <CaseInspect job={current} close={() => setInspect(false)}/>}
    {original && draftAvailable && original.id === current.id && original.version === current.version &&
      <OriginalDialog {...original} close={clearOriginal}/>}
    {approval && canApprove && matchesApproval(detail, approval.job) &&
      <ApprovalDialog {...approval} now={now} close={clearApproval} submit={submitApproval}/>}
  </>;
}
