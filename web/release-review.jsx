import React, { useEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Activity, CircleAlert, FileCheck2, FileText, Lock, RefreshCw } from "lucide-react";
import { ConsoleDialog } from "./console-layout.jsx";
import { belongsTo } from "./release-catalog.mjs";
import { reviewDetail, reviewIndex, reviewOriginal, reviewLink, reviewURL } from "./release-client.mjs";

const icon = Icon => <Icon size={16} aria-hidden="true"/>;
const titles = { canary: "Canary 批次评审", catalog: "签名目录" };
const states = { HOLD: ["HOLD", "orange"], VERIFIED: ["已验证", "success"],
  PENDING: ["待证据", "neutral"], WAITING_PRIOR: ["等待前批", "neutral"] };
const roleLabels = { forward: "正向候选", rollback: "已审旧配对", candidate: "签名候选" };
const status = key => <Badge label={states[key][0]} variant={states[key][1]}/>;
const format = value => new Date(value).toLocaleString("zh-CN", { hour12: false });
const percent = new Intl.NumberFormat("zh-CN", { style: "percent", maximumFractionDigits: 1 });

function ScopePills({ view }) {
  return <div className="review-pills">
    <Badge label={view.scope.tenant} variant="purple"/>
    <Badge label={view.scope.track + " · " + view.scope.profile} variant="neutral"/>
    <Badge label="生产 CLOSED" variant="neutral"/>
  </div>;
}

function Digest({ value }) {
  return <code className="review-digest">{value}</code>;
}

export function SignedCatalog({ view, originalAction }) {
  return <article className="panel review-card catalog-entry" aria-labelledby="catalog-entry-title">
    <header className="catalog-entry-head">
      <div>
        <div className="catalog-entry-labels">
          <Badge label={roleLabels[view.role]} variant="purple"/>
          <small>{view.schema.includes(".wp1.") ? "M1" : "M3"}</small>
          <Badge label={view.state === "AT_FLOOR" ? "当前 floor" : "签名已核验"} variant="success"/>
        </div>
        <h2 id="catalog-entry-title">{view.id}</h2>
      </div>
      {originalAction}
    </header>
    <div className="section">
      <dl className="catalog-fields">
        <div><dt>序号 / floor</dt><dd>{view.sequence} / {view.floor}</dd></div>
        <div><dt>修订</dt><dd>{view.revision}</dd></div>
        <div><dt>签名者</dt><dd>{view.signer} · Ed25519</dd></div>
        <div><dt>作用域</dt><dd>{view.scope.environment} · {view.scope.tenant} · {view.scope.track} · {view.scope.profile}</dd></div>
        <div><dt>证据有效期</dt><dd><time dateTime={view.notBefore}>{format(view.notBefore)}</time>
          {" – "}<time dateTime={view.expiresAt}>{format(view.expiresAt)}</time></dd></div>
        <div><dt>清单 SHA-256</dt><dd><Digest value={view.sha256}/></dd></div>
        <div><dt>配对绑定 SHA-256</dt><dd><Digest value={view.pairSha256}/></dd></div>
      </dl>
    </div>
    <section className="section" aria-labelledby="catalog-objects-title">
      <div className="section-heading">
        <h3 id="catalog-objects-title">制品与证据摘要</h3><small>{view.objects.length} 项</small>
      </div>
      <ul className="catalog-objects">{view.objects.map((row, i) => <li key={row.kind + ":" + i}>
        <div>
          <strong>{row.kind}</strong>
          {row.byteCount > 0 && <span>{row.byteCount} B</span>}
        </div>
        <Digest value={row.sha256}/>
      </li>)}</ul>
    </section>
  </article>;
}

function BatchEvidence({ batch }) {
  const rows = [["冻结分母", batch.frozen], ["领取", batch.claimed], ["效果", batch.effect],
    ["原回执", batch.receipts], ["有效独立观察", batch.observed], ["独立健康", batch.healthy]];
  return <section className="panel review-card">
    <header><div><small>{batch.id} · 冻结名单 {batch.frozen} 台</small><h2>批次进度与独立健康</h2></div>{status(batch.state)}</header>
    <div className="section">
      <div className="review-bars">{rows.map(([label, count]) => <div key={label}>
        <span>{label}</span><progress aria-label={label} max={batch.frozen} value={count}/><strong>{count} / {batch.frozen}</strong>
      </div>)}</div>
      <div className="review-metrics">
        <div>有效观察<strong>{batch.observed} / {batch.frozen}</strong></div>
        <div>缺测仍在分母<strong>{batch.missing} 台</strong></div>
        <div>效果未知<strong>{batch.unknown} 台</strong></div>
      </div>
      <p className="review-note">有效观察与独立健康均以冻结名单为分母。回执与心跳无法替代独立健康观察。</p>
      {batch.state === "HOLD" && <p className="review-hold">当前批次未满足继续条件，保留原领取与回执。</p>}
    </div>
  </section>;
}

function BatchThreshold({ label, count, frozen, minimum }) {
  const met = count * 100 >= minimum * frozen;
  return <div><dt>{label}</dt><dd>
    {percent.format(count / frozen)} <span className="muted">／ 门槛 {minimum}%</span>
    <span className="review-threshold" data-met={met}>{met ? "已达门槛" : "未达门槛"}</span>
  </dd></div>;
}

function PlanPair({ view }) {
  return <section className="panel review-card">
    <header><h2>计划与目录绑定</h2>{icon(FileCheck2)}</header>
    <div className="section review-pair">
      <dl><div><dt>计划 SHA-256</dt><dd><Digest value={view.sha256}/></dd></div></dl>
      {[view.catalog, view.rollback].map(entry => <dl key={entry.role}>
        <div><dt>{roleLabels[entry.role]}</dt><dd><a href={reviewURL("catalog", entry)}>{entry.id}</a></dd></div>
        <div><dt>修订 / 序号 / floor</dt><dd>{entry.revision} / {entry.sequence} / {entry.floor}</dd></div>
        <div><dt>清单 SHA-256</dt><dd><Digest value={entry.sha256}/></dd></div>
      </dl>)}
    </div>
  </section>;
}

export function CanaryReview({ view, originalAction }) {
  const [selected, setSelected] = useState(null);
  const batch = view.batches.find(b => b.id === selected) ?? view.batches.find(b => b.state === "HOLD") ?? view.batches[0];
  return <>
    <section className="review-hero" aria-label="当前评审判断"><div>
      <small>冻结计划 <code>{view.id}</code> · Rev {view.revision}</small>
      <h2>{view.state === "HOLD" ? "本计划保持 HOLD" : view.state === "VERIFIED" ? "合成观察已核对" : "等待批次证据"}</h2>
      <p>按冻结名单核对阶段进度、独立健康与评审条件。</p>
    </div><Activity size={32} aria-hidden="true"/></section>
    <div className="review-overview"><ScopePills view={view}/>{originalAction}</div>
    <section className="panel review-card" aria-labelledby="canary-batches">
      <header><h2 id="canary-batches">冻结批次</h2><small>{view.batches.length} 批</small></header>
      <div className="review-batch-list" role="group" aria-label="切换冻结批次">{view.batches.map(b =>
        <button type="button" key={b.id} aria-pressed={batch.id === b.id} onClick={() => setSelected(b.id)}>
          <b>{b.id}</b>{status(b.state)}<small>{b.healthy} / {b.frozen} 健康</small>
        </button>)}</div>
    </section>
    <div className="review-board">
      <BatchEvidence batch={batch}/>
      <section className="panel review-card"><header><h2>评审条件</h2>{icon(Lock)}</header>
        <div className="section"><dl>
          <div><dt>观察窗口</dt><dd>{batch.observationWindowSeconds} 秒</dd></div>
          <BatchThreshold label="独立观察覆盖率" count={batch.observed} frozen={batch.frozen} minimum={batch.minimumCoveragePercent}/>
          <BatchThreshold label="独立健康率" count={batch.healthy} frozen={batch.frozen} minimum={batch.minimumHealthyPercent}/>
          <div><dt>并发／预算</dt><dd>{batch.maxConcurrent} ／ {batch.budget}</dd></div>
        </dl><p className="muted">评审页只读取现有证据。正式签批、派发和回退保持闭门。</p></div>
      </section>
    </div>
    <PlanPair view={view}/>
  </>;
}

const loadingReview = { rows: [], current: null, result: null, notice: "loading" };
const canaryNotices = {
  loading: ["正在核对计划", "正在读取当前授权范围与冻结计划版本。"],
  empty: ["暂无可见计划", "当前授权范围内没有可供评审的 Canary 计划。等待计划进入评审后，可重新读取。"],
  stale: ["计划版本已失效", "当前版本已撤回或不可见，旧详情与原件已清空。可从列表选择获准的版本。"],
  denied: ["计划版本或评审权限已失效", "旧详情与原件已清空。请确认当前会话与授权范围后重新读取。"],
  unavailable: ["暂时无法读取计划", "旧详情与原件已清空。请重试读取当前计划。"],
};
const catalogNotices = {
  loading: ["正在读取签名目录", "正在核对授权范围、条目修订和清单摘要。"],
  empty: ["暂无可见目录", "当前授权范围内没有可核对的签名条目。目录更新后可重新读取。"],
  stale: ["目录引用已失效", "当前条目已撤回、引用不匹配或不可见。可从列表改选可见条目。"],
  denied: ["目录版本或读取权限已失效", "旧详情与原件已清空。请确认当前会话及授权范围后重新读取。"],
  unavailable: ["暂时无法读取目录", "旧详情与原件已清空。可重试读取签名目录。"],
};

function ReviewNotice({ view, state, reload }) {
  const canary = view === "canary";
  const [title, message] = (canary ? canaryNotices : catalogNotices)[state];
  return <section className="panel review-feedback" role="status">
    <span className="review-feedback-icon">{icon(state === "loading" || state === "empty" ? FileText : CircleAlert)}</span>
    <div><h2>{title}</h2><p>{message}</p>
      {state !== "loading" && <div className="review-feedback-actions">
        <Button label={canary ? "重新读取计划" : "重新读取目录"} variant="ghost" icon={icon(RefreshCw)} onClick={reload}/>
        {!canary && state === "stale" && <a href={reviewURL("catalog")}>返回可见目录</a>}
      </div>}
    </div>
  </section>;
}

function ReviewOriginalDialog({ raw, sha256, canary, close }) {
  return <ConsoleDialog className="review-original" labelledBy="review-original-title" close={close}>
    <div className="section">
      <h2 id="review-original-title">{icon(FileText)} {canary ? "核对计划原件" : "核对清单原件"}</h2>
      <p>SHA-256 匹配</p><Digest value={sha256}/><pre>{raw}</pre>
      <Button label="关闭" onClick={close} autoFocus/>
    </div>
  </ConsoleDialog>;
}

function authorityLost(error) {
  return [401, 403, 404].includes(error.status);
}

export function ReleaseReviewPage({ view, searchParams, changeURL, reportAccessFailure }) {
  const canary = view === "canary";
  const [{ rows, current, result, notice }, setReview] = useState(loadingReview);
  const [raw, setRaw] = useState(null);
  const [originalError, setOriginalError] = useState("");
  const [checkingOriginal, setCheckingOriginal] = useState(false);
  const [epoch, refresh] = useState(0);
  const originalRequest = useRef(null);
  const activeRequest = useRef(null);
  const [initialReference] = useState(() => reviewLink(searchParams));
  const reference = useRef(initialReference);

  function invalidateOriginal() {
    originalRequest.current?.abort();
    originalRequest.current = null;
    setRaw(null);
    setOriginalError("");
    setCheckingOriginal(false);
  }

  function clearReview(state = "loading") {
    activeRequest.current?.abort();
    activeRequest.current = null;
    invalidateOriginal();
    setReview({ ...loadingReview, notice: state });
  }

  function reload() {
    clearReview();
    refresh(n => n + 1);
  }

  useEffect(() => {
    const controller = new AbortController();
    activeRequest.current = controller;
    let suspended = false;

    async function readReview() {
      try {
        const index = await reviewIndex(controller.signal);
        if (controller.signal.aborted) return;
        const entries = canary ? index.plans : index.catalog;
        const bound = reference.current;
        const match = bound ? entries.find(row => belongsTo(row, bound)) : entries[0];
        if (!match) {
          setReview({ rows: entries, current: null, result: null, notice: bound ? "stale" : "empty" });
          return;
        }
        const { id, revision, sha256 } = match;
        const ref = { id, revision, sha256 };
        if (!bound) reference.current = ref;
        setReview({ rows: entries, current: ref, result: null, notice: "loading" });
        const value = await reviewDetail(view, ref, controller.signal);
        if (!controller.signal.aborted) setReview({ rows: entries, current: ref, result: value, notice: "" });
      } catch (error) {
        if (!controller.signal.aborted) {
          reportAccessFailure(error.status);
          clearReview(authorityLost(error) ? "denied" : "unavailable");
        }
      }
    }

    function resumeVisible() {
      if (!suspended && document.visibilityState === "visible") reload();
    }

    function reloadLocation() {
      reference.current = reviewLink(location.search);
      reload();
    }

    function leave() {
      suspended = true;
      reference.current = null;
      flushSync(() => clearReview());
    }

    function restore(event) {
      if (!event.persisted) return;
      suspended = false;
      reloadLocation();
    }

    readReview();
    const poll = setTimeout(resumeVisible, 30000);
    addEventListener("pageshow", restore);
    addEventListener("pagehide", leave);
    document.addEventListener("visibilitychange", resumeVisible);
    return () => {
      controller.abort();
      originalRequest.current?.abort();
      removeEventListener("pageshow", restore);
      removeEventListener("pagehide", leave);
      document.removeEventListener("visibilitychange", resumeVisible);
      clearTimeout(poll);
    };
  }, [view, epoch]);

  function select({ id, revision, sha256 }) {
    reference.current = { id, revision, sha256 };
    changeURL(reviewURL(view, reference.current));
    reload();
  }

  async function inspect() {
    if (!result?.canReadOriginal || checkingOriginal) return;
    invalidateOriginal();
    const controller = new AbortController();
    originalRequest.current = controller;
    setCheckingOriginal(true);
    try {
      const data = await reviewOriginal(view, result, controller.signal);
      if (!controller.signal.aborted) setRaw(data);
    } catch (error) {
      if (controller.signal.aborted) return;
      reportAccessFailure(error.status);
      if (authorityLost(error)) clearReview("denied");
      else setOriginalError(error.message);
    } finally {
      if (!controller.signal.aborted) setCheckingOriginal(false);
    }
  }

  const originalAction = result?.canReadOriginal && <Button label={canary ? "核对计划原件" : "核对清单原件"}
    icon={icon(FileCheck2)} isLoading={checkingOriginal} onClick={inspect}/>;
  return <div className={"review-page" + (canary ? " canary-page" : " catalog-page")}>
    <div className="intro"><div><h1>{titles[view]}</h1><p>{canary ? "核对冻结批次、独立健康与签名配对。" : "核对当前授权范围内的清单版本、配对与制品证据。"}</p></div></div>
    <div className="review-grid">
      <aside className="panel review-card"><header><h2>可见{canary ? "计划" : "目录"}</h2>
        <Button label="刷新" variant="ghost" icon={icon(RefreshCw)} onClick={reload}/></header>
        {rows.length > 0 && <ul className="queue">{rows.map(row => <li key={row.id + ":" + row.revision + ":" + row.sha256}>
          <button type="button" aria-current={belongsTo(row, current) ? "true" : undefined} onClick={() => select(row)}>
            <span><strong>{row.id}</strong><small>Rev {row.revision}{!canary && " · 序号 " + row.sequence}</small></span>
            {row.role && <Badge label={roleLabels[row.role]} variant="neutral"/>}</button></li>)}</ul>}
        {rows.length === 0 && notice === "empty" && <p className="section muted">暂无可见记录</p>}
      </aside>
      <div className="review-body">
        {notice && <ReviewNotice view={view} state={notice} reload={reload}/>}
        {originalError && <div role="alert" className="panel section warning">{originalError}</div>}
        {result && (canary ? <CanaryReview key={result.sha256} view={result} originalAction={originalAction}/> :
          <SignedCatalog view={result} originalAction={originalAction}/>)}
      </div>
    </div>
    {raw && result?.canReadOriginal && <ReviewOriginalDialog raw={raw} sha256={result.sha256} canary={canary} close={invalidateOriginal}/>}
  </div>;
}
