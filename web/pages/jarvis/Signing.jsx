import { hasGlobalAction } from "../../shell/capabilities.mjs";
import React, { useState } from "react";
import { ChevronRight, Layers, Plus, Search } from "lucide-react";
import { allJarvisItems } from "../../jarvis-business-client.mjs";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { DataTable } from "../../shared/DataTable.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { RoundSelect, selectOptions } from "../../shared/RoundSelect.jsx";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { usePagedCollection } from "../../shared/usePagedCollection.mjs";
import { consoleTabs } from "../../shell/navigation.mjs";
import { consoleHref } from "../../shell/route.mjs";
import { reviewPage, validTrack } from "./governance-review.mjs";
import { canGovern, ReadNotice, ReviewDate, useReviewAccess, useReviewRead } from "./GovernanceReviewUI.jsx";
import { EntryDetail, SignerDetail, SignerStatus, signerPurpose, stateOf } from "./SigningDetail.jsx";
import { RegisterEntry, RegisterSigner } from "./SigningDialogs.jsx";
import "./signing.css";

const signers = reviewPage("/catalog/signers", "signers", row => validTrack(row?.track) && validTrack(row.key_id));
const entries = reviewPage("/catalog", "entries", row => validTrack(row?.track) && Number.isSafeInteger(row.sequence) && row.sequence > 0);
const trackList = signal => allJarvisItems("/catalog/tracks", "tracks", signal);
const entryStateOptions = selectOptions({ "": "全部状态", active: "已生效", withdrawn: "已撤回", expired: "已过期" });
const entryLink = (track, sequence, offset) => consoleHref("signing", "entries", {
  ...(track && { track }), ...(sequence && { sequence }), ...(offset && { offset }),
});

function TrackCards({ tracks, track, chooseTrack }) {
  return <>
    <ReadNotice name="发布轨道" read={tracks}/>
    {!!tracks.data?.length && <div className="signing-track-cards" role="group" aria-label="发布轨道高水位">
      {tracks.data.map(row => <button key={row.track} type="button" aria-pressed={row.track === track}
        onClick={() => chooseTrack(row.track === track ? "" : row.track)}>
        <Layers size={16} aria-hidden="true"/>
        <span>
          <strong title={row.track}>{row.track}</strong>
          <small>高水位 <code>high_sequence</code> <b>{row.high_sequence}</b></small>
        </span>
      </button>)}
    </div>}
  </>;
}

function SigningRowAction({ onClick }) {
  return <button type="button" aria-label="查看详情" className="signing-row-action" onClick={onClick}>
    详情<ChevronRight size={14} aria-hidden="true"/>
  </button>;
}

function SigningSurface({ tab, params, session, changeURL, reportAccessFailure, returnLink }) {
  const signerTab = tab === "signers";
  const [signerTrack, setSignerTrack] = useState("");
  const [queried, setQueried] = useState("");
  const [state, setState] = useState("");
  const [intent, setIntent] = useState(null);
  const [signer, setSigner] = useState(null);
  const [detailOrigin, setDetailOrigin] = useState(null);
  const [notice, setNotice] = useState("");
  const selected = !signerTab && params.sequence && validTrack(params.track) ? `${params.track}/${params.sequence}` : null;
  const origin = selected && detailOrigin?.id === selected ? detailOrigin : null;
  const track = signerTab ? signerTrack : origin?.track ?? params.track ?? "";
  const offset = origin?.offset ?? params.offset;
  const tracks = useReviewRead("tracks", trackList, reportAccessFailure);
  const page = usePagedCollection({ listKey: signerTab ? "jarvis-signers" : "jarvis-catalog", source: signerTab ? signers : entries,
    filters: { track, offset }, scopeGeneration: session.version, tab });
  useReviewAccess(page.error, reportAccessFailure);
  const canWrite = canGovern(session, "catalog");
  const tabs = consoleTabs("signing", session);
  const keyword = queried.trim().toLowerCase();
  const label = signerTab ? "签名者" : "签名条目";
  const rows = page.items.filter(row => signerTab || ((!state || stateOf(row) === state) && (!keyword ||
    [row.track, String(row.sequence), `${row.track}/${row.sequence}`, row.key_id, row.file_id, row.manifest_sha256]
      .some(value => typeof value === "string" && value.toLowerCase().includes(keyword)))))
    .map(row => ({ ...row, id: `${row.track}/${signerTab ? row.key_id : row.sequence}` }));

  function reload() { tracks.retry(); page.retry(); }
  function chooseTrack(value) {
    if (signerTab) {
      setSignerTrack(value);
      if (offset) changeURL(consoleHref("signing", "signers"));
    } else changeURL(entryLink(value));
  }

  function openEntry(row) {
    setDetailOrigin({ id: row.id, track, offset });
    changeURL(entryLink(row.track, row.sequence, offset));
  }

  const columns = signerTab ? [
    { key: "key_id", header: "密钥标识", renderCell: row => <div className="signing-primary-cell">
      <button type="button" className="signing-row-link" onClick={() => setSigner(row)}>{row.key_id}</button>
    </div> },
    { key: "purpose", header: "用途", renderCell: row => signerPurpose[row.purpose] ?? "—" },
    { key: "track", header: "发布轨道", atomic: true, renderCell: row => <AtomicText value={row.track} copyable={false}/> },
    { key: "validity", header: "有效期", renderCell: row => <div className="signing-key-validity">
      <ReviewDate value={row.valid_from}/><span>至</span><ReviewDate value={row.valid_until}/>
    </div> },
    { key: "state", header: "状态", renderCell: row => <SignerStatus signer={row}/> },
    { key: "actions", header: "操作", renderCell: row => <SigningRowAction onClick={() => setSigner(row)}/> },
  ] : [
    { key: "id", header: "条目", renderCell: row => <div className="signing-primary-cell">
      <button type="button" className="signing-row-link" onClick={() => openEntry(row)}>{row.track} / {row.sequence}</button>
      <AtomicText value={row.file_id} copyable={false}/>
    </div> },
    { key: "track", header: "轨道", atomic: true, renderCell: row => <AtomicText value={row.track} copyable={false}/> },
    { key: "sequence", header: "序号", atomic: true, renderCell: row => <code>{row.sequence}</code> },
    { key: "key_id", header: "签名者", atomic: true, renderCell: row => <AtomicText value={row.key_id} copyable={false}/> },
    { key: "manifest_sha256", header: "清单 SHA-256", atomic: true, renderCell: row => <AtomicText value={row.manifest_sha256} copyLabel="复制清单 SHA-256"/> },
    { key: "state", header: "状态", renderCell: row => <StatusBadge domain="signing" status={stateOf(row)}/> },
    { key: "actions", header: "操作", renderCell: row => <SigningRowAction onClick={() => openEntry(row)}/> },
  ];

  const registerLabel = signerTab ? "登记签名公钥" : "登记签名条目";
  const firstCompletePage = !Number(offset) && page.page === 1 && page.hasNext === false && !page.capped;
  return <section className="signing-page" aria-labelledby="signing-heading">
    <header className="signing-heading">
      <div>
        <p className="signing-eyebrow">Jarvis 智能运维</p>
        <h1 id="signing-heading">签名目录</h1>
        <p>核对签名清单、发布轨道高水位与签名者密钥。</p>
      </div>
      <div className="signing-heading-actions">
        <span className="signing-phase">Phase 1 · 接入现有接口</span>
        {canWrite && <button type="button" className="ops-quiet-button signing-register-button" onClick={() => {
          setNotice("");
          setIntent(signerTab ? "signer" : "entry");
        }}><Plus size={14} aria-hidden="true"/>{registerLabel}</button>}
      </div>
    </header>
    <TrackCards {...{ tracks, track, chooseTrack }}/>
    <nav className="signing-tabs" aria-label="签名目录页签">
      {tabs.map(item => <a key={item.tab} href={item.href} aria-current={item.tab === tab ? "page" : undefined}>{item.label}</a>)}
    </nav>
    {notice && <p className="shared-notice" role="status">{notice}</p>}
    <section className="panel signing-table-panel" aria-labelledby="signing-table-heading">
      {signerTab ? <h2 id="signing-table-heading">签名者公钥</h2> : <>
        <h2 id="signing-table-heading" className="shared-sr-only">签名条目</h2>
        <div className="signing-filters">
          <label className="signing-search"><Search size={14} aria-hidden="true"/>
            <input type="search" aria-label="搜索条目、轨道或制品" placeholder="搜索条目、轨道或制品"
              value={queried} onChange={event => setQueried(event.target.value)}/>
          </label>
          <RoundSelect label="筛选状态" value={state} options={entryStateOptions} onChange={setState}/>
          {(page.hasNext || page.page > 1 || Number(offset) > 0) && <span className="signing-filter-hint">搜索和状态筛选仅限当前页</span>}
        </div>
      </>}
      <DataTable name={label} rows={rows} columns={columns} selectedKey={signerTab ? signer?.id : selected || undefined}
        onRowClick={signerTab ? setSigner : openEntry} loading={page.loading}
        error={page.error && { message: `${label}暂不可读取。` }} onRetry={page.retry} showEmptyTable
        empty={!signerTab && (state || keyword) ? "本页没有匹配的签名条目。" : `当前范围暂无${label}。`}/>
      {page.data && <Pagination listKey={label} page={page.page} pageSize={page.pageSize} total={firstCompletePage ? rows.length : undefined}
        hasNext={page.hasNext} capped={page.capped} numbered onChange={page.changePage}/>}
    </section>
    {signerTab && signer && <SignerDetail signer={signer} close={() => setSigner(null)}/>}
    {selected && <EntryDetail key={`${session.version}:${selected}`} track={params.track} sequence={params.sequence}
      {...{ canWrite, reportAccessFailure, returnLink }} close={() => changeURL(entryLink(track, null, offset))} onChanged={reload}/>}
    {canWrite && intent === "entry" && <RegisterEntry tracks={tracks.data ?? []} {...{ reload, reportAccessFailure }} close={() => setIntent(null)}
      done={row => {
        setIntent(null);
        setQueried("");
        setState("");
        setNotice("签名条目已登记。");
        tracks.retry();
        page.changePage({ page: 1, pageSize: page.pageSize });
        changeURL(entryLink(row.track, row.sequence));
      }}/>}
    {canWrite && intent === "signer" && <RegisterSigner {...{ reload, reportAccessFailure }} close={() => setIntent(null)}
      done={() => { setIntent(null); reload(); setNotice("签名公钥已登记。"); }}/>}
  </section>;
}

export function Signing({ session, tab = "entries", ...props }) {
  if (!hasGlobalAction(session.identity, "governance.read") || session.capabilities?.catalog !== true) return <section className="jv-panel"><h1>访问受限</h1></section>;
  return <SigningSurface key={`${session.version}:${tab}`} {...{ session, tab, ...props }}/>;
}
