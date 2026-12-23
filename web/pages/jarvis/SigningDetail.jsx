import React, { useState } from "react";
import { Download, FileText, ShieldCheck, Trash2, TriangleAlert } from "lucide-react";
import { jarvisPageSize, jarvisRequest } from "../../jarvis-business-client.mjs";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { OriginalBytes } from "../../shared/SignedMaterial.jsx";
import { decodeMaterialBase64 } from "../../shared/signed-material.mjs";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { consoleHref } from "../../shell/route.mjs";
import { Facts, ReadNotice, ReviewDate, useReviewRead } from "./GovernanceReviewUI.jsx";
import { catalogPath, canaryPlanTitle, readCatalogEntry, readTrackHighWater, validUUID,
  validateWithdrawal, verifyWithdrawalHighWater } from "./governance-review.mjs";
import { WithdrawEntry } from "./SigningDialogs.jsx";
import "./signing-detail.css";

export const signerPurpose = { publisher: "发布签名者", observer: "独立观察者" };
export const stateOf = row => row.withdrawn_at ? "withdrawn" : row.expires_at * 1000 <= Date.now() ? "expired" : "active";

export function signerStateOf(signer, now = Date.now()) {
  const from = Date.parse(signer.valid_from);
  const until = Date.parse(signer.valid_until);
  if (!Number.isFinite(from) || !Number.isFinite(until) || until <= from) return "unknown";
  return now < from ? "pending" : now >= until ? "expired" : "active";
}

export function SignerStatus({ signer }) {
  const status = signerStateOf(signer);
  return status === "pending" ? <span className="shared-status shared-status--neutral">
    <span className="shared-status-dot" aria-hidden="true"/>未生效
  </span> : <StatusBadge domain="signing" status={status}/>;
}

async function readOriginal(entry, signal) {
  const envelope = await jarvisRequest(catalogPath(entry.track, entry.sequence) + "/original", signal);
  if (envelope.manifest_sha256 !== entry.manifest_sha256) throw new Error("原件清单摘要与目录记录不一致。");
  if (!envelope.original || !envelope.signature) throw new Error("清单原件或签名不完整。");
  return envelope;
}

function ManifestOriginal({ entry, original, onVerified }) {
  return <>
    <ReadNotice name="清单原件" read={original}/>
    {original.data && <OriginalBytes title="清单原件" originalBase64={original.data.original}
      signatureBase64={original.data.signature} expectedSHA256={entry.manifest_sha256} onVerified={onVerified}/>}
  </>;
}

function CatalogOriginal({ entry, original, withdrawal, close }) {
  const title = withdrawal ? "撤回原件" : "签名条目原件";
  const envelope = original.data;
  return <Overlay title={title} subtitle={`${entry.track} / ${entry.sequence}`} open onClose={close}
    className="signing-original-dialog">
    <div className="signing-original-body">
      {withdrawal ? <>
        <ReadNotice name="撤回原件" read={original}/>
        {envelope && (envelope.withdrawal && envelope.withdrawal_signature ?
          <OriginalBytes title="撤回原件" originalBase64={envelope.withdrawal} signatureBase64={envelope.withdrawal_signature}
            allowComputedOnly validateJSON={json => {
              const failure = validateWithdrawal(json, entry);
              if (failure) throw new Error(failure);
            }}/> : <p className="shared-notice shared-notice--error" role="alert">撤回原件或签名不完整。</p>)}
      </> : <ManifestOriginal {...{ entry, original }}/>}
    </div>
    <footer className="signing-drawer-footer">
      <button type="button" className="ops-quiet-button" onClick={close}>关闭原件</button>
    </footer>
  </Overlay>;
}

function downloadOriginal(entry, material) {
  const bytes = decodeMaterialBase64(material.originalBase64);
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/json" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `${entry.track}-${entry.sequence}.json`;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function LinkedCanary({ entry, reportAccessFailure }) {
  const related = useReviewRead(`${entry.track}/${entry.sequence}`,
    signal => jarvisRequest("/canary?offset=0", signal), reportAccessFailure);
  const plans = related.data?.plans;
  const matches = Array.isArray(plans) ? plans.filter(row => validUUID(row.id) && row.track === entry.track &&
    (row.sequence === entry.sequence || row.rollback_sequence === entry.sequence)) : [];
  return <section className="signing-detail-card" aria-label="关联 Canary 评审">
    <h3>关联 Canary 评审</h3>
    <ReadNotice name="评审关联" read={related}/>
    {Array.isArray(plans) && (matches.length ? <ul className="signing-related-list">{matches.map(row => <li key={row.id}>
      <a href={consoleHref("canary", null, { id: row.id })}>
        <strong>{canaryPlanTitle(row)}</strong><AtomicText value={row.id} copyable={false}/>
      </a>
      <StatusBadge domain="canary" status={row.state}/>
    </li>)}</ul> : <p className="signing-detail-muted">最近一页暂无关联评审。</p>)}
    {Array.isArray(plans) && plans.length === jarvisPageSize && <a href={consoleHref("canary")}>浏览全部 Canary 评审</a>}
  </section>;
}

export function EntryDetail({ track, sequence, close, onChanged, canWrite, reportAccessFailure, returnLink }) {
  const detail = useReviewRead(`${track}/${sequence}`, signal => readCatalogEntry(track, sequence, signal), reportAccessFailure);
  const entry = detail.data;
  const original = useReviewRead(canWrite && entry &&
    JSON.stringify([entry.track, entry.sequence, entry.manifest_sha256, entry.withdrawn_at]),
  signal => readOriginal(entry, signal), reportAccessFailure);
  const [verifiedMaterial, setVerifiedMaterial] = useState(null);
  const [overlay, setOverlay] = useState(null);
  const [highWater, setHighWater] = useState(null);
  const [rechecking, setRechecking] = useState(0);
  const recheck = useReviewRead(rechecking > 0 && `high:${rechecking}`, signal => readTrackHighWater(track, signal), reportAccessFailure);
  const verified = highWater && (recheck.data === undefined ? highWater.verified :
    verifyWithdrawalHighWater(highWater.before, recheck.data, Number(sequence)));
  const exactMaterial = verifiedMaterial?.verified && verifiedMaterial.sha256 === entry?.manifest_sha256 &&
    verifiedMaterial.originalBase64 === original.data?.original ? verifiedMaterial : null;

  function reload() { detail.retry(); onChanged(); }

  return <>
    <Overlay title="签名条目详情" subtitle={`${track} / ${sequence} · 签名条目`} open kind="right-drawer"
      className="signing-detail-drawer" onClose={close}>
      <section className="signing-drawer-region" aria-label="签名条目详情">
        <div className="signing-drawer-body">
          {returnLink}
          <ReadNotice read={detail} name="签名条目详情"/>
          {entry && <>
            <div className="signing-detail-card">
              <header className="signing-detail-card-heading">
                <h3><FileText size={15} aria-hidden="true"/>签名清单</h3><StatusBadge domain="signing" status={stateOf(entry)}/>
              </header>
              <Facts entries={[["发布轨道", <AtomicText value={entry.track} copyable={false}/>], ["条目序号", entry.sequence],
                ["签名者", <AtomicText value={entry.key_id}/>], ["制品 ID", <AtomicText value={entry.file_id}/>],
                ["制品 SHA-256", <AtomicText value={entry.artifact_sha256}/>], ["登记人", entry.registered_by],
                ["登记时间", <ReviewDate value={entry.registered_at}/>], ["失效时间", <ReviewDate value={entry.expires_at}/>],
                ...(entry.withdrawn_at ? [["撤回人", entry.withdrawn_by], ["撤回时间", <ReviewDate value={entry.withdrawn_at}/>]] : [])]}/>
            </div>
            {!exactMaterial && <section className="signing-summary-digest" aria-label="清单 SHA-256">
              <span>清单 SHA-256 · 完整摘要</span><AtomicText value={entry.manifest_sha256} copyLabel="复制完整 SHA-256"/>
            </section>}
            {canWrite && <div className="signing-inline-original">
              <ManifestOriginal {...{ entry, original }} onVerified={setVerifiedMaterial}/>
            </div>}
            {entry.withdrawn_at && <div className="signing-withdrawal-note">
              <TriangleAlert size={16} aria-hidden="true"/>
              <div><strong>条目已撤回</strong>
                <p>发布轨道高水位持续保留。</p>
                {canWrite && <button type="button" className="ops-quiet-button" onClick={() => setOverlay("withdrawal")}>查看撤回原件</button>}
              </div>
            </div>}
            {highWater && <div className="shared-notice" role={verified ? "status" : "alert"}>
              {verified ? <p>撤回已确认，轨道高水位仍为 {recheck.data ?? highWater.after}（撤回前为 {highWater.before}）。</p> :
                <><p>撤回已确认。轨道高水位暂未通过复核，请重新读取核对。</p>
                  <button type="button" className="ops-quiet-button" disabled={recheck.loading}
                    onClick={() => setRechecking(value => value + 1)}>重新核对高水位</button></>}
            </div>}
            <LinkedCanary {...{ entry, reportAccessFailure }}/>
          </>}
        </div>
        <footer className="signing-drawer-footer">
          <button type="button" className="ops-quiet-button" aria-label="关闭签名条目详情" onClick={close}>关闭</button>
          {entry && canWrite && <>
            <button type="button" className="ops-quiet-button" onClick={() => setOverlay("original")}>
              <FileText size={14} aria-hidden="true"/>查看清单原件
            </button>
            <button type="button" className="ops-quiet-button" disabled={!exactMaterial}
              onClick={() => downloadOriginal(entry, exactMaterial)}><Download size={14} aria-hidden="true"/>下载原件</button>
            {!entry.withdrawn_at && <button type="button" className="ops-quiet-button signing-drawer-danger"
              onClick={() => setOverlay("withdraw")}><Trash2 size={14} aria-hidden="true"/>撤回条目</button>}
          </>}
        </footer>
      </section>
    </Overlay>
    {entry && canWrite && overlay && (overlay === "withdraw" ? <WithdrawEntry {...{ entry, reload, reportAccessFailure }}
      close={() => setOverlay(null)} done={result => { setHighWater(result); setOverlay(null); reload(); }}/> :
      <CatalogOriginal {...{ entry, original }} withdrawal={overlay === "withdrawal"} close={() => setOverlay(null)}/>)}
  </>;
}

export function SignerDetail({ signer, close }) {
  return <Overlay title="签名者详情" subtitle={signer.key_id} open kind="right-drawer" className="signing-detail-drawer" onClose={close}>
    <section className="signing-drawer-region" aria-label="签名者详情">
      <div className="signing-drawer-body">
        <div className="signing-detail-card">
          <header className="signing-detail-card-heading">
            <h3><ShieldCheck size={15} aria-hidden="true"/>签名者公钥</h3><SignerStatus signer={signer}/>
          </header>
          <Facts entries={[["发布轨道", signer.track], ["Key ID", <AtomicText value={signer.key_id}/>],
            ["签名用途", signerPurpose[signer.purpose]], ["生效时间", <ReviewDate value={signer.valid_from}/>],
            ["失效时间", <ReviewDate value={signer.valid_until}/>],
            ...(signer.public_key ? [["Ed25519 公钥 Base64", <AtomicText value={signer.public_key}/>]] : [])]}/>
        </div>
      </div>
      <footer className="signing-drawer-footer">
        <button type="button" className="ops-quiet-button" aria-label="关闭签名者详情" onClick={close}>关闭</button>
      </footer>
    </section>
  </Overlay>;
}
