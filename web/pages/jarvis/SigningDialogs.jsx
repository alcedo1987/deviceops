import React, { useState } from "react";
import { ShieldCheck, TriangleAlert } from "lucide-react";
import { jarvisRequest } from "../../jarvis-business-client.mjs";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { RoundSelect, selectOptions } from "../../shared/RoundSelect.jsx";
import { SignedMaterial } from "../../shared/SignedMaterial.jsx";
import { Facts, ReviewMutation } from "./GovernanceReviewUI.jsx";
import {
  catalogPath, readTrackHighWater, signedBody, validTrack, validateManifest, validateWithdrawal, verifyWithdrawalHighWater,
} from "./governance-review.mjs";
import "./signing-dialogs.css";

const signerPurpose = { publisher: "发布签名者", observer: "独立观察者" };
const manifestFields = [
  ["track", "发布轨道"], ["sequence", "条目序号"], ["key_id", "签名者 Key ID"], ["file_id", "制品 ID"],
  ["artifact_sha256", "制品 SHA-256"], ["expires_at", "失效时间（Unix 秒）"],
];
const withdrawalFields = [
  ["track", "发布轨道"], ["sequence", "条目序号"], ["manifest_sha256", "清单 SHA-256"], ["reason", "撤回原因"],
];

function parseSigner(form) {
  const value = name => String(form.get(name) ?? "").trim();
  const track = value("track"), keyID = value("key_id"), purpose = value("purpose");
  const from = new Date(value("valid_from")), until = new Date(value("valid_until"));
  const base64 = value("public_key");
  let key;
  try { key = atob(base64); } catch { /* valid data required below */ }
  if (!validTrack(track) || !validTrack(keyID) || !Object.hasOwn(signerPurpose, purpose) || key?.length !== 32 ||
      !(until.getTime() > from.getTime())) {
    throw Object.assign(new Error("请核对轨道、Key ID、Ed25519 公钥和有效期。"), { status: 400 });
  }
  return { track, key_id: keyID, public_key: btoa(key), purpose, valid_from: from.toISOString(), valid_until: until.toISOString() };
}

export function RegisterSigner({ close, done, reload, reportAccessFailure }) {
  return <ReviewMutation title="登记签名公钥" subtitle="登记 32 字节 Ed25519 公钥。" confirmLabel="登记公钥"
    className="signing-mutation" {...{ close, done, reload, reportAccessFailure }}
    confirm={async (form, signal) => {
      const payload = parseSigner(form);
      const reply = await jarvisRequest("/catalog/signers", signal, payload);
      if (reply.track !== payload.track || reply.key_id !== payload.key_id || reply.purpose !== payload.purpose) {
        throw new Error("签名公钥登记回执无法核对。");
      }
      return reply;
    }}>
    <div className="signing-signer-fields">
      <label>轨道<input name="track" maxLength={80} required autoComplete="off"/></label>
      <label>签名者 Key ID<input name="key_id" maxLength={80} required autoComplete="off"/></label>
    </div>
    <label>签名用途<RoundSelect label="签名用途" name="purpose" options={selectOptions(signerPurpose)}/></label>
    <label>Ed25519 公钥 Base64<textarea name="public_key" rows={2} maxLength={48} required autoComplete="off" spellCheck={false}/></label>
    <div className="signing-signer-fields">
      <label>生效时间（本地）<input type="datetime-local" name="valid_from" required/></label>
      <label>失效时间（本地）<input type="datetime-local" name="valid_until" required/></label>
    </div>
  </ReviewMutation>;
}

function SigningMaterial({ onChange, originalLabel, previewFields, invalid }) {
  return <div className="signing-material">
    <SignedMaterial {...{ onChange, originalLabel, previewFields }}/>
    <div className="signing-preflight-waiting">
      <ShieldCheck size={16} aria-hidden="true"/>
      <p>提交前将核对 JSON、完整摘要与签名长度。</p>
    </div>
    {invalid && <p className="shared-notice shared-notice--error" role="alert">{invalid}</p>}
    <p className="signing-material-caption">正式提交时由服务端使用已登记的 Ed25519 公钥验签。</p>
  </div>;
}

export function RegisterEntry({ tracks, close, done, reload, reportAccessFailure }) {
  const [material, setMaterial] = useState(null);
  const invalid = material ? validateManifest(material.json, tracks) : "";
  return <ReviewMutation title="登记签名条目" subtitle="上传原件和对应的 Ed25519 签名。" confirmLabel="确认登记"
    className="signing-mutation signing-mutation-wide" {...{ close, done, reload, reportAccessFailure }} disabled={!material || !!invalid}
    confirm={async (_form, signal) => {
      const reply = await jarvisRequest("/catalog", signal, signedBody(material));
      if (reply.track !== material.json.track || reply.sequence !== material.json.sequence || reply.manifest_sha256 !== material.sha256) {
        throw new Error("签名条目登记回执无法核对。");
      }
      return reply;
    }}>
    <SigningMaterial originalLabel="清单原件" previewFields={manifestFields} onChange={setMaterial} invalid={invalid}/>
  </ReviewMutation>;
}

export function WithdrawEntry({ entry, close, done, reload, reportAccessFailure }) {
  const [material, setMaterial] = useState(null);
  const invalid = material ? validateWithdrawal(material.json, entry) : "";
  const entryName = entry.track + " / " + entry.sequence;
  return <ReviewMutation title="提交签名撤回" subtitle={entryName} confirmLabel="确认撤回条目"
    className="signing-mutation signing-mutation-wide signing-mutation-danger"
    {...{ close, done, reload, reportAccessFailure }} disabled={!material || !!invalid}
    confirm={async (_form, signal) => {
      const before = await readTrackHighWater(entry.track, signal);
      if (before < entry.sequence) throw new Error("轨道高水位与当前签名条目不一致。");
      const reply = await jarvisRequest(catalogPath(entry.track, entry.sequence) + "/withdraw", signal, signedBody(material));
      if (reply.track !== entry.track || reply.sequence !== entry.sequence || reply.manifest_sha256 !== entry.manifest_sha256 || !reply.withdrawn_at) {
        throw new Error("撤回回执无法核对。");
      }
      try {
        const after = await readTrackHighWater(entry.track, signal);
        return { before, after, verified: verifyWithdrawalHighWater(before, after, entry.sequence) };
      } catch (error) {
        if (signal.aborted) throw error;
        if (error.status === 401 || error.status === 403) reportAccessFailure?.(error.status);
        return { before, after: null, verified: false };
      }
    }}>
    <div className="signing-withdrawal-notice">
      <TriangleAlert size={16} aria-hidden="true"/>
      <p>撤回后保留轨道高水位。提交后将重新读取轨道记录。</p>
    </div>
    <Facts entries={[["条目", entryName], ["清单 SHA-256", <AtomicText value={entry.manifest_sha256}/>]]}/>
    <SigningMaterial originalLabel="撤回原件" previewFields={withdrawalFields} onChange={setMaterial} invalid={invalid}/>
  </ReviewMutation>;
}
