import { hasAction, hasGlobalAction } from "../shell/capabilities.mjs";
import React, { useEffect, useRef, useState } from "react";
import { ListTree, Upload } from "lucide-react";
import { AtomicText } from "../shared/AtomicText.jsx";
import { Overlay } from "../shared/OverlayHost.jsx";
import { RoundSelect } from "../shared/RoundSelect.jsx";
import {
  artifactMismatchReasons, artifactPartition, digestArtifact, loadFileCatalog, partitionAllowed, uploadArtifact,
} from "../shared/file-catalog-client.mjs";
import { DEVICE_PLATFORMS } from "../shared/organization-client.mjs";
import { usePagedCollection } from "../shared/usePagedCollection.mjs";
import { uploadSetupKit, validSetupArtifactSignature, validSetupOrganization } from "./setup-client.mjs";
import "./setup-kit-upload.css";

const purpose = "installer_bundle";
const platforms = ["windows", "macos", "linux", "android"];
const sharedPartition = { scope_mode: "global_shared" };

function canUsePartition(identity, target, partition, action) {
  if (!partitionAllowed(identity, partition, action)) return false;
  return !target || partition.scope_mode === sharedPartition.scope_mode ||
    target.path.some(pair => pair.key === partition.scope_key && pair.value === partition.scope_value);
}

function fileSize(bytes) {
  if (bytes >= 1048576) return (bytes / 1048576).toFixed(1) + " MB";
  if (bytes >= 1024) return (bytes / 1024).toFixed(1) + " KB";
  return bytes + " B";
}

function inferredPlatform(name) {
  if (/\.apk$/i.test(name)) return "android";
  if (/\.(pkg|dmg)$/i.test(name)) return "macos";
  if (/\.(tar\.gz|deb|rpm)$/i.test(name)) return "linux";
  if (/\.(msi|exe|wim)$/i.test(name)) return "windows";
  return null;
}

function uncertainWrite(error) {
  return error.uncertain || error instanceof TypeError || error.status >= 500 ||
    error.message === "管理接口响应无法验证。";
}

export function SetupKitUpload({ identity, target, common, close, saved, OrganizationDialog, live = false, canWrite = false }) {
  const { scopeGeneration, reportAccessFailure } = common;
  const action = live ? "setup.kit.upload" : "file.upload";
  const global = hasGlobalAction(identity, action);
  const writer = hasAction(identity, action);
  const [organization, setOrganization] = useState(() => canUsePartition(identity, target, artifactPartition(target), action) ? target : null);
  const [scopeMode, setScopeMode] = useState(() => organization || !global ? "restricted" : "global_shared");
  const [choosingPartition, setChoosingPartition] = useState(false);
  const [platform, setPlatform] = useState("windows");
  const [version, setVersion] = useState("");
  const [signature, setSignature] = useState("");
  const [file, setFile] = useState(null);
  const [digest, setDigest] = useState(null);
  const [busy, setBusy] = useState(false);
  const [unknown, setUnknown] = useState(false);
  const [failure, setFailure] = useState("");
  const writing = useRef(null);
  const authority = usePagedCollection({ scopeGeneration, source: loadFileCatalog, enabled: writer && !live, filters: { purpose } });
  const authorityStatus = authority.error?.status;
  const writable = writer && (live ? canWrite : authority.data?.canWrite === true);
  const restrictedPartition = artifactPartition(organization);
  const partition = scopeMode === "restricted" ? restrictedPartition : sharedPartition;
  const canWritePartition = canUsePartition(identity, target, partition, action);
  const uploadTarget = validSetupOrganization(target) ? target : organization;
  const checksum = file && digest?.file === file ? digest : null;
  const locked = busy || unknown || !writable;
  const ready = !locked && canWritePartition && (!live || validSetupOrganization(uploadTarget) &&
    validSetupArtifactSignature(signature.trim())) && !!version.trim() && !!checksum?.sha;

  useEffect(() => {
    if (authorityStatus === 401 || authorityStatus === 403) reportAccessFailure?.(authorityStatus);
  }, [authorityStatus, reportAccessFailure]);

  useEffect(() => () => writing.current?.abort(), []);

  useEffect(() => {
    if (!file) return;
    const controller = new AbortController();
    digestArtifact(file, controller.signal).then(sha => {
      if (!controller.signal.aborted) setDigest({ file, sha });
    }, error => {
      if (!controller.signal.aborted) setDigest({ file, error: error.message });
    });
    return () => controller.abort();
  }, [file]);

  function closeUpload() {
    if (!writing.current) close();
  }

  function selectPartition(node) {
    setChoosingPartition(false);
    if (!canUsePartition(identity, target, artifactPartition(node), action)) return;
    setOrganization(node);
    setFailure("");
  }

  async function submit(event) {
    if (writing.current || !ready || !event.currentTarget.form?.reportValidity()) return;
    const controller = new AbortController();
    writing.current = controller;
    setBusy(true);
    setFailure("");
    try {
      const details = {
        file, digest: checksum.sha, fileType: /\.zip$/i.test(file.name) ? "system" : undefined, partition,
        metadata: { purpose, platform, artifact_version: version }, artifactSignature: signature.trim(),
      };
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(120000)]);
      const record = live ? await uploadSetupKit(details, uploadTarget, signal) : await uploadArtifact(details, signal);
      if (controller.signal.aborted) return;
      const targetScope = target ? { labels: target.path, requireOrganizationMatch: true } : undefined;
      if (artifactMismatchReasons(record, { purpose, targetScope }).length > 0) {
        setUnknown(true);
        setFailure("装机包已入库，请到文件库核对制品分区。");
        return;
      }
      saved(record);
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error.status === 401) reportAccessFailure?.(401);
      if (uncertainWrite(error)) {
        setUnknown(true);
        setFailure("上传结果暂无法确认。请到文件库核对记录后再决定是否重试。");
      } else setFailure(live ? "上传装机包失败。请核对制品、分区和当前权限。" : error.message || "上传装机包失败。");
    } finally {
      if (writing.current === controller) {
        writing.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  return <>
    <Overlay open title="上传装机包" subtitle="选择本机制品及可见分区，计算 SHA-256 后加入文件库。"
      className="en-fast-dialog en-fast-upload-dialog" onClose={closeUpload}>
      <form onSubmit={event => event.preventDefault()} aria-busy={busy}>
        <div className="en-fast-upload-form">
          <div className="en-fast-upload-drop">
            <Upload size={17} aria-hidden="true"/>
            <label>本机制品
              <input type="file" aria-label="选择发布制品" required disabled={locked} onChange={event => {
                const selected = event.target.files[0] ?? null;
                const inferred = selected && inferredPlatform(selected.name);
                if (inferred) setPlatform(inferred);
                setFile(selected);
                setDigest(null);
                setFailure("");
              }}/>
            </label>
          </div>
          <div className="en-fast-upload-grid">
            <label>平台
              <RoundSelect label="制品平台" value={platform} required disabled={locked}
                onChange={value => { setPlatform(value); setFailure(""); }}
                options={platforms.map(value => ({ value, label: DEVICE_PLATFORMS[value] }))}/>
            </label>
            <label>版本
              <input aria-label="制品版本" value={version} maxLength={128} placeholder="例如 2.8.5" required disabled={locked}
                onChange={event => { setVersion(event.target.value); setFailure(""); }}/>
            </label>
            <label>用途分类
              <RoundSelect label="用途分类" value={purpose} disabled options={[{ value: purpose, label: "装机套件" }]}/>
            </label>
            <label>可见分区
              <RoundSelect label="可见分区" value={scopeMode} disabled={locked}
                onChange={mode => { setScopeMode(mode); setFailure(""); }} options={[
                  ...(global ? [{ value: "global_shared", label: "全局共享" }] : []),
                  { value: "restricted", label: "指定设备组织分区", disabled: global && target?.path.length === 0 },
                ]}/>
            </label>
          </div>
          {live && <label className="shared-picker-field">制品签名（Base64URL）
            <input type="text" value={signature} disabled={locked} required maxLength={86}
              autoComplete="off" spellCheck={false} onChange={event => { setSignature(event.target.value); setFailure(""); }}/></label>}
          {(scopeMode === "restricted" || live && !target) && <div className="en-fast-upload-partition">
            <strong>{scopeMode === "restricted" ? "组织分区" : "装机目标组织"}</strong>
            <div className="en-fast-upload-partition-line">
              <span>{organization && canWritePartition ? organization.path.map(pair => pair.value).join(" / ") : "请选择可用设备组织分区"}</span>
              <button className="en-fast-org-select" type="button" aria-haspopup="dialog" disabled={locked || target?.path.length === 0}
                onClick={() => setChoosingPartition(true)}><ListTree size={15} aria-hidden="true"/>选择设备组织分区</button>
            </div>
          </div>}
          {authority.loading && <p className="en-fast-upload-result" role="status">正在核对装机包上传权限…</p>}
          {authority.error && <div className="en-fast-upload-error" role="alert">
            暂无法核对装机包上传权限。 <button type="button" onClick={authority.retry}>重试</button>
          </div>}
          {!authority.loading && !authority.error && !writable &&
            <p className="en-fast-upload-error" role="status">当前账号没有装机包上传权限。</p>}
          {file && <div className="en-fast-upload-result" data-ready={!!checksum?.sha} role="status">
            <p><strong>{file.name}</strong> · {fileSize(file.size)}</p>
            {busy ? <p>正在上传…</p> : !checksum && <p>正在计算 SHA-256…</p>}
            {checksum?.sha && <><p>SHA-256 已计算</p><AtomicText value={checksum.sha} copyLabel="复制完整 SHA-256"/></>}
          </div>}
          {(failure || checksum?.error) && <p className="en-fast-upload-error" role="alert">{failure || checksum.error}</p>}
        </div>
        <footer className="en-fast-footer">
          <button type="button" onClick={closeUpload} disabled={busy}>取消</button>
          <button type="button" className="en-fast-primary" onClick={submit} disabled={!ready}>
            {busy ? "正在上传…" : "确认上传"}
          </button>
        </footer>
      </form>
    </Overlay>
    {choosingPartition && <OrganizationDialog target={canWritePartition ? organization : null} common={common}
      title="选择设备组织分区" allowProjectRoot={false}
      selectable={node => (!live || validSetupOrganization(node)) && canUsePartition(identity, target, artifactPartition(node), action)}
      close={() => setChoosingPartition(false)} confirm={selectPartition}/>}
  </>;
}
