import React, { useCallback, useId, useLayoutEffect, useRef, useState } from "react";
import { AtomicText } from "./AtomicText.jsx";
import {
  decodeMaterialBase64, ED25519_SIGNATURE_BYTES, inspectOriginal, preflightOriginalMaterial,
  preflightSignatureMaterial, readRawOriginal,
} from "./signed-material.mjs";
import "./signed-material.css";

function useCurrent(value) {
  const current = useRef(value);
  useLayoutEffect(() => { current.current = value; }, [value]);
  return current;
}

function downloadBytes(base64, name) {
  const bytes = decodeMaterialBase64(base64);
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function Digest({ material }) {
  return <div className="signed-digest" role="group" aria-label="完整 SHA-256" tabIndex={0}>
    <AtomicText value={material.sha256} copyLabel="复制完整 SHA-256"/>
  </div>;
}

function OriginalViews({ title, material, signatureBase64, initialView = "formatted", rawLabel = "原件内容" }) {
  const id = useId();
  const [view, setView] = useState(initialView);
  const formatted = view === "formatted";
  return <section className="signed-views" aria-label={title}>
    <p className="signed-check" role="status">{material.verified ? "原件 SHA-256 核对一致" : "已计算原件 SHA-256"}</p>
    <Digest material={material}/>
    <div className="signed-actions" role="tablist" aria-label="原件视图">
      {[["formatted", "格式化 JSON"], ["raw", "精确原件"]].map(([key, label]) =>
        <button type="button" className="ops-quiet-button" role="tab" id={id + key}
          aria-selected={view === key} aria-controls={id + "-content"} onClick={() => setView(key)} key={key}>{label}</button>)}
    </div>
    <pre id={id + "-content"} className="signed-content" role="tabpanel" aria-labelledby={id + view}
      tabIndex={0}><code aria-label={formatted ? "格式化原件内容" : rawLabel}>{formatted ? material.formattedText : material.rawText}</code></pre>
    <div className="signed-actions">
      <button type="button" className="ops-quiet-button" onClick={() => downloadBytes(material.originalBase64, "original.json")}>下载原件</button>
      {signatureBase64 && <button type="button" className="ops-quiet-button"
        onClick={() => downloadBytes(signatureBase64, "signature.ed25519")}>下载签名</button>}
    </div>
  </section>;
}

function useDocumentRead(load, onVerified, onAccessError) {
  const callbacks = useCurrent({ onVerified, onAccessError });
  const [revision, setRevision] = useState(0);
  const [result, setResult] = useState(null);
  useLayoutEffect(() => {
    const controller = new AbortController();
    callbacks.current.onVerified?.(null);
    Promise.resolve().then(() => load(controller.signal)).then(data => {
      if (controller.signal.aborted) return;
      setResult({ load, revision, data });
      if (data.material.verified) callbacks.current.onVerified?.(data.material);
    }, error => {
      if (controller.signal.aborted) return;
      setResult({ load, revision, error });
      if (error.status === 401 || error.status === 403) callbacks.current.onAccessError?.(error.status);
    });
    return () => {
      controller.abort();
      callbacks.current.onVerified?.(null);
    };
  }, [load, revision, callbacks]);
  const retry = () => setRevision(value => value + 1);
  return { ...(result?.load === load && result.revision === revision ? result : {}), retry };
}

function DocumentReader({ load, onVerified, onAccessError, ...view }) {
  const { data, error, retry } = useDocumentRead(load, onVerified, onAccessError);
  if (error) return <div className="shared-notice shared-notice--error" role="alert">
    <span>{error.message}</span><button type="button" className="ops-quiet-button" onClick={retry}>重新读取原件</button>
  </div>;
  if (!data) return <p className="shared-notice" role="status">正在读取与核对原件…</p>;
  return <OriginalViews {...view} {...data}/>;
}

export function VerifiedOriginal({ source, expectedSHA256, title = "原件", onVerified, onAccessError,
  scopeGeneration, initialView = "raw", rawLabel, validateJSON }) {
  const validation = useCurrent(validateJSON);
  const load = useCallback(async signal => ({
    material: await readRawOriginal(source, { expectedSHA256, signal, validateJSON: json => validation.current?.(json) }),
  }), [source, expectedSHA256, scopeGeneration, validation]);
  return <DocumentReader {...{ load, title, onVerified, onAccessError, initialView, rawLabel }}/>;
}

export function OriginalBytes({ bytes, originalBase64, expectedSHA256, allowComputedOnly = false, signatureBase64,
  title = "原件", onVerified, onAccessError, initialView = "formatted", rawLabel, scopeGeneration, validateJSON }) {
  const validation = useCurrent(validateJSON);
  const load = useCallback(async signal => {
    const material = await inspectOriginal(bytes ?? decodeMaterialBase64(originalBase64), {
      expectedSHA256, requireDigest: !allowComputedOnly, signal, allowBOM: true,
      validateJSON: json => validation.current?.(json),
    });
    // Exact encoding of a stored signature is kept for downloading when present.
    const checkedSignature = signatureBase64 ? decodeMaterialBase64(signatureBase64, {
      min: ED25519_SIGNATURE_BYTES, max: ED25519_SIGNATURE_BYTES, label: "Ed25519 签名",
    }) : null;
    return { material, signatureBase64: checkedSignature ? signatureBase64 : null };
  }, [bytes, originalBase64, expectedSHA256, allowComputedOnly, signatureBase64, scopeGeneration, validation]);
  return <DocumentReader {...{ load, title, onVerified, onAccessError, initialView, rawLabel }}/>;
}

const blankFile = Object.freeze({ mode: "file", file: null });
const blankBase64 = Object.freeze({ mode: "base64", value: "" });
const hasSource = source => source.mode === "file" ? !!source.file : !!source.value.trim();

function MaterialField({ label, source, onEdit, disabled, signature }) {
  const id = useId();
  return <fieldset className="signed-source">
    <legend>{label}</legend>
    <div className="signed-actions" role="group" aria-label={label + "来源"}>
      <button type="button" className="ops-quiet-button" disabled={disabled} aria-pressed={source.mode === "file"}
        onClick={() => source.mode !== "file" && onEdit(blankFile)}>上传文件（推荐）</button>
      <button type="button" className="ops-quiet-button" disabled={disabled} aria-pressed={source.mode === "base64"}
        onClick={() => source.mode !== "base64" && onEdit(blankBase64)}>粘贴 Base64</button>
    </div>
    {source.mode === "file" ?
      <><label htmlFor={id}>{label}文件</label><input id={id} type="file" disabled={disabled}
        onChange={event => onEdit({ mode: "file", file: event.target.files[0] ?? null })}/></> :
      <><label htmlFor={id}>{label} Base64</label><textarea id={id} rows={signature ? 2 : 4} maxLength={signature ? 128 : 90000}
        value={source.value} disabled={disabled} spellCheck={false} autoComplete="off"
        onChange={event => onEdit({ mode: "base64", value: event.target.value })}/></>}
  </fieldset>;
}

function PreviewFields({ material, fields }) {
  const keys = fields ?? Object.keys(material.json).slice(0, 8);
  return keys.length > 0 && <dl className="signed-preview-fields">
    {keys.map(entry => {
      const [key, label] = Array.isArray(entry) ? entry : [entry, entry];
      const value = Object.hasOwn(material.json, key) ? material.json[key] : undefined;
      return <div key={key}>
        <dt>{label}</dt>
        <dd><AtomicText value={value == null ? null : typeof value === "object" ? JSON.stringify(value) : String(value)}
          copyable={false}/></dd>
      </div>;
    })}
  </dl>;
}

export function SignedMaterial({ onChange, disabled = false, originalLabel = "原件", signatureLabel = "Ed25519 签名",
  previewFields, expectedSHA256, validateJSON }) {
  const [original, setOriginal] = useState(blankFile);
  const [signature, setSignature] = useState(blankFile);
  const [originalResult, setOriginalResult] = useState(null);
  const [signatureResult, setSignatureResult] = useState(null);
  const callback = useCurrent(onChange);
  const validation = useCurrent(validateJSON);
  const currentOriginal = originalResult?.source === original &&
    originalResult.expectedSHA256 === expectedSHA256 ? originalResult : null;
  const currentSignature = signatureResult?.source === signature ? signatureResult : null;

  useLayoutEffect(() => {
    const controller = new AbortController();
    if (hasSource(original)) preflightOriginalMaterial(original, {
      expectedSHA256, signal: controller.signal, validateJSON: json => validation.current?.(json),
    }).then(material => {
      if (!controller.signal.aborted) setOriginalResult({ source: original, expectedSHA256, material });
    }, error => {
      if (!controller.signal.aborted) setOriginalResult({ source: original, expectedSHA256, error });
    });
    return () => controller.abort();
  }, [original, expectedSHA256, validation]);

  useLayoutEffect(() => {
    const controller = new AbortController();
    if (hasSource(signature)) preflightSignatureMaterial(signature, controller.signal).then(signatureBase64 => {
      if (!controller.signal.aborted) setSignatureResult({ source: signature, signatureBase64 });
    }, error => {
      if (!controller.signal.aborted) setSignatureResult({ source: signature, error });
    });
    return () => controller.abort();
  }, [signature]);

  useLayoutEffect(() => {
    const material = currentOriginal?.material && currentSignature?.signatureBase64 ?
      Object.freeze({ ...currentOriginal.material, signatureBase64: currentSignature.signatureBase64 }) : null;
    callback.current?.(material);
    return () => callback.current?.(null);
  }, [currentOriginal, currentSignature, callback]);

  function edit(set, source) {
    callback.current?.(null);
    set(source);
  }

  return <div className="signed-form">
    <MaterialField label={originalLabel} source={original} disabled={disabled} onEdit={source => edit(setOriginal, source)}/>
    <MaterialField label={signatureLabel} source={signature} disabled={disabled}
      onEdit={source => edit(setSignature, source)} signature/>
    {(hasSource(original) && !currentOriginal || hasSource(signature) && !currentSignature) &&
      <p className="shared-notice" role="status">正在核对原件和签名格式…</p>}
    {[currentOriginal?.error, currentSignature?.error].filter(Boolean).map((error, index) =>
      <p key={index} className="shared-notice shared-notice--error" role="alert">{error.message}</p>)}
    {currentSignature?.signatureBase64 && <p className="signed-check" role="status">
      签名格式校验通过。提交时由服务端核验签名与授权。
    </p>}
    {currentOriginal?.material && <>
      <p className="signed-check" role="status">SHA-256 已计算</p>
      <Digest material={currentOriginal.material}/>
      <PreviewFields material={currentOriginal.material} fields={previewFields}/>
      <details className="signed-raw-preview">
        <summary>查看提交原件</summary>
        <OriginalViews material={currentOriginal.material} title={originalLabel}/>
      </details>
    </>}
  </div>;
}
