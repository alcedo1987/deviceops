import React, { useId, useLayoutEffect, useRef, useState } from "react";
import { changeAccountPassword } from "../account-security-client.mjs";
import { Overlay } from "../shared/OverlayHost.jsx";
import "./password-dialog.css";

const strengthLevels = ["待输入", "偏弱", "一般", "较强", "强"];
const encoder = new TextEncoder();
const criteria = [/[a-z]/, /[A-Z]/, /\d/, /[^a-z0-9]/i];
const initialValidation = { size: 0, strength: 0, error: "", ready: false };

function validate(form) {
  const current = form.elements.current.value;
  const next = form.elements.next.value;
  const confirmation = form.elements.confirmation.value;
  const size = encoder.encode(next).length;
  const strength = size === 0 ? 0 : size < 8 ? 1 :
    Math.max(1, criteria.filter(pattern => pattern.test(next)).length);
  const mismatch = Boolean(confirmation) && confirmation !== next;
  const currentTooLong = encoder.encode(current).length > 72;
  const error = currentTooLong ? "当前口令超过 72 字节" :
    size > 72 ? "新口令超过 72 字节" : mismatch ? "两次输入的新口令不同" : "";
  return { size, strength, error, ready: Boolean(current) && !currentTooLong && size >= 8 && size <= 72 && next === confirmation };
}

export function PasswordDialog({ preview, enabled, onClose, onRehearsed, onChanged, onExpired }) {
  const hint = useId();
  const help = useId();
  const formRef = useRef(null);
  const inFlight = useRef(null);
  const [pending, setPending] = useState(false);
  const [failure, setFailure] = useState(null);
  const [{ size, strength, error, ready }, setValidation] = useState(initialValidation);
  const available = preview || enabled;
  useLayoutEffect(() => {
    const form = formRef.current;
    return () => {
      inFlight.current?.abort();
      form?.reset();
    };
  }, []);

  function close() {
    if (inFlight.current) return;
    formRef.current.reset();
    onClose();
  }

  async function submit(event) {
    event.preventDefault();
    const form = event.currentTarget;
    if (!available || inFlight.current || !validate(form).ready) return;
    if (preview) {
      onRehearsed?.();
      close();
      return;
    }
    const controller = new AbortController();
    inFlight.current = controller;
    setPending(true);
    setFailure(null);
    try {
      const { current, next, confirmation } = form.elements;
      await changeAccountPassword(current.value, next.value, confirmation.value, controller.signal);
      if (controller.signal.aborted) return;
      form.reset();
      onClose();
      onChanged();
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error.status === 401) {
        form.reset();
        onExpired();
      } else if (error.status) {
        setFailure({ message: error.message, currentInvalid: error.status === 422 && error.code === "CURRENT_PASSWORD_INVALID" });
      } else {
        form.reset();
        setValidation(initialValidation);
        setFailure({ message: "无法确认改密结果，请重新登录后核对。" });
      }
    } finally {
      if (!controller.signal.aborted) {
        inFlight.current = null;
        setPending(false);
      }
    }
  }

  return <Overlay open title="修改口令" onClose={close} className="profile-password-dialog"
    subtitle={preview ? "仅演练表单校验。请填写合成口令。" : enabled ?
      "修改后，当前浏览器保持登录，其他会话将下线。" : "自助改密随 Phase 2（C-7）开放。"}>
    <form ref={formRef} autoComplete={preview ? "off" : undefined} onSubmit={submit} onInput={event => {
      setFailure(null);
      setValidation(validate(event.currentTarget));
    }}>
      <fieldset disabled={!available || pending} className="profile-password-fields">
        <label className="shared-picker-field">当前口令<input type="password" name="current" required
          autoComplete={preview ? "off" : "current-password"} aria-describedby={hint}
          aria-invalid={failure?.currentInvalid || error === "当前口令超过 72 字节" || undefined}/></label>
        <label className="shared-picker-field">新口令<input type="password" name="next" required autoComplete={preview ? "off" : "new-password"}
          aria-describedby={help + " " + hint} aria-invalid={size > 72 || undefined}/></label>
        <div className="profile-password-feedback">
          <div><span>强度 · <strong>{strengthLevels[strength]}</strong></span><span>{size} / 72 字节</span></div>
          <div className="profile-password-meter" aria-hidden="true"><span style={{ width: `${strength * 25}%` }}/></div>
          <p id={help}>至少 8 字节，最多 72 字节。建议混合大小写、数字与符号。</p>
        </div>
        <label className="shared-picker-field">确认新口令<input type="password" name="confirmation" required autoComplete={preview ? "off" : "new-password"}
          aria-describedby={hint} aria-invalid={error === "两次输入的新口令不同" || undefined}/></label>
        <p id={hint} className="profile-password-error" role="status">{failure?.message || error}</p>
      </fieldset>
      <footer className="profile-password-actions">
        <button type="button" className="ops-quiet-button" onClick={close} disabled={pending}>取消</button>
        <button type="submit" className="ops-quiet-button profile-password-save" disabled={!available || !ready || pending}>
          {pending ? "正在保存…" : "保存口令"}
        </button>
      </footer>
    </form>
  </Overlay>;
}
