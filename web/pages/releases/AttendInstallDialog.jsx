import React, { useEffect, useRef, useState } from "react";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { attendReleaseInstall, releaseActionError } from "./release-client.mjs";

export function AttendInstallDialog({ task, batch, row, close, accepted, onFailure, refresh }) {
  const [autoDesktop, setAutoDesktop] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState(null);
  const submitting = useRef(null);
  useEffect(() => () => submitting.current?.abort(), []);

  async function submit(event) {
    event.preventDefault();
    if (submitting.current || notice) return;
    const controller = new AbortController();
    submitting.current = controller;
    setBusy(true);
    try {
      await attendReleaseInstall({ task, batch, row }, controller.signal);
      if (!controller.signal.aborted) accepted(autoDesktop);
    } catch (error) {
      if (controller.signal.aborted) return;
      onFailure(error);
      setNotice(releaseActionError(error));
    } finally {
      if (submitting.current === controller) submitting.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return <Overlay open title="确认接管安装" onClose={() => { if (!submitting.current) close(notice); }}>
    <form className="rp-form" onSubmit={submit}>
      <dl className="rp-summary"><div><dt>目标设备</dt><dd><AtomicText value={row.device_id} copyable={false}/></dd></div>
        <div><dt>安装值守窗口</dt><dd>60 分钟</dd></div></dl>
      <p>接管受理后可独立连接远程桌面。断开远程桌面不会终止安装值守，安装结果以终端回执为准。</p>
      <label className="rp-check"><input type="checkbox" checked={autoDesktop} disabled={busy || !!notice}
        onChange={event => setAutoDesktop(event.target.checked)}/>接管后立即发起远程桌面连接</label>
      {notice && <p className="rp-alert" role="alert">{notice.text}</p>}
      <div className="rp-actions">
        <button type="button" disabled={busy} onClick={() => close(notice)}>取消</button>
        {notice ? <button type="button" onClick={refresh}>刷新并核对</button> :
          <button type="submit" className="rp-primary" disabled={busy}>{busy ? "等待接管回执…" : "确认接管安装"}</button>}
      </div>
    </form>
  </Overlay>;
}
