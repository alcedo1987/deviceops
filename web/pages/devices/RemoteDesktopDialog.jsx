import React, { useEffect, useRef, useState } from "react";
import { Activity, CircleCheck, RefreshCw, TriangleAlert } from "lucide-react";
import { initiateDesktop, confirmDesktop, readDeviceDetail } from "../../management-client.mjs";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { devicePlatformLabel, normalizeDevicePlatform } from "../../shared/organization-client.mjs";
import { startDesktopHandoff } from "./remote-desktop-handoff.mjs";
import "./remote-desktop.css";

function guidance(error, platform, selection) {
  switch (error?.code) {
    case "DEVICE_OFFLINE":
      return "设备已离线。请等待设备重新上线，再发起预检。";
    case "SESSION_BUSY":
      return "设备已有远程桌面会话。请等待会话结束；管理员可在重新预检后核对是否允许强制接管。";
    case "COMMAND_UNSUPPORTED":
      if (error.reason === "CAPABILITY_MANIFEST_STALE") return "远程桌面能力信息已过期。请等待设备再次上报后重试。";
      if (platform === "linux" && error.reason === "CAPABILITY_FEATURE_MISSING") {
        return "请在 Linux 终端的远程协助窗口允许屏幕共享与控制。Wayland 环境需要确认本机的录屏授权。";
      }
      return "终端的远程协助尚未就绪。请检查远程桌面服务和本机授权，再发起预检。";
    case "CHALLENGE_INVALID":
    case "SESSION_NOT_PENDING":
      if (selection) return "一次性确认凭据已失效。请回到控制台重新查询再选择设备。";
      return "一次性确认凭据已失效，请重新发起预检。";
    case "SELECTION_STALE":
      return "选台结果已失效。请回到控制台重新查询再选择设备。";
    case "SELECTION_USED":
      return "本轮选台已发起预检。请回到控制台重新查询再选择设备。";
    case "DEVICE_NOT_FOUND":
      return "设备已不可见或已不存在，请核对当前设备范围。";
    default:
      return "远程桌面暂不可连接，请重新核对设备后发起预检。";
  }
}

const canRetryWithNewChallenge = new Set(["CHALLENGE_INVALID", "SESSION_NOT_PENDING"]);

export function RemoteDesktopDialog({ device, selection, canManage, canTakeover: takeoverGrant, scopeGeneration, onClose, reportAccessFailure }) {
  const [attempt, setAttempt] = useState(0);
  const [view, setView] = useState({ phase: "loading" });
  const [facts, setFacts] = useState(device);
  const [takeover, setTakeover] = useState(false);
  const [seconds, setSeconds] = useState(0);
  const challenge = useRef(null);
  const reading = useRef(null);
  const sending = useRef(null);

  function showFailure(error) {
    sending.current?.abort();
    sending.current = null;
    challenge.current = null;
    setTakeover(false);
    setSeconds(0);
    setView({ phase: "error", code: error?.code, reason: error?.reason });
    if (error?.status === 401 || (error?.status === 403 && !canRetryWithNewChallenge.has(error.code))) {
      reportAccessFailure?.(error.status);
    }
  }

  useEffect(() => {
    if (!canManage) return;
    const controller = new AbortController();
    const { signal } = controller;
    reading.current = controller;
    challenge.current = null;
    setView({ phase: "loading" });
    setFacts(device);
    setTakeover(false);
    setSeconds(0);

    readDeviceDetail(device.id, signal).then(detail => {
      if (!signal.aborted) setFacts(detail);
    }, error => {
      if (!signal.aborted && (error.status === 401 || error.status === 403)) showFailure(error);
    });
    initiateDesktop(device.id, signal, { selection }).then(result => {
      if (signal.aborted) return;
      challenge.current = result;
      setSeconds(Math.ceil((result.until - Date.now()) / 1000));
      setView({ phase: "ready", takeoverAvailable: result.takeoverAvailable, name: result.device.name });
    }, error => {
      if (!signal.aborted) showFailure(error);
    });
    const clock = setInterval(() => {
      const current = challenge.current;
      if (!current) return;
      const remaining = Math.max(0, Math.ceil((current.until - Date.now()) / 1000));
      setSeconds(remaining);
      if (remaining === 0) {
        showFailure({ code: "CHALLENGE_INVALID" });
      }
    }, 200);
    return () => {
      clearInterval(clock);
      controller.abort();
      sending.current?.abort();
      sending.current = null;
      challenge.current = null;
    };
  }, [device, selection, canManage, scopeGeneration, attempt]);

  function close() {
    challenge.current = null;
    reading.current?.abort();
    sending.current?.abort();
    onClose();
  }

  async function confirm() {
    const current = challenge.current;
    if (!canManage || !current || sending.current || view.phase !== "ready") return;
    const force = takeoverGrant && current.takeoverAvailable === true && takeover;
    const handoff = startDesktopHandoff(signal => confirmDesktop(current, signal, { takeover: force }));
    sending.current = handoff;
    setView(previous => ({ ...previous, phase: "confirming" }));
    try {
      const result = await handoff.completion;
      if (!result || handoff.signal.aborted || challenge.current !== current) return;
      if (result.opened) {
        close();
      } else {
        challenge.current = null;
        setView(previous => ({ ...previous, phase: "handoff", href: result.href }));
      }
    } catch (error) {
      if (!handoff.signal.aborted) showFailure(error);
    } finally {
      if (sending.current === handoff) sending.current = null;
    }
  }

  const prepared = view.phase === "ready" || view.phase === "confirming";
  const platform = normalizeDevicePlatform(facts.platform) || normalizeDevicePlatform(device.platform);
  const attendanceMode = facts.attendance_mode || device.attendance_mode;
  const attendanceLabel = typeof attendanceMode === "string" && attendanceMode ? attendanceMode : "未上报";
  const platformLabel = devicePlatformLabel(platform);
  const name = view.name || facts.name || device.name;
  const canTakeOver = prepared && takeoverGrant && view.takeoverAvailable;
  const canRetry = !selection || !canRetryWithNewChallenge.has(view.code) &&
    view.code !== "SELECTION_STALE" && view.code !== "SELECTION_USED";
  return <Overlay open onClose={close} title="远程桌面" subtitle={`${platformLabel} · ${attendanceLabel}`} className="ops-remote-desktop">
    <div className="remote-desktop-content">
      {view.phase === "loading" && <p className="remote-desktop-notice" role="status">
        <Activity size={16} aria-hidden="true"/>正在核验设备、授权和当前远程会话…
      </p>}
      {prepared && <div className="remote-desktop-ready">
        <span className="remote-desktop-ready-status"><CircleCheck size={14} aria-hidden="true"/>预检通过</span>
        <span>确认有效期 <strong aria-label="确认凭据剩余秒数">{seconds}</strong> 秒</span>
      </div>}
      {view.phase === "error" && <p className="remote-desktop-notice remote-desktop-error" role="alert">
        <TriangleAlert size={16} aria-hidden="true"/>{guidance(view, platform, selection)}
      </p>}
      {view.phase === "handoff" && <p className="remote-desktop-notice" role="status">
        <TriangleAlert size={16} aria-hidden="true"/>弹窗可能被浏览器拦截，或新标签页已关闭。请使用下方链接打开远程桌面。
      </p>}
      <dl className="remote-desktop-facts">
        <div><dt>目标设备</dt><dd className="remote-desktop-device">
          <AtomicText value={device.id} copyLabel="复制设备 ID"/>{name && name !== device.id && <strong>{name}</strong>}
        </dd></div>
        <div><dt>平台</dt><dd>{platformLabel}</dd></div>
        <div><dt>值守模式</dt><dd>{attendanceLabel}</dd></div>
        {prepared && <div><dt>一次性凭据</dt><dd role="status">一次性确认凭据已就绪</dd></div>}
      </dl>
      {canTakeOver && <div className="remote-desktop-notice remote-desktop-takeover">
        <label>
          <input type="checkbox" checked={takeover} disabled={view.phase === "confirming"} onChange={event => setTakeover(event.target.checked)}/>
          <span>强制接管现有会话</span>
        </label>
        <p>勾选后，确认连接将断开当前操作者并记录接管审计。</p>
      </div>}
      {prepared && <p className="remote-desktop-audit">
        <code>initiate</code> 预检已记录 · <code>confirm</code> {view.phase === "confirming" ? "正在确认" : "等待人工确认"}
      </p>}
    </div>
    <footer className="remote-desktop-actions">
      <button type="button" className="ops-quiet-button" onClick={close}>{view.phase === "handoff" ? "关闭弹窗" : "取消"}</button>
      {view.phase === "handoff" ? <a href={view.href} target="_blank" rel="noopener noreferrer"
        className="remote-desktop-primary">在新标签页打开远程桌面</a> : view.phase === "error" ? canRetry && <button type="button" className="remote-desktop-primary" onClick={() => setAttempt(value => value + 1)}>
        <RefreshCw size={14} aria-hidden="true"/>重新发起预检
      </button> : <button type="button" className="remote-desktop-primary" data-danger={canTakeOver && takeover || undefined}
        onClick={confirm} disabled={view.phase !== "ready" || !canManage}>
        {view.phase === "confirming" ? "正在确认…" : "确认连接"}
      </button>}
    </footer>
  </Overlay>;
}
