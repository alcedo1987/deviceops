import React, { useLayoutEffect, useRef, useState } from "react";
import { DevicePicker } from "../../shared/DevicePicker.jsx";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { DEVICE_PLATFORMS, devicePlatformLabel } from "../../shared/organization-client.mjs";
import { readRemoteDesktopCandidate } from "../../shared/remote-desktop-candidates.mjs";

const supported = Object.keys(DEVICE_PLATFORMS);

export function RemoteDesktopPickerDialog({ intent, scopeGeneration, reportAccessFailure, onClose, onPreflight }) {
  const { platform, keyword = "", orgNodeId, projectId, nameEq, nameContains, deviceIdEq } = intent;
  const [device, setDevice] = useState(null);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState("");
  const lookup = useRef(null);

  useLayoutEffect(() => () => {
    lookup.current?.abort();
    lookup.current = null;
  }, []);

  function choose(candidate) {
    lookup.current?.abort();
    lookup.current = null;
    setChecking(false);
    setError("");
    setDevice(candidate);
  }

  async function beginPreflight() {
    if (device?.status !== "online" || lookup.current) return;
    const controller = new AbortController();
    const { signal } = controller;
    lookup.current = controller;
    setChecking(true);
    setError("");
    try {
      const target = await readRemoteDesktopCandidate(device, signal);
      if (signal.aborted) return;
      if (!target || !onPreflight(target)) {
        setError("目标设备已变更或当前不可操作，请重新选择。");
        setDevice(null);
      }
    } catch (failure) {
      if (signal.aborted) return;
      if (failure.status === 401 || failure.status === 403) reportAccessFailure?.(failure.status);
      setError("无法核对目标设备，请刷新后重新选择。");
      setDevice(null);
    } finally {
      if (!signal.aborted) {
        lookup.current = null;
        setChecking(false);
      }
    }
  }

  const title = platform ? `选择在线 ${devicePlatformLabel(platform)} 设备` : "快速连接远程桌面";
  return <Overlay open onClose={onClose} title={title} className="overview-desktop-dialog">
    <DevicePicker compact knownRemotePlatforms value={device} onChange={choose} status="online" purpose="remote-desktop"
      platforms={platform ? [platform] : supported} scopeNodeId={orgNodeId} scopeProjectId={projectId} initialKeyword={keyword}
      clearSelectionOnFilterChange {...{ scopeGeneration, reportAccessFailure, nameEq, nameContains, deviceIdEq }}/>
    {error && <p className="shared-notice shared-notice--error" role="alert">{error}</p>}
    <footer className="overview-dialog-actions">
      <button type="button" className="overview-action" onClick={onClose}>取消</button>
      <button type="button" className="overview-action overview-dialog-primary" disabled={device?.status !== "online" || checking}
        onClick={beginPreflight}>{checking ? "正在核对设备…" : "开始预检"}</button>
    </footer>
  </Overlay>;
}
