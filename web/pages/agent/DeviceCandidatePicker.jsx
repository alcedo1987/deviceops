import React, { useId, useLayoutEffect, useRef, useState } from "react";
import { buddyRemoteIntent } from "../../shell/buddy-query.mjs";
import { devicePlatformLabel } from "../../shared/organization-client.mjs";
import { readRemoteDesktopCandidate } from "../../shared/remote-desktop-candidates.mjs";
import "./remote-desktop-chat-card.css";

const count = new Intl.NumberFormat("zh-CN");

export function DeviceCandidatePicker({ turn, title, children, onPreflight, onBrowse, reportAccessFailure }) {
  const group = useId();
  const [selectedID, setSelectedID] = useState(null);
  const [checking, setChecking] = useState(false);
  const [notice, setNotice] = useState("");
  const request = useRef(null);
  const result = turn.result_payload;
  const intent = buddyRemoteIntent(result.filters);
  const selected = result.rows.find(row => row.device_id === selectedID);

  useLayoutEffect(() => () => {
    request.current?.abort();
    request.current = null;
  }, []);

  async function preflight() {
    if (!selected || request.current) return;
    const controller = new AbortController();
    const { signal } = controller;
    request.current = controller;
    setChecking(true);
    setNotice("");
    try {
      const detail = await readRemoteDesktopCandidate({ id: selected.device_id, platform: selected.platform }, signal);
      if (signal.aborted) return;
      if (!detail || onPreflight(turn, detail) !== true) {
        setSelectedID(null);
        setNotice("设备状态或权限已变化，请重新查询。");
      }
    } catch (error) {
      if (signal.aborted) return;
      setSelectedID(null);
      if (error.status === 401 || error.status === 403) reportAccessFailure?.(error.status);
      setNotice("暂时无法核对设备，请重新查询。");
    } finally {
      if (!signal.aborted) {
        request.current = null;
        setChecking(false);
      }
    }
  }

  return <section className="agent-remote-desktop-card" aria-label={title}>
    {children}
    <p>共 {count.format(result.totals.device_count)} 台候选设备</p>
    {result.rows.length ? <fieldset disabled={checking}>
      <legend className="shared-sr-only">{title}</legend>
      {result.rows.map(row => <label className="agent-remote-desktop-option" key={row.device_id}>
        <input type="radio" name={group} value={row.device_id} checked={selectedID === row.device_id}
          onChange={() => { setSelectedID(row.device_id); setNotice(""); }}/>
        <span>
          <strong>{row.name || row.device_id}</strong>
          {row.name && row.name !== row.device_id && <code>{row.device_id}</code>}
          <small>{devicePlatformLabel(row.platform)} · 在线 · {row.org_path.join(" / ") || "未上报组织"}</small>
        </span>
      </label>)}
    </fieldset> : <p role="status">在可见范围内未找到匹配的在线设备。</p>}
    {notice && <p role="alert">{notice}</p>}
    {result.rows.length > 0 && <div className="agent-remote-desktop-actions">
      <button type="button" className="ops-quiet-button" disabled={!selected || checking} onClick={preflight}>
        {checking ? "正在核对设备…" : "开始预检"}
      </button>
      {result.has_more && intent && <button type="button" className="ops-quiet-button" disabled={checking} onClick={() => {
        if (onBrowse(turn, intent) !== true) setNotice("设备选择器暂未打开，请重试。");
      }}>查看更多设备</button>}
    </div>}
  </section>;
}
