import React, { useEffect, useRef, useState } from "react";
import { ChevronRight, Search } from "lucide-react";
import { Input, TextArea, useJarvisRead, value } from "../../jarvis-business-forms.jsx";
import { DevicePicker } from "../../shared/DevicePicker.jsx";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { StatusBadge } from "../../shared/StatusBadge.jsx";
import { formatObservationTime } from "../devices/observability.mjs";
import { incidentWriteNotice, readIncidentChoices, writeIncident, writeIncidentLinks } from "./incident-data.mjs";
import "./incident-dialogs.css";

const linkKinds = {
  recovery_id: { title: "关联恢复提案", domain: "recoveryProposal" },
  canary_id: { title: "关联 Canary 评审", domain: "canary" },
  shadow_id: { title: "关联影子值守", domain: "shadow" },
};
const linkKeys = Object.keys(linkKinds);
const byteLength = text => new TextEncoder().encode(text).byteLength;

function CandidateList({ rows, incident, kind, currentID, select, blocked }) {
  if (!rows.length) return <div className="incident-choice-empty" role="status">
    <Search size={20} aria-hidden="true"/><p>此设备暂无可关联的记录。</p>
  </div>;
  return <div className="incident-choices">
    {rows.map(row => {
      const title = row.title || row.name || row.id;
      const updated = formatObservationTime(row.updated_at ?? row.approved_at ?? row.created_at);
      const selected = row.id === currentID;
      return <button className="incident-choice" type="button" key={row.id} disabled={blocked || selected}
        aria-label={selected ? `当前关联 ${row.id}` : `关联 ${row.id}`} onClick={() => select(row.id)}>
        <span><strong>{title}</strong>
          <small>{incident.device_id}{title !== row.id ? ` · ${row.id}` : ""}{updated ? ` · 更新于 ${updated}` : ""}</small>
        </span>
        <StatusBadge domain={kind.domain} status={row.state}/>
        <ChevronRight size={14} aria-hidden="true"/>
      </button>;
    })}
  </div>;
}

export function IncidentDialogs({ incident, linkKey, session, onChange, onClose, reportAccessFailure }) {
  const titleInput = useRef(null);
  const cancelButton = useRef(null);
  const action = useRef(null);
  const [device, setDevice] = useState(null);
  const [version, setVersion] = useState(0);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState("");
  const [reconcile, setReconcile] = useState(false);
  const choices = useJarvisRead(incident?.id, signal => readIncidentChoices(incident.device_id, signal), version);
  const kind = incident && Object.hasOwn(linkKinds, linkKey) ? linkKinds[linkKey] : null;
  const currentID = kind ? incident[linkKey] : null;
  const candidates = kind && choices.data ? choices.data[linkKey] : [];
  const untouchedMissing = kind && choices.data && linkKeys.some(key =>
    key !== linkKey && incident[key] && !choices.data[key].some(row => row.id === incident[key]));
  const needsRefresh = reconcile || untouchedMissing;

  useEffect(() => () => action.current?.abort(), []);
  useEffect(() => {
    if (choices.error?.status === 401) reportAccessFailure?.(401);
  }, [choices.error, reportAccessFailure]);

  async function save(write) {
    if (action.current || needsRefresh) return;
    const controller = new AbortController();
    action.current = controller;
    setBusy(true);
    setFailure("");
    try {
      const row = await write(controller.signal);
      if (!controller.signal.aborted) onChange(row, incident ? "事件关联已更新。" : "事件已创建。");
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error.status === 401) reportAccessFailure?.(401);
      setFailure(incidentWriteNotice(error));
      setReconcile(!error.status || error.status >= 500 || error.status === 409 || error.status === 404);
    } finally {
      if (action.current === controller) action.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  function create(event) {
    event.preventDefault();
    if (!device) return;
    const form = new FormData(event.currentTarget);
    const title = value(form, "title");
    const summary = value(form, "summary");
    if (!title || byteLength(title) > 200 || byteLength(summary) > 4096) {
      setFailure("请填写事件标题。标题最多 200 字节，摘要最多 4096 字节。");
      return;
    }
    save(signal => writeIncident({ device, title, summary }, signal));
  }

  function associate(nextID) {
    if (!choices.data || nextID === (currentID ?? "") || nextID && !candidates.some(row => row.id === nextID)) return;
    const draft = Object.fromEntries(linkKeys.map(key => [key, key === linkKey ? nextID : incident[key] ?? ""]));
    save(signal => writeIncidentLinks(incident, draft, choices.data, signal));
  }

  function close() {
    if (!action.current) onClose(Boolean(needsRefresh));
  }

  const cancel = <button type="button" className="incident-dialog-button" ref={cancelButton} disabled={busy} onClick={close}>
    {needsRefresh ? "关闭并刷新" : "取消"}
  </button>;
  const feedback = failure && <div className="shared-notice shared-notice--error" role="alert">{failure}</div>;
  if (incident && !kind) return null;

  return <Overlay open title={kind ? kind.title : "创建事件"} subtitle={incident?.device_id}
    initialFocusRef={kind ? cancelButton : titleInput} preventOutside={busy}
    className={`incident-dialog ${kind ? "incident-link-dialog" : "incident-create-dialog"}`} onClose={close}>
    {kind ? <>
      <div className="incident-dialog-body">
        {choices.error ? <div className="shared-notice shared-notice--error" role="alert">
          关联候选暂不可用。<button type="button" className="incident-dialog-button"
            onClick={() => setVersion(count => count + 1)}>重试</button>
        </div> : !choices.data ? <p role="status">正在读取当前设备的关联候选…</p> :
          <CandidateList rows={candidates} incident={incident} kind={kind} currentID={currentID}
            blocked={busy || needsRefresh} select={associate}/>}
        {untouchedMissing && <div className="shared-notice shared-notice--error" role="alert">
          其他关联记录暂无法核对，请关闭并刷新事件。
        </div>}
        {feedback}
        {busy && <p role="status">正在提交…</p>}
      </div>
      <footer className="incident-dialog-footer">{cancel}
        {currentID && choices.data && !needsRefresh && <button type="button" className="incident-dialog-button"
          disabled={busy} onClick={() => associate("")}>解除关联</button>}
      </footer>
    </> : <form className="incident-dialog-form" onSubmit={create}>
      <div className="incident-dialog-body">
        <fieldset className="incident-create-fields" disabled={busy || needsRefresh}>
          <Input ref={titleInput} label="事件标题" name="title" maxLength={200} required/>
          <section aria-label="关联设备">
            <h3>关联设备</h3>
            <DevicePicker compact compactOrganizationTree value={device} onChange={setDevice} scopeGeneration={session.version}
              reportAccessFailure={reportAccessFailure}/>
          </section>
          <Input label="事件来源" value="人工登记" readOnly/>
          <TextArea label="事件摘要" name="summary" maxLength={4096}/>
        </fieldset>
        {feedback}
      </div>
      <footer className="incident-dialog-footer">{cancel}
        {!needsRefresh && <button type="submit" className="incident-dialog-button incident-dialog-primary" disabled={busy || !device}>
          {busy ? "正在提交…" : "创建事件"}
        </button>}
      </footer>
    </form>}
  </Overlay>;
}
