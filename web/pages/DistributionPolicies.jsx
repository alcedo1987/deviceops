import React, { useEffect, useId, useRef, useState } from "react";
import { Download, Network, Plus, RefreshCw, Upload } from "lucide-react";
import { AtomicText } from "../shared/AtomicText.jsx";
import { Overlay } from "../shared/OverlayHost.jsx";
import { RoundSelect, selectOptions } from "../shared/RoundSelect.jsx";
import { OrganizationSelectionDialog } from "./OrganizationSelectionDialog.jsx";
import { DistributionTable } from "./DistributionTable.jsx";
import { booleanOverrides, canWritePolicy, checkControlledPolicyLabels, makePolicyExport, networks, numericOverrides, parsePolicyImport,
  policyPayload, policySelectors, POLICY_IMPORT_BYTES, readFullPolicies, writePolicy } from "./distribution-data.mjs";
import { useDistributionRead } from "./useDistributionRead.mjs";
import "./distribution-policies.css";

const rowActions = { create: "新建 P2P 策略", update: "编辑 P2P 策略", delete: "删除 P2P 策略", import: "导入 P2P 策略" };
const valueOf = (form, key) => String(form.get(key) ?? "").trim();
const condition = pair => `${pair.key}=${pair.value}`;

function readPolicyForm(form) {
  const config = {};
  for (const [key] of booleanOverrides) {
    const value = valueOf(form, key);
    if (value !== "") config[key] = value === "true";
  }
  for (const [key] of numericOverrides) {
    const value = valueOf(form, key);
    if (value !== "") config[key] = Number(value);
  }
  return policyPayload({ name: valueOf(form, "name"), priority: Number(valueOf(form, "priority")),
    network: valueOf(form, "network"), enabled: valueOf(form, "enabled") === "true", config,
    selectors: policySelectors(valueOf(form, "selectors")) });
}

const coreOverrides = new Set(["max_upload_peers", "max_upload_kbps"]);
const scopeLabel = "匹配条件（每行 标签键=值，留空匹配全部）";

function PolicyFields({ row, session, reportAccessFailure, onEdit }) {
  const [selectors, setSelectors] = useState(() => (row?.selectors ?? []).map(condition).join("\n"));
  const [target, setTarget] = useState(null);
  const [choosing, setChoosing] = useState(false);
  const [advanced, setAdvanced] = useState(false);
  const hintId = useId();
  const organizationName = target?.path.map(pair => pair.value).join(" / ");
  const selectable = node => node.kind === "organization" && node.path.length > 0 &&
    node.path.every(pair => !pair.key.includes("="));
  const choose = node => {
    onEdit();
    setTarget(node);
    setSelectors(node.path.map(condition).join("\n"));
    setAdvanced(true);
    setChoosing(false);
  };
  return <>
    <label>策略名称<input name="name" maxLength={128} required defaultValue={row?.name ?? ""}/></label>
    <div className="dp-policy-org-field">
      <span>目标组织</span>
      <div>
        <span>{organizationName || (selectors.trim() ? "按匹配条件筛选" : "全部设备")}</span>
        <button type="button" className="dp-policy-button" onClick={() => setChoosing(true)}>
          <Network size={14} aria-hidden="true"/>选择设备组织
        </button>
      </div>
      <p className="dp-source">选择组织会用该路径的标签替换匹配条件。策略覆盖所有匹配标签的设备。</p>
    </div>
    <div className="dp-policy-form-grid">
      <label>同伴连接上限<input name="max_upload_peers" type="number" min="0" step="1" placeholder="继承"
        aria-label="同伴连接上限" aria-describedby={hintId + "-peers"} defaultValue={row?.config?.max_upload_peers ?? ""}/>
        <small id={hintId + "-peers"}>上传连接数。0 表示不限连接。</small></label>
      <label>分发限速（Kbps）<input name="max_upload_kbps" type="number" min="0" step="1" placeholder="继承"
        aria-label="分发限速（Kbps）" aria-describedby={hintId + "-rate"} defaultValue={row?.config?.max_upload_kbps ?? ""}/>
        <small id={hintId + "-rate"}>上传上限。0 表示不限速。</small></label>
    </div>
    <label className="dp-policy-check"><input type="checkbox" name="enabled" value="true"
      defaultChecked={row?.enabled ?? true}/>启用此策略</label>
    <details className="dp-policy-advanced" open={advanced} onToggle={event => setAdvanced(event.currentTarget.open)}
      onInvalid={event => { event.currentTarget.open = true; }}>
      <summary>高级策略设置</summary>
      <div className="dp-policy-form-grid">
        <label>优先级<input name="priority" type="number" min="-2147483648" max="2147483647" step="1"
          required defaultValue={row?.priority ?? 100}/></label>
        <label>网络<RoundSelect label="网络" name="network" onChange={onEdit} defaultValue={row?.network ?? "any"} options={selectOptions(networks)}/></label>
      </div>
      <label>{scopeLabel}<textarea name="selectors" aria-label={scopeLabel} rows={3} value={selectors}
        onChange={event => { setSelectors(event.target.value); setTarget(null); }}/></label>
      <p className="dp-source">所有填写的标签条件都须匹配。留空的覆盖字段继承默认配置。</p>
      <div className="dp-policy-form-grid">
        {booleanOverrides.map(([key, label]) => <label key={key}>{label}<RoundSelect {...{ label }} name={key} onChange={onEdit}
          defaultValue={String(row?.config?.[key] ?? "")} options={selectOptions({ "": "继承", true: "启用", false: "关闭" })}/></label>)}
        {numericOverrides.filter(([key]) => !coreOverrides.has(key)).map(([key, label, min, step]) =>
          <label key={key}>{label}<input name={key} type="number" min={min} step={step ?? 1}
            placeholder="继承" defaultValue={row?.config?.[key] ?? ""}/></label>)}
      </div>
    </details>
    {choosing && <OrganizationSelectionDialog target={target} close={() => setChoosing(false)} confirm={choose}
      common={{ scopeGeneration: session.version, reportAccessFailure }} title="选择目标组织" allowProjectRoot={false} selectable={selectable}/>}
  </>;
}

function usePolicyWrite({ onSaved, refresh, close, reportAccessFailure }) {
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState(null);
  const pending = useRef(null);
  useEffect(() => () => pending.current?.abort(), []);

  async function send(intent) {
    if (pending.current || failure) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    try {
      const reply = await writePolicy(intent, controller.signal);
      if (!controller.signal.aborted) onSaved(intent.kind, reply);
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error.status === 401 || error.status === 403) reportAccessFailure?.(error.status);
      const ambiguous = intent.kind === "import" || !error.status || error.status === 409 || error.status >= 500;
      if (ambiguous) setFailure({ locked: true, text: intent.kind === "import" ?
        "导入可能已处理部分策略。请刷新核对完整策略集后再决定后续操作。" : "操作结果待核对。请先刷新策略列表。" });
      else setFailure({ locked: false, text: error.message || "策略未保存，请核对填写内容。" });
    } finally {
      if (pending.current === controller) pending.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  function dismiss() {
    if (pending.current) return;
    if (failure?.locked) refresh();
    close();
  }
  return { busy, failure, send, dismiss, clear: () => setFailure(null) };
}

function EditPolicy({ intent, session, ...props }) {
  const { kind, row } = intent;
  const write = usePolicyWrite(props);
  const [inputError, setInputError] = useState("");
  const deleting = kind === "delete";
  function clearErrors() {
    setInputError("");
    if (!write.failure?.locked) write.clear();
  }
  async function submit(event) {
    event.preventDefault();
    let payload;
    if (!deleting) {
      try { payload = readPolicyForm(new FormData(event.currentTarget)); }
      catch (error) { setInputError(error.message); return; }
    }
    setInputError("");
    await write.send({ kind, id: row?.id, payload });
  }
  return <Overlay open title={rowActions[kind]} kind={deleting ? "dialog" : "right-drawer"}
    subtitle={deleting ? row.name : "按设备组织配置同伴连接数与分发限速。"}
    className={deleting ? "dp-policy-overlay dp-policy-confirm" : "dp-policy-overlay dp-policy-drawer"}
    preventOutside={write.busy} onClose={write.dismiss}>
    <form className="dp-dialog dp-policy-dialog" onSubmit={submit} onChange={clearErrors}>
      {!deleting ? <fieldset className="dp-policy-fields" disabled={write.busy || write.failure?.locked}>
        <PolicyFields row={row} session={session} onEdit={clearErrors} reportAccessFailure={props.reportAccessFailure}/>
      </fieldset> :
        <p>删除策略「{row.name}」后，相关设备将按其余匹配策略或默认配置处理。</p>}
      {(inputError || write.failure) && <p className="dp-alert" role="alert">{inputError || write.failure.text}</p>}
      <div className="dp-actions dp-policy-dialog-actions"><button type="button" disabled={write.busy} onClick={write.dismiss}>取消</button>
        {write.failure?.locked ? <button type="button" onClick={write.dismiss}>刷新并核对</button> :
          <button className={deleting ? "dp-policy-danger" : "dp-primary"} type="submit" disabled={write.busy || !!write.failure}>
            {write.busy ? "正在提交…" : deleting ? "确认删除" : "保存策略"}
          </button>}</div>
    </form>
  </Overlay>;
}

function PolicyImport({ snapshot, ...props }) {
  const [mode, setMode] = useState("file");
  const [file, setFile] = useState(null);
  const [text, setText] = useState("");
  const [review, setReview] = useState(null);
  const [reconfirmed, setReconfirmed] = useState(false);
  const [checking, setChecking] = useState(false);
  const [inputError, setInputError] = useState("");
  const verifying = useRef(null);
  useEffect(() => () => verifying.current?.abort(), []);
  const write = usePolicyWrite(props);
  const blocked = checking || write.busy || !!write.failure?.locked;

  function chooseMode(value) {
    setMode(value); setFile(null); setText(""); setInputError(""); setReview(null); setReconfirmed(false);
  }
  function editAgain() {
    setReview(null); setReconfirmed(false); setInputError("");
  }
  function dismiss() {
    verifying.current?.abort();
    write.dismiss();
  }
  async function preflight(event) {
    event.preventDefault();
    if (verifying.current) return;
    const controller = new AbortController();
    verifying.current = controller;
    setInputError("");
    setChecking(true);
    try {
      let input = text;
      if (mode === "file") {
        if (!file || file.size > POLICY_IMPORT_BYTES) throw new Error("请选择不超过 1 MiB 的 JSON 文件。");
        try { input = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer()); }
        catch { throw new Error("文件无法按 UTF-8 JSON 读取。"); }
      }
      controller.signal.throwIfAborted();
      const payload = parsePolicyImport(input);
      const known = new Set(snapshot.rows.map(row => row.id));
      if (payload.policies.some(row => row.id && !known.has(row.id))) throw new Error("导入引用的策略 ID 不在当前完整列表内，请刷新核对。");
      await checkControlledPolicyLabels(payload, controller.signal);
      if (!controller.signal.aborted) { setReview(payload); setReconfirmed(false); }
    } catch (error) {
      if (!controller.signal.aborted) {
        if (error.status === 401 || error.status === 403) props.reportAccessFailure?.(error.status);
        setInputError(error.message || "预检未完成，请核对 JSON。");
      }
    } finally {
      if (verifying.current === controller) verifying.current = null;
      if (!controller.signal.aborted) setChecking(false);
    }
  }
  async function submit(event) {
    event.preventDefault();
    if (review && (!review.replace || reconfirmed)) await write.send({ kind: "import", payload: review });
  }

  return <Overlay open title={rowActions.import} subtitle="预检导入内容后再确认写入。" kind="right-drawer"
    className="dp-policy-overlay dp-policy-drawer" preventOutside={write.busy} onClose={dismiss}>
    {!review ? <form className="dp-dialog dp-policy-dialog" onSubmit={preflight}>
      <p>选择 UTF-8 JSON 文件或粘贴内容，大小上限为 1 MiB。</p>
      <div className="dp-actions" role="group" aria-label="导入来源">
        <button type="button" aria-pressed={mode === "file"} disabled={blocked} onClick={() => chooseMode("file")}>上传 JSON 文件</button>
        <button type="button" aria-pressed={mode === "paste"} disabled={blocked} onClick={() => chooseMode("paste")}>粘贴 JSON</button>
      </div>
      {mode === "file" ? <label>策略 JSON 文件<input type="file" accept=".json,application/json" disabled={blocked} onChange={event => {
        setFile(event.target.files[0] ?? null); setInputError("");
      }}/></label> : <label>策略 JSON<textarea rows={9} value={text} maxLength={POLICY_IMPORT_BYTES} disabled={blocked}
        onChange={event => { setText(event.target.value); setInputError(""); }}/></label>}
      {inputError && <p role="alert" className="dp-alert">{inputError}</p>}
      <div className="dp-actions dp-policy-dialog-actions"><button type="button" onClick={dismiss}>取消</button>
        <button type="submit" className="dp-primary" disabled={blocked || (mode === "file" ? !file : !text.trim())}>
          {checking ? "正在预检…" : "预检"}
        </button>
      </div>
    </form> : <form className="dp-dialog dp-policy-dialog" onSubmit={submit}>
      <h3>预检完成</h3>
      <p>{review.policies.length} 条策略 · {review.replace ? "替换模式" : "合并模式"}</p>
      {review.replace ? <>
        <p className="dp-alert">服务端将先删除全部现有策略，再按此文件逐条写入。若处理途中失败，部分策略可能已经删除。</p>
        <label className="dp-checkbox"><input type="checkbox" checked={reconfirmed} disabled={blocked}
          onChange={event => setReconfirmed(event.target.checked)}/>我确认替换全部现有策略</label>
      </> : <p className="dp-source">包含 ID 的策略用于更新对应记录，其余条目会新增。现有未列入策略继续保留。</p>}
      <details><summary>查看待导入策略</summary><pre className="dp-preview">{JSON.stringify(review, null, 2)}</pre></details>
      {write.failure && <p role="alert" className="dp-alert">{write.failure.text}</p>}
      <div className="dp-actions dp-policy-dialog-actions">
        <button type="button" onClick={dismiss} disabled={write.busy}>取消</button>
        {write.failure?.locked ? <button type="button" onClick={dismiss}>刷新并核对</button> : <>
          <button type="button" onClick={editAgain} disabled={blocked}>返回修改</button>
          <button type="submit" className="dp-primary" disabled={blocked || review.replace && !reconfirmed}>确认导入</button>
        </>}
      </div>
    </form>}
  </Overlay>;
}

function exportToBrowser(payload) {
  const blob = new Blob([JSON.stringify(payload, null, 2) + "\n"], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "p2p-policies.json";
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function policySummary(config) {
  return [...booleanOverrides, ...numericOverrides].filter(([key]) => !coreOverrides.has(key) && config?.[key] != null).map(([key, label]) => {
    const value = config[key];
    return `${label} ${typeof value === "boolean" ? value ? "启用" : "关闭" : value}`;
  }).join("、");
}

export function DistributionPolicies({ session, reportAccessFailure, renderHeader }) {
  const report = useDistributionRead(`policies:${session.version}`, readFullPolicies, reportAccessFailure);
  const [keyword, setKeyword] = useState("");
  const [intent, setIntent] = useState(null);
  const [notice, setNotice] = useState(null);
  const filter = keyword.trim().toLocaleLowerCase();
  const snapshot = report.data;
  const canWrite = canWritePolicy(session.identity, snapshot?.canWrite);
  const rows = (snapshot?.rows ?? []).filter(row => !filter || [row.name, row.network, ...(row.selectors ?? []).map(condition)]
    .some(value => typeof value === "string" && value.toLocaleLowerCase().includes(filter)));
  function close() { setIntent(null); }
  function refresh() { report.refresh(true); }
  function onSaved(kind, reply) {
    close(); refresh();
    setNotice({ text: kind === "import" ? `导入已处理 ${reply.created} 条新增、${reply.updated} 条更新和 ${reply.deleted} 条删除。` :
      kind === "delete" ? "策略已删除。" : "策略已保存。" });
  }
  const columns = [
    { key: "name", header: "策略名", renderCell: row => {
      const overrides = policySummary(row.config);
      return <div className="dp-policy-identity">
        <strong>{row.name}</strong>
        <small>优先级 {row.priority} · {networks[row.network] ?? "—"}</small>
        {overrides && <small className="dp-policy-overrides">{overrides}</small>}
      </div>;
    } },
    { key: "scope", header: "作用域", renderCell: row => row.selectors?.length ? <ul className="dp-list dp-policy-scope">{row.selectors.map((pair, index) =>
      <li key={index}><AtomicText value={condition(pair)} copyable={false}/></li>)}</ul> : "全部设备" },
    { key: "peers", header: "同伴连接上限", renderCell: row => {
      const limit = row.config?.max_upload_peers;
      return limit == null ? "继承" : limit === 0 ? "不限连接" : limit;
    } },
    { key: "rate", header: "分发限速", renderCell: row => {
      const limit = row.config?.max_upload_kbps;
      return limit == null ? "继承" : limit === 0 ? "不限速" : `${limit} Kbps`;
    } },
    { key: "enabled", header: "状态", renderCell: row => <span className={`shared-status${row.enabled ? " shared-status--success" : ""}`}>
      <span className="shared-status-dot" aria-hidden="true"/>{row.enabled ? "启用" : "停用"}</span> },
    { key: "actions", header: "操作", renderCell: row => canWrite ? <div className="dp-policy-row-actions">
      <button type="button" onClick={() => setIntent({ kind: "update", row })}>编辑</button>
      <button type="button" onClick={() => setIntent({ kind: "delete", row })}>删除</button>
    </div> : "—" },
  ];
  const writable = { onSaved, refresh, close, reportAccessFailure };
  const add = canWrite && <button className="dp-policy-button dp-policy-primary" type="button" onClick={() => setIntent({ kind: "create" })}>
    <Plus size={15} aria-hidden="true"/>{rowActions.create}
  </button>;
  return <>
    {renderHeader?.(add)}
    {notice && <p role={notice.error ? "alert" : "status"} className={notice.error ? "dp-alert" : "shared-notice"}>{notice.text}</p>}
    <section className="dp-panel dp-policy-card" aria-label="P2P 策略集">
      <header className="dp-policy-card-heading">
        <h2>分发策略</h2>
        {!renderHeader && add}
      </header>
      <div className="dp-policy-toolbar">
        <label className="dp-policy-search">
          <span className="shared-sr-only">搜索策略</span>
          <input type="search" value={keyword} placeholder="搜索策略" maxLength={128} onChange={event => setKeyword(event.target.value)}/>
        </label>
        <div className="dp-policy-tools">
          {filter && <button type="button" className="dp-policy-button" onClick={() => setKeyword("")}>清除筛选</button>}
          <button type="button" className="dp-policy-button" onClick={refresh}><RefreshCw size={14} aria-hidden="true"/>刷新</button>
          {canWrite && <button type="button" className="dp-policy-button" onClick={() => setIntent({ kind: "import" })}>
            <Upload size={14} aria-hidden="true"/>导入策略
          </button>}
          <button type="button" className="dp-policy-button" disabled={!snapshot || !!filter} onClick={() => {
            try { exportToBrowser(makePolicyExport(snapshot, filter)); }
            catch (error) { setNotice({ error: true, text: error.message }); }
          }}><Download size={14} aria-hidden="true"/>导出全部策略</button>
        </div>
      </div>
      {filter && <p className="dp-source">请清除筛选后再导出完整策略集。</p>}
      {report.loading && <p role="status">正在读取策略…</p>}
      {report.error && <p role="alert" className="dp-alert">完整策略集暂不可读取。 <button type="button" onClick={refresh}>重试</button></p>}
      {snapshot && <DistributionTable key={filter} name="P2P 策略" items={rows} {...{ columns }} empty="当前条件下暂无策略。"/>}
    </section>
    {canWrite && intent && (intent.kind === "import" ? <PolicyImport {...{ snapshot, ...writable }}/> :
      <EditPolicy {...{ intent, session, ...writable }}/>)}
  </>;
}
