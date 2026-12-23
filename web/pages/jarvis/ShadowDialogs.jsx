import React, { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { ChevronDown, Layers, ListTree } from "lucide-react";
import { jarvisRequest } from "../../jarvis-business-client.mjs";
import { Input, TextArea, value } from "../../jarvis-business-forms.jsx";
import { AtomicText } from "../../shared/AtomicText.jsx";
import { DevicePicker } from "../../shared/DevicePicker.jsx";
import { OrganizationTree } from "../../shared/OrganizationTree.jsx";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { Pagination } from "../../shared/Pagination.jsx";
import { RoundSelect, selectOptions } from "../../shared/RoundSelect.jsx";
import { usePagedCollection } from "../../shared/usePagedCollection.mjs";
import { inspectShadowScope, readDeviceShadowRules, shadowDeviceID, shadowEventID, shadowPredicates, shadowRulePayload,
  shadowRuleScope, shadowScopeLabel, shadowScopeSubmission, shadowStates } from "./shadow-data.mjs";
import "./shadow-dialogs.css";

const predicateOptions = selectOptions(shadowPredicates);
const stateOptions = selectOptions(shadowStates);
const proposalDurations = selectOptions({ 600: "10 分钟", 1200: "20 分钟", 3600: "60 分钟", custom: "自定义时长" });

export function useReportShadowAccess(error, report) {
  useEffect(() => {
    if (error?.status === 401 || error?.status === 403) report?.(error.status);
  }, [error, report]);
}

function useShadowMutation({ close, onResult, reportAccessFailure, refresh }) {
  const pending = useRef(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [stopped, setStopped] = useState(false);
  useLayoutEffect(() => () => pending.current?.abort(), []);

  async function run(submit, success) {
    if (pending.current || stopped) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError("");
    try {
      const result = await submit(controller.signal);
      if (!controller.signal.aborted && result !== undefined) onResult(success(result));
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure.status === 401 || failure.status === 403) reportAccessFailure?.(failure.status);
      else if (failure.status === 400) setError("参数未通过服务端校验，请检查当前目标与输入。");
      else {
        setStopped(true);
        setError(failure.status === 404 || failure.status === 409 ? "记录状态或权限范围已变化，请刷新后核对。" :
          "写入结果暂无法确认。请刷新并核对记录后再决定是否重试。");
      }
    } finally {
      if (!controller.signal.aborted && pending.current === controller) {
        pending.current = null;
        setBusy(false);
      }
    }
  }

  return { busy, error, stopped, run, close: () => {
    if (pending.current) return;
    close();
    if (stopped) refresh();
  } };
}

function ShadowDialog({ title, subtitle, action, submit, state, wide = false, danger = false, blocked = false, children }) {
  const cancel = useRef(null);
  return <Overlay open title={title} subtitle={subtitle} onClose={state.close} preventOutside={state.busy}
    initialFocusRef={cancel} className={`shadow-dialog${wide ? " shadow-dialog--wide" : ""}`}>
    <form className="shadow-dialog-form" onSubmit={event => { event.preventDefault(); submit(new FormData(event.currentTarget)); }}>
      <div className="shadow-dialog-body">
        {children}
        {state.error && <p role="alert" className="shared-notice shared-notice--error">{state.error}</p>}
      </div>
      <footer className="shadow-dialog-footer">
        <button ref={cancel} type="button" className="shadow-dialog-button" onClick={state.close} disabled={state.busy}>
          {state.stopped ? "关闭并刷新" : "取消"}
        </button>
        {!state.stopped && <button type="submit" className={`shadow-dialog-button ${danger ? "shadow-dialog-danger" : "shadow-dialog-primary"}`}
          disabled={state.busy || blocked}>{state.busy ? "正在处理…" : action}</button>}
      </footer>
    </form>
  </Overlay>;
}

function RoundField({ label, ...props }) {
  const id = useId();
  return <div className="shadow-dialog-field">
    <label htmlFor={id}>{label}</label>
    <RoundSelect id={id} label={label} {...props}/>
  </div>;
}

function RuleDialog({ session, ...actions }) {
  const [target, setTarget] = useState(null);
  const [checked, setChecked] = useState(false);
  const [scanVersion, retryScan] = useState(0);
  const [scan, setScan] = useState(null);
  const [formError, setFormError] = useState("");
  const [treeOpen, setTreeOpen] = useState(false);
  const treeID = useId();
  const treeTrigger = useRef(null);
  const allOrganizations = useRef(null);
  const state = useShadowMutation(actions);
  const scope = shadowRuleScope(target);
  const matches = scan?.id === target?.id ? scan : null;
  const requiresConfirmation = (matches?.data?.paths.length ?? 0) > 1;
  const disabled = state.busy || state.stopped;

  useEffect(() => {
    if (!target || !shadowRuleScope(target)?.label_key) return;
    const controller = new AbortController();
    inspectShadowScope(target, controller.signal).then(data => {
      if (!controller.signal.aborted) setScan({ id: target.id, data });
    }, error => {
      if (!controller.signal.aborted) setScan({ id: target.id, error });
    });
    return () => controller.abort();
  }, [target, scanVersion]);
  useReportShadowAccess(matches?.error, actions.reportAccessFailure);

  useEffect(() => {
    if (treeOpen) allOrganizations.current?.focus({ preventScroll: true });
  }, [treeOpen]);

  function choose(node) {
    setTreeOpen(false);
    treeTrigger.current?.focus({ preventScroll: true });
    if (node?.id === target?.id) return;
    setTarget(node);
    setScan(null);
    setChecked(false);
    setFormError("");
  }

  async function submit(form) {
    const payload = shadowRulePayload({ name: value(form, "name"), predicate: value(form, "predicate"),
      window_seconds: Number(value(form, "window_seconds")), enabled: form.has("enabled") }, scope);
    if (!payload) { setFormError("请填写规则名称并核对触发条件与 60 至 604800 秒的观测窗口。"); return; }
    if (scope.label_key && (!matches?.data || requiresConfirmation && !checked)) return;
    setFormError("");
    await state.run(async signal => {
      if (scope.label_key) {
        let fresh;
        try { fresh = await inspectShadowScope(target, signal); }
        catch (error) {
          if (!signal.aborted) { setScan({ id: target.id, error }); setChecked(false); }
          return;
        }
        if (!shadowScopeSubmission(matches.data, fresh, checked)) {
          setScan({ id: target.id, data: fresh });
          setChecked(false);
          setFormError("匹配路径发生变化，请重新核对并确认。");
          return;
        }
      }
      signal.throwIfAborted();
      const rule = await jarvisRequest("/shadow/rules", signal, payload);
      if (!shadowEventID(rule.id) || Object.entries(payload).some(([key, part]) => rule[key] !== part)) {
        throw new Error("创建规则结果无法核对。");
      }
      return rule;
    }, () => ({ text: "观测规则已创建。" }));
  }

  const pathLabel = scope && (matches?.data?.label ?? shadowScopeLabel(scope, target?.kind === "project" ? target.name : undefined, target?.path));
  const blocked = !scope || !!scope.label_key && (!matches?.data || requiresConfirmation && !checked);
  return <ShadowDialog title="创建观测规则" action="创建规则" {...{ submit, state, blocked }}>
    <fieldset className="shadow-dialog-fields" disabled={disabled}>
      <Input label="规则名称" name="name" maxLength={128} required/>
      <RoundField label="触发条件" name="predicate" options={predicateOptions} disabled={disabled}/>
      <Input label="观测窗口（秒）" name="window_seconds" type="number" defaultValue={360} min={60} max={604800} step={1} required/>
      <div className="shadow-rule-scope">
        <span className="shadow-rule-scope-label">设备组织范围</span>
        <button type="button" ref={treeTrigger} className="shadow-dialog-button shadow-rule-tree-toggle" aria-label="规则组织范围"
          title={pathLabel} aria-expanded={treeOpen} aria-controls={treeID}
          onClick={() => setTreeOpen(open => !open)}>
          <ListTree size={14} aria-hidden="true"/><span>{target ? pathLabel : "全部设备组织"}</span><ChevronDown size={14} aria-hidden="true"/>
        </button>
        {scope && <div className="shadow-rule-expression">
          <p>选择路径 <AtomicText value={pathLabel}/></p>
          <p>实际提交的匹配表达式 <AtomicText value={JSON.stringify(scope)}/></p>
          {scope.project_id && !scope.label_key && <p>此项目根规则匹配命中任一当前登记项目维度标签的设备。</p>}
          {scope.label_key && <p>此规则按项目与末级标签键值匹配，祖先标签不参与匹配。</p>}
        </div>}
        <div id={treeID} role="region" aria-label="规则组织树" hidden={!treeOpen} className="shared-device-compact-tree shared-device-org-panel">
          {treeOpen && <OrganizationTree value={target} onChange={choose} scopeGeneration={session.version} allowProjectRoot
            selectable={node => shadowRuleScope(node) !== null} reportAccessFailure={actions.reportAccessFailure}
            presentation="compact" showSearch={false} showSelectionSummary={false}
            beforeResults={<button ref={allOrganizations} type="button" className="shared-device-all-organizations"
              aria-current={!target || undefined} onClick={() => choose(null)}><Layers size={15} aria-hidden="true"/>全部设备组织</button>}/>}
        </div>
        {scope?.label_key && !matches && <p role="status" className="shadow-dialog-hint">正在核对当前可见组织树中的所有匹配分支…</p>}
        {matches?.error && <div role="alert" className="shared-notice shared-notice--error">
          <span>暂无法完整核对匹配分支。</span><button type="button" className="shadow-dialog-button" onClick={() => {
            setScan(null); setChecked(false); retryScan(n => n + 1);
          }}>重新核对</button>
        </div>}
        {requiresConfirmation && <div className="shared-notice">
          <p role="alert">同一项目内的末级标签出现在多个祖先路径。实际匹配会覆盖以下同名分支。</p>
          <ul>{matches.data.paths.map((path, index) => <li key={`${index}:${path}`}><AtomicText value={path} copyable={false}/></li>)}</ul>
          <label className="shadow-dialog-check"><input type="checkbox" checked={checked} onChange={event => setChecked(event.target.checked)}/>
            我确认规则会匹配以上同名分支
          </label>
        </div>}
      </div>
      <label className="shadow-dialog-check"><input type="checkbox" name="enabled" defaultChecked/>立即启用</label>
    </fieldset>
    {formError && <p role="alert" className="shared-notice shared-notice--error">{formError}</p>}
  </ShadowDialog>;
}

function EvaluateDialog({ session, ...actions }) {
  const [device, setDevice] = useState(null);
  const state = useShadowMutation(actions);
  const rules = usePagedCollection({ listKey: "shadow-device-rules", source: readDeviceShadowRules, scopeGeneration: session.version,
    targetId: device?.id, enabled: shadowDeviceID(device?.id) });
  const [rule, setRule] = useState("");
  const hintID = useId();
  useReportShadowAccess(rules.error, actions.reportAccessFailure);
  const applicable = rules.items.find(row => row.id === rule);
  const disabled = state.busy || state.stopped;
  const options = rules.items.map(row => ({ value: row.id, label: row.name }));
  const placeholder = !device ? "请先选择目标设备" : rules.loading ? "正在读取适用规则…" :
    rules.items.length ? "请选择适用规则" : "当前设备暂无适用规则";
  const hint = !device ? "选定单台终端后，按所属设备组织筛选可评估的规则。" :
    rules.loading ? "正在核对当前设备的适用规则。" : rules.items.length ?
      `本页显示 ${rules.items.length} 条适用规则，已按目标设备的组织范围过滤。` :
      "当前设备所在组织暂无启用的适用规则，请选择另一台设备。";

  function submit() {
    if (!applicable || !device) return;
    state.run(async signal => {
      const result = await jarvisRequest("/shadow/evaluate", signal, { device_id: device.id, rule_id: applicable.id });
      if (result.matched === true && shadowEventID(result.event?.id) && result.event.device_id === device.id && result.event.rule_id === applicable.id) return result;
      if (result.matched === false && result.event === null) return result;
      throw new Error("评估结果无法核对。");
    }, result => ({ id: result.event?.id, text: result.matched ? "已记录观测事件。" : "评估完成，当前设备未触发规则。" }));
  }

  return <ShadowDialog title="触发规则评估" action="评估" wide {...{ submit, state }} blocked={!applicable || rules.loading || !!rules.error}>
    <fieldset className="shadow-dialog-fields" disabled={disabled}>
      <section aria-label="目标设备">
        <h3>目标设备</h3>
        <DevicePicker compact compactOrganizationTree value={device} onChange={next => { setDevice(next); setRule(""); }}
          scopeGeneration={session.version} reportAccessFailure={actions.reportAccessFailure}/>
      </section>
      <RoundField label="观测规则" name="rule_id" value={rule} onChange={setRule} {...{ options, placeholder }}
        disabled={disabled || !options.length || rules.loading || !!rules.error} describedBy={rules.error ? undefined : hintID}/>
      {rules.error ? <div role="alert" className="shared-notice shared-notice--error"><span>适用规则暂不可用。</span>
        <button type="button" className="shadow-dialog-button" onClick={rules.retry}>重试</button></div> :
        <p id={hintID} className="shadow-dialog-hint" role="status">{hint}</p>}
      {rules.data && (rules.page > 1 || rules.hasNext) && <Pagination listKey="适用观测规则" {...rules}
        onChange={page => { setRule(""); rules.changePage(page); }}/>}
    </fieldset>
  </ShadowDialog>;
}

function ProposalFields({ disabled }) {
  const [duration, setDuration] = useState("1200");
  const custom = duration === "custom";
  return <>
    <TextArea name="reason" label="恢复理由" required maxLength={4096}/>
    <RoundField name={custom ? undefined : "ttl_seconds"} label="提案有效期" value={duration} onChange={setDuration}
      options={proposalDurations} disabled={disabled}/>
    {custom && <Input name="ttl_seconds" label="有效期（秒）" type="number" min={60} max={86400} required defaultValue={1200}/>}
    <p className="shared-notice">恢复动作 · 单设备受控重启。创建提案后，需在恢复事件中心核对原件并具名审批。</p>
  </>;
}

function EventActionDialog({ intent, ...actions }) {
  const state = useShadowMutation(actions);
  const { type, row } = intent;
  const disabled = state.busy || state.stopped;
  const title = type === "state" ? "更新处置状态" : type === "proposal" ? "生成关联恢复提案" : row.enabled ? "停用规则" : "启用规则";
  const action = type === "state" ? "保存状态" : type === "proposal" ? "创建恢复提案" : title;

  function submit(form) {
    if (type === "state") {
      const next = value(form, "state");
      if (next === row.state || !Object.hasOwn(shadowStates, next)) return;
      state.run(async signal => {
        const event = await jarvisRequest(`/shadow/events/${row.id}/state`, signal, { state: next, revision: row.revision });
        if (event.id !== row.id || event.state !== next || event.revision !== row.revision + 1) throw new Error("状态更新结果无法核对。");
        return event;
      }, () => ({ text: "处置状态已更新。" }));
    } else if (type === "proposal") {
      const reason = value(form, "reason");
      const ttl_seconds = Number(value(form, "ttl_seconds"));
      if (!reason || !Number.isInteger(ttl_seconds) || ttl_seconds < 60 || ttl_seconds > 86400) return;
      state.run(async signal => {
        const job = await jarvisRequest(`/shadow/events/${row.id}/recovery`, signal, { action: "reboot", reason, ttl_seconds });
        if (!shadowEventID(job.id) || job.device_id !== row.device_id) throw new Error("关联提案结果无法核对。");
        return job;
      }, () => ({ text: "已生成关联恢复提案。" }));
    } else {
      state.run(async signal => {
        const rule = await jarvisRequest(`/shadow/rules/${row.id}`, signal, { enabled: !row.enabled }, "PUT");
        if (rule.id !== row.id || rule.enabled !== !row.enabled) throw new Error("规则状态无法核对。");
        return rule;
      }, () => ({ text: `观测规则已${row.enabled ? "停用" : "启用"}。` }));
    }
  }

  return <ShadowDialog {...{ title, action, submit, state }} subtitle={type !== "toggle" ? row.id : undefined}
    danger={type === "toggle" && row.enabled}>
    {type === "toggle" ? <p className="shadow-dialog-confirm-name">{row.name}</p> :
      <fieldset className="shadow-dialog-fields" disabled={disabled}>
        {type === "state" ? <RoundField name="state" label="处置状态" disabled={disabled}
          options={stateOptions.filter(option => option.value !== row.state)}/> : <>
          <dl className="shadow-proposal-facts">
            <div><dt>目标设备</dt><dd><AtomicText value={row.device_id} copyable={false}/></dd></div>
            <div><dt>关联事件</dt><dd><AtomicText value={row.id} copyable={false}/></dd></div>
          </dl>
          <ProposalFields disabled={disabled}/>
        </>}
      </fieldset>}
  </ShadowDialog>;
}

export function ShadowDialogs({ intent, session, canManage, canReadRules, canWrite, close, onResult, refresh, reportAccessFailure }) {
  const actions = { close, onResult, refresh, reportAccessFailure };
  if (intent?.type === "rule" && canManage && canReadRules) return <RuleDialog {...{ session, ...actions }}/>;
  if (intent?.type === "evaluate" && canWrite) return <EvaluateDialog {...{ session, ...actions }}/>;
  if (intent?.type === "toggle" && canManage || ["state", "proposal"].includes(intent?.type) && canWrite) {
    return <EventActionDialog {...{ intent, ...actions }}/>;
  }
  return null;
}
