import React, { useEffect, useRef, useState } from "react";
import { loadOrganizationNodes } from "../shared/organization-client.mjs";
import { useConsoleSession } from "../shell/SessionProvider.jsx";
import { hasAction } from "../shell/capabilities.mjs";
import {
  operationPolicyAudit, operationPolicyDevice, operationPolicyDevices, publishOperationPolicy, readOperationPolicy, simulateOperationPolicy,
} from "../shell/operation-client.mjs";
import {
  KIND_LABELS, MODE_LABELS, SCOPE_LABELS, VERB_LABELS, makePolicyDraft, operationErrorText, operationReason,
  policyChanges, policyFields, restorePolicyDraft,
} from "./review-model.mjs";
import "./operations.css";

function ModePicker({ value, onChange, marker }) {
  return <select value={value} onChange={event => onChange(event.target.value)} data-testid={marker}>
    {Object.entries(MODE_LABELS).map(([mode, label]) => <option key={mode} value={mode}>{label}</option>)}
  </select>;
}

function CatalogPicker({ kind, session, select }) {
  const nodes = kind === "node";
  const [text, setText] = useState("");
  const [query, setQuery] = useState(null);
  const [data, setData] = useState(null);
  const [page, setPage] = useState(1);
  useEffect(() => {
    if (query === null) return;
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, session.scopeSignal].filter(Boolean));
    const read = nodes ? loadOrganizationNodes({ query, page, pageSize: 20 }, signal) :
      operationPolicyDevices(query, page, signal);
    read.then(result => {
      if (signal.aborted) return;
      setData({ signal, page, query, items: result.items.filter(item => !nodes || item.selectable && item.policy_bindable),
        hasMore: nodes ? page * 20 < result.total : result.has_more });
    }, error => {
      if (signal.aborted) return;
      setData({ signal, page, query, error: operationErrorText(error) });
      if (error.status === 401) session.reportAccessFailure(401);
    });
    return () => controller.abort();
  }, [query, page, nodes, session.scopeSignal, session.reportAccessFailure]);
  const visible = data && !data.signal.aborted && data.query === query && data.page === page ? data : null;
  return <div className="operation-picker">
    <div className="operation-controls"><label>{nodes ? "查找有权组织节点" : "查找有权设备"}
      <input data-testid={`operation-policy-${kind}-search`} type="search" value={text}
        onChange={event => setText(event.target.value)} onKeyDown={event => {
          if (event.key === "Enter") {
            event.preventDefault();
            setQuery(text.trim());
            setPage(1);
          }
        }}/>
    </label>
    <button type="button" data-testid={`operation-policy-${kind}-search-submit`} className="operation-secondary" onClick={() => {
      setQuery(text.trim());
      setPage(1);
    }}>查找</button></div>
    {visible?.error ? <p role="alert">{visible.error}</p> :
      visible && <ul className="operation-picker-results">
        {!visible.items.length && <li>当前范围没有可选结果。</li>}
        {visible.items.map(item => <li key={item.id}>
          <button type="button" className="operation-link" onClick={() => select(item)}>
            {nodes ? (item.path.map(part => part.value).join(" / ") || item.name) : (item.name || item.id)}
          </button>
        </li>)}
      </ul>}
    {visible && (page > 1 || visible.hasMore) && <div className="operation-controls">
      <button type="button" className="operation-secondary" disabled={page === 1} onClick={() => setPage(n => n - 1)}>上一页</button>
      <button type="button" className="operation-secondary" disabled={!visible.hasMore} onClick={() => setPage(n => n + 1)}>下一页</button>
    </div>}
  </div>;
}

function PolicyImpact({ changes, assessment }) {
  return changes.length ? <ul className="operation-impact">
    {changes.map(({ kind, oldMode, newMode, conditionChange, setChange, pendingMayChange }) => <li key={kind}>
      <strong>{KIND_LABELS[kind]}</strong>：{MODE_LABELS[oldMode]} → {MODE_LABELS[newMode]}
      {conditionChange && " · 条件规则变化"}{setChange && " · 保护集变化"}
      {assessment?.counts_visible && ` · 当前范围内预计影响 ${assessment.by_kind?.[kind] ?? 0} 张待执行工单`}
      {!assessment?.counts_visible && pendingMayChange && " · 涉及该类型待执行范围，逐单重验"}
    </li>)}
  </ul> : <p>规则级别未变化。</p>;
}

function PolicySimulator({ session, mayReadDevices, mayReadNodes }) {
  const [verb, setVerb] = useState("reboot.batch");
  const [mode, setMode] = useState("synthetic");
  const [count, setCount] = useState("5");
  const [nodeRule, setNodeRule] = useState({ mode: "dual_review", threshold: 5, descendant_count: 0, include_descendants: true });
  const [selected, setSelected] = useState([]);
  const [projection, setProjection] = useState(null);
  const [working, setWorking] = useState(false);
  const active = useRef(null);
  const real = mode === "real" && mayReadDevices && mayReadNodes;
  useEffect(() => () => active.current?.abort(), []);
  useEffect(() => {
    setProjection(null);
    setWorking(false);
  }, [session.operationSignal]);

  async function simulate(event) {
    event.preventDefault();
    if (active.current && !active.current.signal.aborted) active.current.abort();
    const controller = active.current = new AbortController();
    const signal = AbortSignal.any([controller.signal, session.scopeSignal, session.operationSignal].filter(Boolean));
    const selection = real ? { device_ids: selected.map(item => item.id) } :
      { synthetic_count: Number(count), ...(mode === "synthetic-node" ? { synthetic_node: nodeRule } : {}) };
    setWorking(true);
    setProjection(null);
    try {
      const result = await simulateOperationPolicy({ verb, ...selection }, signal);
      if (!signal.aborted) setProjection({ signal, result, real });
    } catch (error) {
      if (!signal.aborted) setProjection({ signal, error: operationErrorText(error) });
      if (!signal.aborted && error.status === 401) session.reportAccessFailure(401);
    } finally {
      if (active.current === controller) {
        active.current = null;
        setWorking(false);
      }
    }
  }

  const shown = projection && !projection.signal.aborted ? projection : null;
  function reset() {
    active.current?.abort();
    setProjection(null);
  }

  return <section className="operation-panel">
    <h2>模拟已发布策略</h2>
    <form className="operation-stack" onSubmit={simulate}>
      <div className="operation-controls">
        <label>动作<select value={verb} onChange={event => { reset(); setVerb(event.target.value); }}>
          {Object.entries(VERB_LABELS).map(([key, label]) => <option value={key} key={key}>{label}</option>)}
        </select></label>
        <label>模拟对象<select value={mode} data-testid="operation-policy-simulation-mode" onChange={event => { reset(); setMode(event.target.value); }}>
          <option value="synthetic">匿名合成设备</option><option value="synthetic-node">匿名合成节点</option>
          {mayReadDevices && mayReadNodes && <option value="real">真实目标</option>}
        </select></label>
        {!real && <label>{mode === "synthetic-node" ? "匿名节点设备数" : "合成设备数"}
          <input type="number" min="1" max="4096" required data-testid="operation-policy-synthetic-count"
            value={count} onChange={event => { reset(); setCount(event.target.value); }}/>
        </label>}
        <button type="submit" data-testid="operation-policy-simulate" className="operation-secondary"
          disabled={working || (real && selected.length === 0)}>模拟</button>
      </div>
      {mode === "synthetic-node" && <div className="operation-controls">
        <label>假设节点级别<ModePicker value={nodeRule.mode} onChange={value => { reset(); setNodeRule(old => ({ ...old, mode: value })); }}/></label>
        <label>假设节点阈值<input type="number" min="1" max="4096" required value={nodeRule.threshold}
          onChange={event => { reset(); setNodeRule(old => ({ ...old, threshold: Number(event.target.value) })); }}/></label>
        <label>子节点设备数<input type="number" min="0" max={Number(count)} required value={nodeRule.descendant_count}
          onChange={event => { reset(); setNodeRule(old => ({ ...old, descendant_count: Number(event.target.value) })); }}/></label>
        <label><input type="checkbox" checked={nodeRule.include_descendants} onChange={event => {
          reset(); setNodeRule(old => ({ ...old, include_descendants: event.target.checked }));
        }}/>含子节点</label>
      </div>}
      {!real && <p className="operation-muted">匿名模拟只使用全局规则与手动输入的假设条件，不查询已登记组织或设备。</p>}
      {real && <>
        <CatalogPicker kind="device" session={session} select={item => {
          reset();
          setSelected(old => old.some(entry => entry.id === item.id) ? old : [...old, item]);
        }}/>
        <ul>{selected.map(item => <li key={item.id}>{item.name || item.id}
          <button type="button" className="operation-link" onClick={() => {
            reset();
            setSelected(old => old.filter(entry => entry.id !== item.id));
          }}>移除</button></li>)}</ul>
      </>}
    </form>
    {shown?.error && <p role="alert">{shown.error}</p>}
    {shown?.result && <div data-testid="operation-policy-simulation-result" className="operation-note">
      <strong>{MODE_LABELS[shown.result.effective_mode]}</strong>
      <span> · {shown.result.target_count} 台 · 策略 {MODE_LABELS[shown.result.policy_mode]} · 领域下限 {MODE_LABELS[shown.result.domain_minimum]}</span>
      {shown.real && shown.result.matches?.length > 0 && <ul>
        {shown.result.matches.map(({ RuleID, DeviceIDs }, index) => <li key={RuleID ?? index}>{DeviceIDs?.join("、")}</li>)}
      </ul>}
    </div>}
  </section>;
}

function PolicyHistory({ history, before, onLoadMore, onRead, onRestore }) {
  const { items, selected, error } = history ?? {};
  return <section className="operation-panel">
    <h2>历史版本和审计</h2>
    {error && <p role="alert">{error}</p>}
    <ul className="operation-history">
      {items?.map(item => <li key={item.policy_version}>
        <button type="button" className="operation-link" onClick={() => onRead(item.policy_version)}>版本 {item.policy_version}</button>
        <time dateTime={item.published_at}>{item.published_at}</time>
      </li>)}
    </ul>
    {before && <button type="button" className="operation-secondary" onClick={onLoadMore}>更多记录</button>}
    {selected && <section className="operation-note">
      <h3>历史版本 {selected.policy_version}</h3>
      <ul>{(selected.defaults ?? []).map(entry => <li key={entry.kind}>
        {KIND_LABELS[entry.kind]} · {entry.enabled ? MODE_LABELS[entry.mode] : "停用规则"}
      </li>)}</ul>
      {(selected.rules ?? []).length > 0 && <ul>{selected.rules.map(rule => <li key={rule.id}>
        {KIND_LABELS[rule.kind]} · {MODE_LABELS[rule.mode]} · {SCOPE_LABELS[rule.scope]} · {rule.threshold} 台
        {(selected.restricted_rules ?? []).includes(rule.id) && " · 受限组织"}
      </li>)}</ul>}
      {(selected.protection_sets ?? []).length > 0 && <ul>{selected.protection_sets.map(set =>
        <li key={set.id}>{(selected.restricted_protection_sets ?? []).includes(set.id) ? "受限保护集" : set.name}</li>)}</ul>}
      <button type="button" className="operation-secondary" onClick={() => onRestore(selected)}>以此版本创建发布草稿</button>
    </section>}
  </section>;
}

function PolicyWorkspace({ session }) {
  const [current, setCurrent] = useState(null);
  const [draft, setDraft] = useState(null);
  const [kind, setKind] = useState("reboot");
  const [reason, setReason] = useState("");
  const [review, setReview] = useState(null);
  const [notice, setNotice] = useState("");
  const [working, setWorking] = useState(false);
  const [reload, setReload] = useState(0);
  const [history, setHistory] = useState(null);
  const [picker, setPicker] = useState(null);
  const [nodeLabels, setNodeLabels] = useState({});
  const [deviceLabels, setDeviceLabels] = useState({});
  const authority = useRef(session);
  const draftRef = useRef(null);
  const edit = useRef(null);
  const mutation = useRef(null);
  const assessmentRead = useRef(null);
  const retryKey = useRef(null);
  const historyRead = useRef(null);
  const policyRead = useRef(null);
  authority.current = session;
  draftRef.current = draft;
  const mayReadDevices = hasAction(session.identity, "device.read");
  const mayReadNodes = hasAction(session.identity, "device.organization.read");

  function requestSignal(controller) {
    return AbortSignal.any([controller.signal, authority.current.scopeSignal, authority.current.operationSignal].filter(Boolean));
  }

  function clearReview() {
    assessmentRead.current?.abort();
    setReview(null);
    retryKey.current = null;
  }

  function update(fn) {
    clearReview();
    setDraft(old => fn(old));
  }

  useEffect(() => {
    const controller = policyRead.current = new AbortController();
    const signal = requestSignal(controller);
    readOperationPolicy(undefined, signal).then(result => {
      if (signal.aborted) return;
      if (result.authz_version !== authority.current.identity?.authz_version) {
        authority.current.refresh();
        return;
      }
      setCurrent(result);
      if (!draftRef.current) setDraft(makePolicyDraft(result));
      else if (draftRef.current.policy_version !== result.policy_version) {
        clearReview();
        setNotice(old => old || "策略已有新版本。请对比当前版本并重新载入后发布。");
      }
    }, error => {
      if (signal.aborted) return;
      setCurrent(null);
      setDraft(null);
      setHistory(null);
      setNotice(operationErrorText(error));
      if (error.status === 401 || error.status === 403) authority.current.reportAccessFailure(error.status);
    });
    operationPolicyAudit(undefined, signal).then(result => {
      if (!signal.aborted) setHistory({ items: result.items ?? [] });
    }, error => {
      if (!signal.aborted) setHistory({ error: operationErrorText(error) });
    });
    return () => controller.abort();
  }, [session.operationSignal, session.scopeSignal, reload]);

  useEffect(() => () => {
    edit.current?.abort();
    mutation.current?.abort();
    assessmentRead.current?.abort();
    historyRead.current?.abort();
    policyRead.current?.abort();
  }, []);

  const stale = current && draft && current.policy_version !== draft.policy_version;
  const canWrite = !session.operationPending && session.operationsReady && !session.identity.emergency_read_only && !session.operationSignal?.aborted;
  const hiddenNodes = new Set(draft?.restricted_rules ?? []);
  const hiddenSets = new Set(draft?.restricted_protection_sets ?? []);
  const reasonText = operationReason(reason);

  function updateRule(id, patch) {
    update(old => ({ ...old, rules: old.rules.map(rule => rule.id === id ? { ...rule, ...patch } : rule) }));
  }

  function updateSet(id, transform) {
    update(old => ({ ...old, protection_sets: old.protection_sets.map(set => set.id === id ? transform(set) : set) }));
  }

  async function attachMember(setId, device) {
    edit.current?.abort();
    const controller = edit.current = new AbortController();
    const signal = requestSignal(controller);
    try {
      const member = await operationPolicyDevice(device.id, signal);
      if (signal.aborted) return;
      setDeviceLabels(old => ({ ...old, [device.id]: device.name }));
      updateSet(setId, set => ({ ...set, members: [...set.members.filter(saved => saved.device_id !== member.device_id), member] }));
      setPicker(null);
    } catch (error) {
      if (!signal.aborted) setNotice(operationErrorText(error));
      if (!signal.aborted && error.status === 401) session.reportAccessFailure(401);
    }
  }

  const candidate = current && draft && { expected_policy_version: current.policy_version, expected_authz_version: current.authz_version,
    ...policyFields(draft) };
  const currentReview = review && !review.signal.aborted && review.candidate === JSON.stringify(candidate) ? review : null;

  async function assess() {
    if (!canWrite || stale || !candidate || !reasonText || assessmentRead.current) return;
    const controller = assessmentRead.current = new AbortController();
    const signal = requestSignal(controller);
    setNotice("");
    setWorking(true);
    try {
      const result = await simulateOperationPolicy({ candidate }, signal);
      if (!signal.aborted) setReview({ signal, candidate: JSON.stringify(candidate), result });
    } catch (error) {
      if (signal.aborted) return;
      setNotice(operationErrorText(error, "暂时无法核对发布影响。"));
      if (error.status === 409) setReload(n => n + 1);
      if (error.status === 401 || error.status === 403) session.reportAccessFailure(error.status);
    } finally {
      if (assessmentRead.current === controller) {
        assessmentRead.current = null;
        setWorking(false);
      }
    }
  }

  async function publish() {
    if (!canWrite || stale || !candidate || !currentReview || !reasonText || mutation.current) return;
    const body = { ...candidate, reason: reasonText };
    const fingerprint = JSON.stringify(body);
    if (retryKey.current?.fingerprint !== fingerprint) retryKey.current = { fingerprint, key: crypto.randomUUID() };
    const controller = mutation.current = new AbortController();
    const signal = requestSignal(controller);
    setWorking(true);
    setNotice("");
    try {
      const result = await publishOperationPolicy(body, signal, retryKey.current.key);
      if (signal.aborted) return;
      setNotice(`已发布策略版本 ${result.policy_version}。`);
      setDraft(null);
      draftRef.current = null;
      setReason("");
      clearReview();
      setReload(n => n + 1);
    } catch (error) {
      if (signal.aborted) return;
      setNotice(operationErrorText(error, "发布暂未取得回执，请重试。"));
      if (error.status === 409) {
        clearReview();
        setReload(n => n + 1);
      }
      if (error.status === 401 || error.status === 403) session.reportAccessFailure(error.status);
    } finally {
      if (mutation.current === controller) {
        mutation.current = null;
        setWorking(false);
      }
    }
  }

  async function fetchHistory(version, cursor) {
    historyRead.current?.abort();
    const controller = historyRead.current = new AbortController();
    const signal = requestSignal(controller);
    try {
      if (version) {
        const selected = await readOperationPolicy(version, signal);
        if (!signal.aborted && selected.authz_version === authority.current.identity?.authz_version) {
          setHistory(old => ({ ...old, selected, error: "" }));
        }
      } else {
        const result = await operationPolicyAudit(cursor, signal);
        if (!signal.aborted) setHistory(old => ({ ...old, items: [...(old.items ?? []), ...(result.items ?? [])],
          exhausted: (result.items ?? []).length < 100, error: "" }));
      }
    } catch (error) {
      if (signal.aborted) return;
      setHistory(old => ({ ...old, error: operationErrorText(error) }));
      if (error.status === 401) session.reportAccessFailure(401);
    }
  }

  function restore(selected) {
    if (!current) return;
    setDraft(restorePolicyDraft(current, selected));
    clearReview();
    setReason("");
    const partial = [...(current.restricted_rules ?? []), ...(current.restricted_protection_sets ?? []),
      ...(selected.restricted_rules ?? []), ...(selected.restricted_protection_sets ?? [])].length;
    setNotice(partial ? "已载入可见历史字段，受限选择器按当前策略保留。" : "已载入历史草稿。发布时将创建新版本。");
  }

  if (session.operationPending) return <section className="operation-page" data-testid="operation-review-policy">
    <header className="operation-page-heading"><h1>操作复核策略</h1></header>
    <p role="status">正在核验最新策略…</p>
  </section>;
  const changes = current && draft ? policyChanges(current, draft) : [];
  const auditBefore = !history?.exhausted && history?.items?.length >= 100 ? history.items.at(-1).policy_version : "";

  return <section className="operation-page" data-testid="operation-review-policy">
    <header className="operation-page-heading"><h1>操作复核策略</h1>{current && <span>当前版本 {current.policy_version}</span>}</header>
    {session.identity.emergency_read_only && <p role="status" className="operation-note">紧急只读已启用，策略发布暂停。</p>}
    {!session.operationsReady && !session.identity.emergency_read_only &&
      <p role="status" className="operation-note">实时连接正在恢复，策略发布暂停。</p>}
    {notice && <p role="status" className="operation-note">{notice}</p>}
    {!current || !draft ? <button className="operation-secondary" type="button" onClick={() => setReload(n => n + 1)}>重新读取策略</button> :
      <>
        {stale && <section className="operation-note">
          <h2>与当前版本对比</h2><PolicyImpact changes={changes}/>
          <button type="button" className="operation-secondary" onClick={() => {
            setDraft(makePolicyDraft(current));
            setNotice("");
            setReason("");
            clearReview();
          }}>重新载入当前版本</button>
        </section>}
        <section className="operation-panel">
          <h2>默认规则</h2>
          <div className="operation-defaults">
            {draft.defaults.map(entry => <div key={entry.kind} data-testid={`operation-policy-default-${entry.kind}`}>
              <button type="button" className="operation-link" aria-pressed={kind === entry.kind} onClick={() => { setKind(entry.kind); setPicker(null); }}>
                {KIND_LABELS[entry.kind]}
              </button>
              <label><input type="checkbox" data-testid={`operation-policy-enabled-${entry.kind}`} checked={entry.enabled}
                onChange={event => update(old => ({ ...old, defaults: old.defaults.map(item => item.kind === entry.kind ? { ...item, enabled: event.target.checked } : item) }))}/>启用规则</label>
              <label>默认级别<ModePicker value={entry.mode} marker={`operation-policy-mode-${entry.kind}`}
                onChange={mode => update(old => ({ ...old, defaults: old.defaults.map(item => item.kind === entry.kind ? { ...item, mode } : item) }))}/></label>
            </div>)}
          </div>
        </section>
        <section className="operation-panel">
          <h2>{KIND_LABELS[kind]}条件规则</h2>
          {draft.rules.filter(rule => rule.kind === kind).map(rule => {
            const restricted = hiddenNodes.has(rule.id) || hiddenSets.has(rule.protection_set_id);
            return <div className="operation-rule" key={rule.id}>
              <div className="operation-controls">
                <label>级别<ModePicker value={rule.mode} onChange={mode => updateRule(rule.id, { mode })}/></label>
                <label>阈值（台）<input type="number" min="1" max="4096" value={rule.threshold || ""}
                  onChange={event => updateRule(rule.id, { threshold: Number(event.target.value) })}/></label>
                <label>作用域<select disabled={restricted} value={rule.scope}
                  onChange={event => updateRule(rule.id, { scope: event.target.value, node_id: "", protection_set_id: "", include_descendants: false })}>
                  {Object.entries(SCOPE_LABELS).filter(([value]) => value === rule.scope || value === "global" ||
                    value === "device_node" && mayReadNodes || value === "specific_protected_devices" && draft.protection_sets.some(set => !hiddenSets.has(set.id)))
                    .map(([value, label]) => <option key={value} value={value}>{label}</option>)}
                </select></label>
                {!restricted && <button type="button" className="operation-secondary" onClick={() =>
                  update(old => ({ ...old, rules: old.rules.filter(entry => entry.id !== rule.id) }))}>删除条件</button>}
              </div>
              {rule.scope === "device_node" && (restricted ?
                <p className="operation-muted" data-testid="operation-policy-restricted-node">受限组织节点</p> : mayReadNodes && <>
                  <div className="operation-controls">
                    <button type="button" className="operation-secondary" onClick={() => setPicker(picker === rule.id ? null : rule.id)}>
                      {rule.node_id ? `组织：${nodeLabels[rule.node_id] || rule.node_id}` : "选择组织节点"}
                    </button>
                    <label><input type="checkbox" checked={rule.include_descendants}
                      onChange={event => updateRule(rule.id, { include_descendants: event.target.checked })}/>含子节点</label>
                  </div>
                  {picker === rule.id && <CatalogPicker kind="node" session={session} select={node => {
                    setNodeLabels(old => ({ ...old, [node.id]: node.path.map(part => part.value).join(" / ") || node.name }));
                    updateRule(rule.id, { node_id: node.id });
                    setPicker(null);
                  }}/>}
                </>)}
              {rule.scope === "specific_protected_devices" && <label>保护集<select disabled={restricted} value={hiddenSets.has(rule.protection_set_id) ? "restricted" : (rule.protection_set_id || "")}
                onChange={event => updateRule(rule.id, { protection_set_id: event.target.value })}>
                <option value="" disabled>选择保护集</option>
                {draft.protection_sets.filter(set => !hiddenSets.has(set.id) || set.id === rule.protection_set_id)
                  .map(set => <option key={set.id} value={hiddenSets.has(set.id) ? "restricted" : set.id}>
                    {hiddenSets.has(set.id) ? "受限保护集" : set.name}
                  </option>)}
              </select></label>}
            </div>;
          })}
          <button type="button" className="operation-secondary" onClick={() => update(old => ({
            ...old, rules: [...old.rules, { id: crypto.randomUUID(), kind, mode: "dual_review", threshold: 5, scope: "global", include_descendants: false }],
          }))}>添加条件</button>
        </section>
        <section className="operation-panel">
          <h2>保护集</h2>
          {draft.protection_sets.map(set => <div key={set.id} className="operation-rule">
            {hiddenSets.has(set.id) ? <p data-testid="operation-policy-restricted-set" className="operation-muted">受限保护集，部分或全部成员不可见</p> :
              <div className="operation-controls">
                <label>保护集名称<input value={set.name} onChange={event => updateSet(set.id, old => ({ ...old, name: event.target.value }))}/></label>
                {mayReadDevices && !draft.rules.some(rule => rule.protection_set_id === set.id) &&
                  <button className="operation-secondary" type="button" onClick={() => update(old => ({
                    ...old, protection_sets: old.protection_sets.filter(item => item.id !== set.id),
                  }))}>删除保护集</button>}
              </div>}
            {mayReadDevices && <>
              {set.members.length > 0 && <ul>{set.members.map(member => <li key={member.device_id}>
                {deviceLabels[member.device_id] || member.device_id}
                <button type="button" className="operation-link" onClick={() =>
                  updateSet(set.id, old => ({ ...old, members: old.members.filter(item => item.device_id !== member.device_id) }))}>移除</button>
              </li>)}</ul>}
              <button type="button" className="operation-secondary" onClick={() => setPicker(picker === set.id ? null : set.id)}>选择保护设备</button>
              {picker === set.id && <CatalogPicker kind="device" session={session} select={device => attachMember(set.id, device)}/>}
            </>}
          </div>)}
          {mayReadDevices && <button type="button" className="operation-secondary" onClick={() => update(old => ({
            ...old, protection_sets: [...old.protection_sets, { id: crypto.randomUUID(), name: "", members: [] }],
          }))}>添加保护集</button>}
        </section>
        <section className="operation-panel">
          <h2>发布策略</h2>
          <label>发布理由（必填）<textarea data-testid="operation-policy-reason" rows={2}
            value={reason} onChange={event => { clearReview(); setReason(event.target.value); }}/></label>
          {!currentReview ? <button className="operation-secondary" type="button" data-testid="operation-policy-review"
            disabled={!canWrite || stale || working || !reasonText} onClick={assess}>核对发布影响</button> :
            <div className="operation-note" data-testid="operation-policy-impact">
              <h3>级别变化与待执行范围</h3>
              <PolicyImpact changes={changes} assessment={currentReview.result}/>
              <p>{currentReview.result.counts_visible ? "影响数仅含当前有权查看的工单。" : "当前角色不显示待执行工单数量。"}工单是否失效以服务端逐单重验为准。</p>
              <button className="operation-primary" type="button" data-testid="operation-policy-publish" disabled={!canWrite || stale || working}
                onClick={publish}>发布新版本</button>
            </div>}
        </section>
      </>}
    <PolicySimulator session={session} mayReadDevices={mayReadDevices} mayReadNodes={mayReadNodes}/>
    <PolicyHistory history={history} before={auditBefore} onLoadMore={() => fetchHistory(undefined, auditBefore)}
      onRead={version => fetchHistory(version)} onRestore={restore}/>
  </section>;
}

export function OperationPolicyPage() {
  const session = useConsoleSession();
  if (!hasAction(session.identity, "operation.review_policy.manage")) return null;
  return <PolicyWorkspace key={session.identity.authz_version} session={session}/>;
}
