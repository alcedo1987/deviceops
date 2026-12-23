import React, { useEffect, useId, useRef, useState } from "react";
import { DataTable } from "../../shared/DataTable.jsx";
import { Overlay } from "../../shared/OverlayHost.jsx";
import { formatObservationTime } from "./observability.mjs";
import { moleAliases, moleScopeSignal, putMoleProfile, readMoleProcesses, readMoleProfile } from "./mole-client.mjs";
import { useDeviceReading } from "./use-device-reading.mjs";
import { useMoleFreshness } from "./use-mole-freshness.mjs";

const dispositions = {
  available: "可用", unsupported: "设备不支持", permission_denied: "设备采集权限不足",
  temporarily_unavailable: "暂不可采集", stale: "已过期", unknown: "未采集",
};
const grades = { healthy: "正常", watch: "需关注", degraded: "异常", insufficient_data: "数据不足", stale: "已过期" };
const freshness = { fresh: "最新", partial: "部分覆盖", stale: "已过期", unknown: "未知" };
const reasonLabels = {
  cpu_pressure: "CPU 压力", memory_pressure: "内存压力", disk_pressure: "磁盘压力",
  peripheral_degraded: "必需外设状态降级", peripheral_failed: "必需外设故障",
  coverage_partial: "覆盖不完整", coverage_low: "覆盖不足", sample_stale: "存在过期采样",
};
const power = { external: "外接电源", battery: "电池供电", unknown: "来源未知" };
const batteryHealth = { normal: "正常", degraded: "降级", unknown: "未知" };
const peripherals = { printer: "打印机", scanner: "扫码器", card_reader: "读卡器" };
const checks = { pass: "通过", degraded: "降级", fail: "失败", not_applicable: "不适用", unknown: "未知" };
const lock = { locked: "已锁定", unlocked: "已解锁", unknown: "未知" };
const assist = { active: "已验证接入", inactive: "无活动会话", unknown: "未知" };
const processStates = { running: "运行中", not_running: "未运行", unknown: "状态未知" };
const profileModes = { off: "关闭", counts_only: "仅托管计数", aliases: "批准应用别名" };
const formatPercent = new Intl.NumberFormat("zh-CN", { maximumFractionDigits: 2 }).format;

function MoleTime({ value }) {
  return value && <time dateTime={value}>{formatObservationTime(value)}</time>;
}

function GroupState({ group }) {
  return <span className="dd-mole-group-state">{dispositions[group.availability]}
    {group.sampled_at && <> · <MoleTime value={group.sampled_at}/></>}
  </span>;
}

export function MoleReadNotice({ read, label, retry = read.retry }) {
  if (read.loading) return <p className="dd-muted" role="status">正在读取{label}…</p>;
  if (!read.error) return null;
  const { status } = read.error;
  if (status === 403 || status === 404) return <p className="dd-muted" role="status">{read.error.message}</p>;
  return <p className="dd-read-error" role="alert"><span>{label}暂不可读取。</span>
    <button type="button" onClick={retry}>重试</button>
  </p>;
}

export function MoleExpiredNotice({ label, retry }) {
  return <p className="dd-read-error" role="status"><span>{label}已过期。</span>
    <button type="button" onClick={retry}>刷新{label}</button>
  </p>;
}

export function MoleHealthNote({ health }) {
  return <div className="dd-mole-health-note">
    <span>{grades[health.health_grade]} · {freshness[health.freshness]} · 覆盖率 {health.coverage_percent}%</span>
    {health.observed_at && <span>采样 <MoleTime value={health.observed_at}/></span>}
    {health.reason_codes.length > 0 && <ul aria-label="评分原因">
      {health.reason_codes.map(code => <li key={code}>{reasonLabels[code]}</li>)}
    </ul>}
  </div>;
}

export function MoleResource({ group, field }) {
  const value = group.values[field];
  return <div className="dd-mole-observation">
    <span>可信观测</span>
    {value == null ? <GroupState group={group.availability === "available" ? { ...group, availability: "unknown" } : group}/> :
      <strong>{formatPercent(value / 100)}%</strong>}
    {value != null && <MoleTime value={group.sampled_at}/>}
  </div>;
}

export function MolePower({ groups }) {
  const { power: current, peripherals: hardware } = groups;
  const { power_source, battery_bucket, battery_health } = current.values;
  const rows = hardware.values.checks ?? [];
  return <dl className="dd-mole-details">
    <div><dt>电源</dt><dd><GroupState group={current}/>
      {power_source != null && <span>{power[power_source]}</span>}
      {battery_bucket != null && <span>电量 {battery_bucket === "not_applicable" ? "不适用" :
        battery_bucket === "unknown" ? "未知" : battery_bucket.replace("-", "–") + "%"}</span>}
      {battery_health != null && <span>电池健康 {batteryHealth[battery_health]}</span>}
    </dd></div>
    <div><dt>外设自检</dt><dd><GroupState group={hardware}/>
      {rows.length > 0 && <ul aria-label="已批准外设">
        {rows.map(row => <li key={row.class_code}>{peripherals[row.class_code]} · {checks[row.result]}
          {row.count != null && <> · {row.count} 台</>}</li>)}
      </ul>}
    </dd></div>
  </dl>;
}

export function MoleDesktop({ group }) {
  return <dl className="dd-mole-details">
    <div><dt>状态观测</dt><dd><GroupState group={group}/></dd></div>
    {group.availability === "available" && <>
      <div><dt>锁屏</dt><dd>{group.values.lock_state ? lock[group.values.lock_state] : "未采集"}</dd></div>
      <div><dt>远程协助</dt><dd>{group.values.assist_state ? assist[group.values.assist_state] : "未采集"}</dd></div>
    </>}
  </dl>;
}

const bucket = (value, unit) => value == null ? "未采集" : value.replace("-", "–") + " " + unit;
const processColumns = [
  { key: "alias", header: "批准应用", renderCell: row => row.alias },
  { key: "state", header: "状态", renderCell: row => processStates[row.state] },
  { key: "cpu", header: "CPU 档位", renderCell: row => bucket(row.cpu, "%") },
  { key: "rss", header: "内存档位", renderCell: row => bucket(row.rss, "MiB") },
];

function ProcessProfileForm({ profile, device, session, onClose, onConflict, onMutation, onExpired }) {
  const [mode, setMode] = useState(profile.mode);
  const [aliasIds, setAliasIds] = useState(profile.alias_ids);
  const [confirmed, setConfirmed] = useState(false);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const pending = useRef(null);
  useEffect(() => () => pending.current?.abort(), []);
  const aliases = mode === "aliases" ? aliasIds : [];
  const changed = mode !== profile.mode || aliases.length !== profile.alias_ids.length ||
    aliases.some(id => !profile.alias_ids.includes(id));
  const ready = changed && confirmed && (mode !== "aliases" || aliases.length > 0);

  async function save(event) {
    event.preventDefault();
    if (!ready || pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    const signal = moleScopeSignal(controller.signal, session);
    setSaving(true);
    setError("");
    onMutation(true);
    try {
      await putMoleProfile(device.id, profile.revision, mode, aliases, signal);
      if (!signal.aborted) onClose(true);
    } catch (failure) {
      if (signal.aborted) return;
      if (failure.status === 401) onExpired();
      else if (failure.status === 409) onConflict();
      else {
        setError([400, 403, 404].includes(failure.status) ? failure.message : "档案更新结果无法核对，请重新读取。");
        setConfirmed(false);
      }
    } finally {
      if (!signal.aborted) {
        pending.current = null;
        setSaving(false);
        onMutation(false);
      }
    }
  }

  return <form className="dd-mole-profile-form" onSubmit={save}>
    <fieldset disabled={saving}>
      <legend>本设备采集范围</legend>
      <label>采集模式<select value={mode} onChange={event => { setMode(event.target.value); setConfirmed(false); }}>
        {Object.entries(profileModes).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
      </select></label>
      {mode === "aliases" && <fieldset>
        <legend>部署批准的应用</legend>
        {Object.entries(moleAliases).map(([key, label]) => {
          const id = Number(key);
          return <label className="dd-mole-checkbox" key={id}>
            <input type="checkbox" checked={aliasIds.includes(id)} onChange={event => {
              setAliasIds(event.target.checked ? [...aliasIds, id] : aliasIds.filter(alias => alias !== id));
              setConfirmed(false);
            }}/>{label}
          </label>;
        })}
      </fieldset>}
      <p className="dd-muted">授权后每 60 秒采集一次，最长留存 24 小时。仅托管计数或批准应用的别名、状态和资源档位可用。</p>
      <p className="dd-muted">关闭或更换档案会清除旧的进程快照。</p>
      <label className="dd-mole-checkbox"><input type="checkbox" checked={confirmed} disabled={!changed}
        onChange={event => setConfirmed(event.target.checked)}/>我确认更新此设备的进程采集档案</label>
    </fieldset>
    {error && <p className="dd-read-error" role="alert">{error}</p>}
    <div className="dd-actions">
      <button type="button" disabled={saving} onClick={() => onClose(false)}>取消</button>
      <button type="submit" className="dd-primary" disabled={!ready || saving}>{saving ? "正在保存…" : "保存采集档案"}</button>
    </div>
  </form>;
}

export function MoleProcesses({ device, session, revision, access, reportAccessFailure }) {
  const titleId = useId();
  const [editing, setEditing] = useState(false);
  const [changing, setChanging] = useState(false);
  const [message, setMessage] = useState("");
  const [conflict, setConflict] = useState(false);
  const [generation, setGeneration] = useState(0);
  const expired = () => reportAccessFailure?.(401);
  const onFailure = failure => { if (failure.status === 401) expired(); };
  const reads = access.readProcesses && !changing ? `${device.id}:${revision}:${generation}` : null;
  const profileKey = editing && access.manageProcesses ? `${device.id}:${revision}` : null;
  const list = useDeviceReading(reads, signal => readMoleProcesses(device.id, moleScopeSignal(signal, session)), onFailure);
  const config = useDeviceReading(profileKey, signal => readMoleProfile(device.id, moleScopeSignal(signal, session)), onFailure);
  const listExpired = useMoleFreshness(list.data);
  const snapshot = listExpired ? null : list.data;

  function close(saved) {
    setEditing(false);
    if (saved) setMessage("进程采集档案已更新。");
    setConflict(false);
  }

  return <section className="dd-panel dd-running-processes dd-mole-processes" aria-labelledby={titleId}>
    <header><h2 id={titleId}>运行中进程与关键服务</h2>
      {access.manageProcesses && <button type="button" onClick={() => {
        setMessage(""); config.retry(); setEditing(true);
      }}>管理进程采集</button>}
    </header>
    {message && <p className="dd-muted" role="status">{message}</p>}
    {access.readProcesses ? <MoleReadNotice read={list} label="进程快照"/> :
      <p className="dd-muted">当前会话无进程明细读取权限。</p>}
    {listExpired && <MoleExpiredNotice label="进程快照" retry={list.retry}/>}
    {changing && <p className="dd-muted" role="status">正在更新采集档案…</p>}
    {snapshot && <div className="dd-mole-process-snapshot">
      <GroupState group={snapshot}/>
      {snapshot.managed_count != null && <p>托管进程 {snapshot.managed_count} 个</p>}
      {snapshot.rows.length > 0 && <DataTable name="批准应用进程" columns={processColumns}
        rows={snapshot.rows} idKey="app_alias_id"/>}
    </div>}
    {editing && access.manageProcesses && <Overlay open preventOutside title="进程采集档案" subtitle={device.name || device.id}
      className="dd-mole-profile" onClose={() => { if (!changing) close(false); }}>
      {conflict && <p className="dd-read-error" role="alert">档案已变化，请根据最新配置重新确认。</p>}
      <MoleReadNotice read={config} label="进程采集档案"/>
      {config.data && <ProcessProfileForm key={config.data.revision} profile={config.data} {...{ device, session }}
        onClose={close} onExpired={expired} onConflict={() => { setConflict(true); config.retry(); }}
        onMutation={active => {
          setChanging(active);
          if (!active) setGeneration(value => value + 1);
        }}/>}
    </Overlay>}
  </section>;
}
