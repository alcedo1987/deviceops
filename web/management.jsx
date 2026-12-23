import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Table } from "@astryxdesign/core/Table";
import { TextInput } from "@astryxdesign/core/TextInput";
import { ConsoleDialog, ConsoleNotice } from "./console-layout.jsx";
import { attendInstall, confirmDesktop, createDraft, deviceLink, initiateDesktop,
  readManagement, readManagementLink, taskLink } from "./management-client.mjs";
import "./management.css";
import { administrationLink } from "./administration-client.mjs";
import { StatusBadge } from "./shared/StatusBadge.jsx";

const labels = {
  draft: "草稿", pending: "待处理", ready: "就绪", downloading: "下载中", downloaded: "已下载",
  installing: "安装中", installed: "已安装", succeeded: "成功", failed: "失败", cancelled: "已取消",
  download_failed: "下载失败", install_failed: "安装失败", retrying: "重试中", needs_attended: "需人工接管",
  online: "在线", offline: "离线",
};
const status = value => <Badge label={labels[value] || value || "未知"} variant={
  ["succeeded", "online"].includes(value) ? "success" : value === "needs_attended" ? "orange" : "neutral"}/>;
const date = value => value && !value.startsWith("0001-") && Number.isFinite(Date.parse(value))
  ? <time dateTime={value}>{new Date(value).toLocaleString("zh-CN", { hour12: false })}</time> : "—";
const num = value => Number.isFinite(value) ? value.toLocaleString("zh-CN") : "—";
const column = (key, header, renderCell) => ({ key, header, ...(renderCell && { renderCell }) });
const stateColumn = column("status", "状态", row => status(row.status));
const updatedColumn = column("updated_at", "更新时间", row => date(row.updated_at));
const countColumn = (key, header) => column(key, header, row => num(row[key]));
const batchLink = row => taskLink(row.task_id, row.batch_id);
const activeAttendance = row => ["dispatching", "attending", "delivery_unknown"].includes(row.attendance?.state);
const canAttend = row => row.status === "needs_attended" && !activeAttendance(row);

export function DataTable({ name, rows, columns, idKey }) {
  if (!rows?.length) return <ConsoleNotice state="empty">当前范围暂无{name}。</ConsoleNotice>;
  return <div className="management-table" role="region" aria-label={name} tabIndex={0}>
    <Table data={rows} columns={columns} idKey={idKey} density="compact" hasHover/>
  </div>;
}

export function Metrics({ values }) {
  return <dl className="management-metrics">{values.map(([label, value]) =>
    <div key={label}><dt>{label}</dt><dd>{value ?? "—"}</dd></div>)}</dl>;
}

function DraftForm({ files = [], unavailable, busy, submit }) {
  const [name, setName] = useState("");
  const [fileId, setFileId] = useState("");
  const [target, setTarget] = useState("ids");
  const file = files.find(candidate => candidate.file_id === fileId);
  const zip = file?.file_type === "windows_app" && /\.zip$/i.test(file.file_name);
  const hints = { ids: "多个设备 ID 用英文逗号分隔。", region: "填写一个区域名称。", label: "格式为 key=value，多个条件用英文逗号分隔。",
    tags: "多个标记用英文逗号分隔。", all: "按当前在线设备解析目标，服务端校验全部目标的权限。" };

  function submitDraft(event) {
    event.preventDefault();
    if (!file) return;
    const fields = new FormData(event.currentTarget);
    const value = name => String(fields.get(name) ?? "").trim();
    if (!value("name")) return;
    submit({
      name: value("name"), description: value("description"), file_id: file.file_id, file_type: file.file_type,
      target: { type: target, value: target === "all" ? "" : value("target_value") },
      batch_size: Number(value("batch_size")), batch_interval_minutes: Number(value("batch_interval_minutes")),
      install_args: zip ? "" : value("install_args"), install_success_codes: zip ? "" : value("install_success_codes"),
    });
  }

  return <section className="panel section management-draft" aria-labelledby="management-draft-title">
    <h2 id="management-draft-title">创建发布草稿</h2>
    {unavailable ? <ConsoleNotice state="error">文件目录暂不可用，刷新后可重试。</ConsoleNotice> :
      !files.length && <ConsoleNotice state="empty">当前范围暂无可选文件。</ConsoleNotice>}
    <form className="management-form" onSubmit={submitDraft}>
      <TextInput label="任务名称" htmlName="name" value={name} onChange={setName} isRequired width="100%"/>
      <label>发布文件<select value={fileId} onChange={e => setFileId(e.target.value)} required disabled={!files.length}>
        <option value="">请选择文件</option>
        {files.map(item => <option key={item.file_id} value={item.file_id}>{item.file_name} · {item.file_type}</option>)}</select>
        <small>{file ? num(file.file_size) + " 字节 · " + file.file_id : "从当前账号可见的文件中选择。"}</small>
      </label>
      <label>目标类型<select value={target} onChange={e => setTarget(e.target.value)}>
        {Object.entries({ ids: "设备 ID", region: "区域", label: "标签", tags: "标记", all: "全部在线设备" })
          .map(([id, label]) => <option key={id} value={id}>{label}</option>)}</select>
      </label>
      <label>目标值<input name="target_value" required={target !== "all"} disabled={target === "all"}/><small>{hints[target]}</small></label>
      <label>每批设备数<input name="batch_size" type="number" min="1" defaultValue="100" required/></label>
      <label>批次间隔（分钟）<input name="batch_interval_minutes" type="number" min="0" defaultValue="0" required/></label>
      <label className="management-wide">任务描述（选填）<textarea name="description" rows="2"/></label>
      <details className="management-wide"><summary>安装参数（选填）</summary>
        <p>{zip ? "Windows ZIP 包仅支持下载。" : "静默安装参数留空时，设备后续只下载文件。"}</p>
        <label>静默安装参数<input name="install_args" disabled={zip}/></label>
        <label>安装成功退出码<input name="install_success_codes" placeholder="例如 0,3010" disabled={zip}/></label>
      </details>
      <div className="management-wide management-actions"><Button type="submit" variant="primary" label="创建草稿" isDisabled={!file} isLoading={busy}/>
        <small>创建草稿后可查看分批结果。发布需要单独操作。</small></div>
    </form>
  </section>;
}

function Pager({ data, setPage }) {
  if (data.total <= data.page_size) return null;
  const pages = Math.ceil(data.total / data.page_size);
  return <div className="management-actions">
    <Button label="上一页" isDisabled={data.page <= 1} onClick={() => setPage(data.page - 1)}/>
    <span>{data.page} / {pages} 页 · {data.total} 项</span>
    <Button label="下一页" isDisabled={data.page >= pages} onClick={() => setPage(data.page + 1)}/>
  </div>;
}

function ManagementContent({ link, data, setPage, open, write, busy, draftKey }) {
  switch (link.kind) {
    case "tasks":
      return <>
        {data.canWrite && <DraftForm key={draftKey} files={data.files} unavailable={data.catalogUnavailable}
          busy={busy} submit={payload => write("draft", payload)}/>}
        <DataTable name="任务" rows={data.tasks} idKey="task_id" columns={[
          column("name", "任务名称", row => <a href={taskLink(row.task_id)}>{row.name}</a>), stateColumn,
          column("file_id", "文件"), countColumn("total_devices", "设备"), countColumn("succeeded_devices", "成功"),
          countColumn("failed_devices", "失败"), updatedColumn,
        ]}/>
        <Pager data={data} setPage={setPage}/>
      </>;
    case "task": {
      const { task, batches } = data;
      return <>
        {task.description && <p>{task.description}</p>}
        <Metrics values={[["状态", status(task.status)], ["设备", task.total_devices], ["成功", task.succeeded_devices],
          ["失败", task.failed_devices], ["需人工接管", task.needs_attended_devices]]}/>
        <DataTable name="批次" rows={batches} idKey="batch_id" columns={[
          column("batch_number", "批次", row => <a href={batchLink(row)}>批次 #{row.batch_number}</a>), stateColumn,
          countColumn("total_devices", "设备"), countColumn("succeeded_devices", "成功"), countColumn("failed_devices", "失败"),
        ]}/>
      </>;
    }
    case "batch":
      return <>
        <Metrics values={Object.entries(data.status_counts).map(([key, value]) => [labels[key] || key, value])}/>
        <section className="panel section"><h2>错误聚合</h2>
          {Object.keys(data.error_code_stats || {}).length
            ? <Metrics values={Object.entries(data.error_code_stats)}/>
            : <p>当前批次暂无错误记录。</p>}
        </section>
        <DataTable name="批次设备" rows={data.devices} idKey="device_id" columns={[
          column("device_id", "设备", row => <a href={deviceLink(row.device_id)}>{row.device_id}</a>),
          column("status", "状态", row => <div className="management-row-actions">{activeAttendance(row) ?
            <StatusBadge domain="releaseAttendance" status="attending" detail={row.attendance.needs_reconciliation ? "待对账" : undefined}/> :
            status(row.status)}
            {data.canWrite && canAttend(row) &&
              <Button label="接管安装" size="sm" isDisabled={busy} onClick={() => open({ kind: "attend", row })}/>}</div>),
          column("completion_path", "完成路径", row => row.completion_path || "legacy"),
          column("error_code", "错误码", row => row.error_code || "—"), countColumn("downloaded_bytes", "下载字节"),
          updatedColumn,
        ]}/>
        <Pager data={data} setPage={setPage}/>
      </>;
    case "devices":
      return <DataTable name="设备" rows={data.devices} idKey="id" columns={[
        column("id", "设备 ID", row => <a href={deviceLink(row.id)}>{row.id}</a>),
        column("name", "名称", row => row.name || "—"), stateColumn,
        column("region", "区域", row => row.region || "—"), column("last_heartbeat", "最后心跳", row => date(row.last_heartbeat)),
      ]}/>;
    case "device": {
      const device = data.device;
      return <>
        <Metrics values={[["状态", status(device.status)], ["区域", device.region || "—"], ["最后心跳", date(device.last_heartbeat)]]}/>
        {data.canWrite && <div className="management-actions">
          <Button label="远程桌面" variant="primary" isDisabled={busy || device.status === "offline"}
            onClick={() => open({ kind: "desktop", device })}/>
        </div>}
        <DataTable name="设备批次" rows={data.batches} idKey="batch_id" columns={[
          column("batch_id", "批次", row => <a href={batchLink(row)}>{row.batch_id}</a>),
          column("file_id", "文件"), stateColumn, column("error_code", "错误码", row => row.error_code || "—"), updatedColumn,
        ]}/>
      </>;
    }
  }
}

function stillCurrent(intent, current) {
  if (!current?.canWrite) return false;
  if (intent.kind === "attend") return current.devices?.some(row => row.device_id === intent.row.device_id &&
    canAttend(row) && row.updated_at === intent.row.updated_at);
  return current.device?.id === intent.device.id && current.device.status === intent.device.status &&
    current.device.platform === intent.device.platform;
}

function ManagementDialog({ intent, close, confirm }) {
  const { kind, row, device, challenge } = intent;
  const title = kind === "attend" ? "确认接管安装" : challenge ? "确认连接远程桌面" : "发起远程桌面";
  return <ConsoleDialog labelledBy="management-action-title" className="approval-dialog" modal
    initialFocus="#management-cancel" close={close}>
    <div className="section">
      <h2 id="management-action-title">{title}</h2>
      <Metrics values={[["目标设备", row?.device_id || device.id], ...(row ? [["批次", row.batch_id]] : [])]}/>
      <p>{kind === "attend" ? "确认后将向该设备发送交互安装命令。" :
        challenge ? "确认后启用一次性连接。此会话可远程操作目标键鼠，并记录审计。" :
          "服务端会检查设备权限和当前会话，再签发二次确认请求。"}</p>
    </div>
    <footer className="section approval-actions">
      <Button id="management-cancel" label="取消" onClick={close}/>
      <Button label={title} variant="primary" onClick={confirm}/>
    </footer>
  </ConsoleDialog>;
}

function ManagementView({ link, reportAccessFailure, globalConsole, unified }) {
  const [page, setPage] = useState(1);
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);
  const [intent, setIntent] = useState(null);
  const [busy, setBusy] = useState(false);
  const [draftKey, setDraftKey] = useState(0);
  const current = useRef(null);
  const reading = useRef(null);
  const action = useRef(null);
  const mutation = useRef(null);
  const stopped = useRef(false);
  const reload = useRef(null);

  function closeIntent() {
    action.current = null;
    setIntent(null);
  }

  function clearView() {
    reading.current?.abort();
    reading.current = null;
    mutation.current?.abort();
    mutation.current = null;
    closeIntent();
    current.current = null;
    setData(null);
    setNotice(null);
    setBusy(false);
  }

  function loseAccess(failure) {
    stopped.current = true;
    clearView();
    setError(failure);
    reportAccessFailure(failure.status);
  }

  function invalidateIntent() {
    mutation.current?.abort();
    mutation.current = null;
    closeIntent();
    setBusy(false);
    setNotice({ error: true, text: "设备状态或确认有效期已变更，请重新核对。" });
  }

  useLayoutEffect(() => {
    let hidden = false;
    async function load(force = false, afterWrite = false) {
      if (hidden || stopped.current || reading.current && !force) return;
      reading.current?.abort();
      const controller = new AbortController();
      reading.current = controller;
      try {
        const next = await readManagement(link, page, controller.signal);
        if (controller.signal.aborted) return;
        if (current.current?.canWrite && !next.canWrite) {
          loseAccess({ status: 403, message: "当前会话的写权限已失效。" });
          return false;
        }
        if (action.current && !stillCurrent(action.current, next)) invalidateIntent();
        if (current.current?.device?.status !== next.device?.status) {
          setNotice(previous => previous?.externalWindow ? null : previous);
        }
        current.current = next;
        setData(next);
        setError(null);
        return true;
      } catch (failure) {
        if (controller.signal.aborted) return;
        controller.abort();
        if (failure.status === 401 || failure.status === 403) loseAccess(failure);
        else if (!afterWrite || failure.status === 404) {
          clearView();
          setError(failure);
        }
        return false;
      } finally {
        if (reading.current === controller) reading.current = null;
      }
    }
    reload.current = load;
    const refresh = () => load();
    const timer = setInterval(refresh, 10000);
    const hide = () => {
      hidden = true;
      flushSync(clearView);
    };
    const restore = event => {
      if (event.persisted) {
        hidden = false;
        load();
      }
    };
    addEventListener("focus", refresh);
    addEventListener("pagehide", hide);
    addEventListener("pageshow", restore);
    load();
    return () => {
      reading.current?.abort();
      reading.current = null;
      mutation.current?.abort();
      mutation.current = null;
      action.current = null;
      clearInterval(timer);
      removeEventListener("focus", refresh);
      removeEventListener("pagehide", hide);
      removeEventListener("pageshow", restore);
    };
  }, [page]);

  useEffect(() => {
    if (!intent?.challenge) return;
    const timer = setTimeout(invalidateIntent, Math.max(0, intent.challenge.until - Date.now()));
    return () => clearTimeout(timer);
  }, [intent]);

  function open(next) {
    if (stopped.current || action.current || mutation.current || !stillCurrent(next, current.current)) return;
    action.current = next;
    setIntent(next);
    setNotice(null);
  }

  async function write(kind, payload) {
    const selected = action.current;
    if (stopped.current || !current.current?.canWrite || mutation.current) return;
    if (kind !== "draft" && (!selected || !stillCurrent(selected, current.current) ||
        selected.challenge && Date.now() >= selected.challenge.until)) {
      invalidateIntent();
      return;
    }

    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    setIntent(null);
    setNotice(null);

    try {
      if (kind === "desktop" && !selected.challenge) {
        const challenge = await initiateDesktop(selected.device.id, controller.signal);
        if (controller.signal.aborted) return;
        const next = { ...selected, challenge };
        action.current = next;
        setIntent(next);
        return;
      }
      if (kind === "desktop") {
        const href = await confirmDesktop(selected.challenge, controller.signal);
        if (controller.signal.aborted) return;
        closeIntent();
        setNotice({ text: "远程桌面会话已确认。", href, label: "进入远程桌面", externalWindow: true });
        return;
      }

      let outcome;
      if (kind === "draft") {
        const saved = await createDraft(payload, controller.signal);
        if (controller.signal.aborted) return;
        setDraftKey(previous => previous + 1);
        outcome = { text: "草稿已创建 · " + saved.name, href: taskLink(saved.task_id), label: "查看任务详情" };
      } else {
        await attendInstall(link, selected.row, controller.signal);
        if (controller.signal.aborted) return;
        outcome = { text: "接管命令已受理。", href: deviceLink(selected.row.device_id), label: "打开目标设备" };
      }
      closeIntent();
      setNotice(outcome);
      const refreshed = await reload.current(true, true);
      if (refreshed === false && !stopped.current && current.current) {
        setNotice({ ...outcome, refreshFailed: true });
      }
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure.status === 401 || failure.status === 403) {
        loseAccess(failure);
      } else {
        closeIntent();
        setNotice({ error: true, text: failure.message });
        if (kind !== "draft" || !failure.status) await reload.current(true, true);
      }
    } finally {
      if (mutation.current === controller) {
        mutation.current = null;
        setBusy(false);
      }
    }
  }

  const titles = { tasks: "发布任务", task: data?.task?.name || "任务详情",
    batch: data?.batch ? "批次 #" + data.batch.batch_number : "批次详情", devices: "设备管理", device: data?.device?.id || "设备详情" };
  return <section className="management-view">
    <header className="intro">
      <div><h1>{titles[link.kind]}</h1>{link.kind === "device" && data?.device?.name && <p>{data.device.name}</p>}</div>
      <div className="management-actions">
        {link.kind === "tasks" && globalConsole && <a href={administrationLink("bandwidth")}>带宽状态</a>}
        {link.kind === "tasks" && !unified && <a href="/dashboard/bandwidth">带宽状态</a>}
        {link.kind === "task" && <a href={taskLink()}>返回发布任务</a>}
        {link.kind === "batch" && <a href={taskLink(link.task)}>任务详情</a>}
        {link.kind === "device" && <a href={deviceLink()}>返回设备管理</a>}
        {!stopped.current && <Button label="刷新" variant="ghost" isDisabled={busy} onClick={() => reload.current(true)}/>}
      </div>
    </header>
    {error && <ConsoleNotice state="error">{error.message}</ConsoleNotice>}
    {!data && !error && <ConsoleNotice state="loading">正在读取管理数据…</ConsoleNotice>}
    {notice && <ConsoleNotice state={notice.error ? "error" : "success"}>
      {notice.text} {notice.refreshFailed && "操作已保存，列表刷新失败。请手动刷新。"}
      {notice.href && <><br/><a href={notice.href} target={notice.externalWindow ? "_blank" : undefined}
        rel={notice.externalWindow ? "noopener noreferrer" : undefined}
        onClick={notice.externalWindow ? () => setNotice(null) : undefined}>{notice.label}</a></>}
    </ConsoleNotice>}
    {data && <ManagementContent {...{ link, data, open, write, busy, draftKey }}
      setPage={next => { clearView(); setPage(next); }}/>}
    {intent && <ManagementDialog key={intent.challenge ? "challenge" : intent.kind}
      intent={intent} close={closeIntent} confirm={() => write(intent.kind)}/>}
  </section>;
}

export function ManagementPage({ view, searchParams, filters, reportAccessFailure, globalConsole, unified }) {
  const link = readManagementLink(searchParams, view);
  if (!link) return <ConsoleNotice state="error">管理页链接无效。</ConsoleNotice>;
  return <ManagementView link={{ ...link, filters }} reportAccessFailure={reportAccessFailure} globalConsole={globalConsole} unified={unified}/>;
}
