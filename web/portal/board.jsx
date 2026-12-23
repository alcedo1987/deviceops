import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { pollBoard, stateName } from "./board.mjs";
import "./board.css";

const pct = n => (100 * n).toFixed(1) + "%";
const time = value => value ? new Date(value).toLocaleString("zh-CN", { hour12: false }) : "—";
function cell(key, value) {
  if (key === "status") return <span className={value === "needs_attended" ? "attention" : ""}>{stateName(value)}</span>;
  if (key.endsWith("_at") || key === "sample_time") return time(value);
  if (key === "ratio") return pct(value);
  if (typeof value === "boolean") return value ? "是" : "否";
  return value ?? "—";
}

function Table({ title, rows, columns }) {
  return <section><h2>{title}</h2>{!rows?.length ? <p>暂无记录</p> :
    <table aria-label={title}><thead><tr>{Object.values(columns).map(name => <th key={name}>{name}</th>)}</tr></thead>
      <tbody>{rows.map((item, i) => <tr key={i}>{Object.keys(columns).map(key =>
        <td key={key}>{cell(key, item[key])}</td>)}</tr>)}</tbody></table>}</section>;
}
const progress = { status: "状态", total_devices: "设备", succeeded_devices: "成功", failed_devices: "失败", needs_attended_devices: "需人工接管" };
const deviceColumns = { id:"设备", name:"名称", status:"状态", type:"类型", region:"区域", firmware:"固件", heartbeat_at:"最后心跳" };
const records = { device_id:"设备", batch_id:"批次", status:"状态", downloaded_bytes:"下载字节", retry_count:"重试", error_code:"错误码", error_message:"详情", updated_at:"更新于" };
function Board({ page, data: d }) {
  switch (page) {
    case "tasks": return <Table title={"发布任务 · " + d.Total} rows={d.Tasks} columns={{ name:"任务", task_id:"编号", ...progress }}/>;
    case "task": return <><Table title="任务详情" rows={[d.task]} columns={{name:"任务", task_id:"编号", ...progress}}/>
      <Table title="发布批次" rows={d.batches} columns={{batch_number:"序号", batch_id:"批次", ...progress}}/></>;
    case "batch": return <><p>批次 #{d.Batch.batch_number} · {d.Batch.task_id} · {d.Total} 台设备</p>
      <Table title="设备进度" rows={d.Devices} columns={records}/></>;
    case "devices": return <Table title="设备列表" rows={d} columns={deviceColumns}/>;
    case "device": return <><Table title="设备详情" rows={[d.Device]} columns={deviceColumns}/><Table title="批次记录" rows={d.Batches} columns={records}/></>;
    case "bandwidth": return <><p>带宽上限 {d.Config.bps_limit} B/s · 并发上限 {d.Config.max_concurrent_pushes}</p>
      <Table title="带宽采样" rows={d.Samples} columns={{sample_time:"采样时间",current_rate_bps:"速率 B/s",bps_limit:"上限 B/s",active_connections:"活动连接"}}/></>;
    case "p2p": {
      const guard = d.CellularUploadGuard;
      return <><p>{time(d.From)} 至 {time(d.To)} · {d.TotalCompleted} 次完成 · 命中率 {pct(d.P2PHitRate)}</p>
        <p>精确节省 {d.SavedBytesExact.bytes} B · 估算节省 {d.SavedBytesEstimate.bytes} B · 未指定比例 {pct(d.UnspecifiedRatio)}</p>
        <Table title={d.TotalCompleted ? "完成路径" : "暂无 P2P 完成数据"} rows={d.Paths}
          columns={{path:"路径",count:"次数",ratio:"占比",downloaded_bytes:"下载字节",peer_bytes:"对等传输",web_seed_bytes:"Web Seed"}}/>
        <Table title={"蜂窝上传守门 · " + (guard.device_count ? "违例 " + guard.device_count + " 台 · " + guard.total_bytes + " B" : "0 bytes(正常)")}
          rows={guard.devices} columns={{device_id:"违例设备",bytes:"上传字节",updated_at:"更新于"}}/></>;
    }
    case "enrollments": return <><p>待审批 {d.PendingCount} · 已激活 {d.ActiveCount} · 已拒绝 {d.RejectedCount} · 已吊销 {d.RevokedCount}</p>
      <Table title="注册记录" rows={d.Records} columns={{device_id:"设备",status:"状态",hostname:"主机",platform:"平台",arch:"架构",batch_label:"批次",short_code:"短码",first_seen_at:"首次注册",updated_at:"最后更新"}}/></>;
    case "keys": return <Table title={"装机密钥 · " + d.Total} rows={d.Keys} columns={{id:"编号",batch_label:"批次",label_key:"标签",label_value:"值",status:"状态",require_approval:"需审批",enroll_count:"已注册",remaining_enrollments:"剩余",expires_at:"过期时间"}}/>;
    case "recovery": return <>{d.Stale && <p role="alert">提案版本已变化，请重新核对。</p>}
      <Table title="恢复记录" rows={d.Jobs} columns={{id:"事件",device_id:"设备",state:"状态",recommendation:"建议",proposal_sha:"提案摘要",diagnosis:"诊断"}}/>
      {d.Jobs.map(job => <Table key={job.id} title={job.id + " · " + job.timeline.message} rows={job.timeline.phases}
        columns={{label:"阶段",status:"状态",at:"时间"}}/>)}</>;
    default: return <p role="alert">暂不支持该大屏。</p>;
  }
}

function LiveBoard() {
  const [{ board, at, error }, update] = useState({});
  useEffect(() => {
    let stop = pollBoard(location, update);
    const hide = () => { stop(); update({}); };
    const show = event => { if (event.persisted) stop = pollBoard(location, update); };
    addEventListener("pagehide", hide);
    addEventListener("pageshow", show);
    return () => { stop(); removeEventListener("pagehide", hide); removeEventListener("pageshow", show); };
  }, []);
  return <><header><b>DeviceOps</b>实时大屏<span>只读 · 每 10 秒刷新</span></header><main>
    {error ? <div role="alert">{error === 401 ? "会话已过期，请重新登录或向分享人申请新链接。" :
      [403,404].includes(error) ? "当前页面不可访问。" : "数据暂不可用，正在重试。"} <a href="/login">登录控制台</a></div> :
      board ? <><h1>{board.title}</h1><p>上次更新 {time(at)}</p><Board {...board}/></> : <p role="status">正在读取大屏…</p>}
    {board && !board.shared && <a href="/dashboard/">返回控制台</a>}
    <form action="/dashboard/logout" method="post"><button>退出登录</button></form>
  </main></>;
}
createRoot(document.getElementById("board")).render(<LiveBoard/>);
