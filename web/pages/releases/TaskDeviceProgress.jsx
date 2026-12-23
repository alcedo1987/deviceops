import React from "react";
import { releaseProgress } from "../overview-data.mjs";

const isCount = value => Number.isSafeInteger(value) && value >= 0;

export function TaskDeviceProgress({ task }) {
  const counts = releaseProgress(task);
  if (task.status === "draft") return <div className="rp-release-progress" data-draft="">
    <div className="rp-release-track" role="progressbar" aria-label="设备发布进度" aria-valuenow={0}/>
    <div className="rp-release-legend">
      {isCount(task.pending_devices) && <span data-progress="pending">待分发 <b>{task.pending_devices}</b></span>}
      <b>0%</b>
    </div>
  </div>;
  if (counts?.percent == null) return <span>进度待核对</span>;
  const active = [task.downloading_devices, task.installing_devices].every(isCount) ?
    task.downloading_devices + task.installing_devices : null;
  const groups = [
    ["succeeded", "成功", task.succeeded_devices], ["active", "进行中", active],
    ["failed", "失败", task.failed_devices], ["waiting", "需人工接管", task.needs_attended_devices],
    ["pending", "待分发", task.pending_devices], ["cancelled", "已取消", task.cancelled_devices],
  ].filter(([key, , value]) => isCount(value) && (value > 0 || (key !== "pending" && key !== "cancelled")));
  const breakdown = groups.reduce((sum, [, , value]) => sum + value, 0) <= counts.total ? groups : [];
  const percent = Math.floor(counts.percent);
  return <div className="rp-release-progress">
    <div className="rp-release-track" role="progressbar" aria-label="设备发布进度" aria-valuenow={percent}
      aria-valuetext={`${counts.terminal} / ${counts.total} 台已结束`}>
      {breakdown.map(([key, , value]) => value > 0 &&
        <span key={key} data-progress={key} style={{ width: (value / counts.total * 100) + "%" }}/>)}
      {breakdown.length === 0 && <span data-progress="finished" style={{ width: percent + "%" }}/>}
    </div>
    <div className="rp-release-legend">
      {breakdown.map(([key, label, value]) => <span key={key} data-progress={key}>{label} <b>{value}</b></span>)}
      <b title={`${counts.terminal} / ${counts.total} 台已结束`}>{percent}%</b>
    </div>
  </div>;
}
