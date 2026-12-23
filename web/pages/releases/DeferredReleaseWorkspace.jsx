import React from "react";
import { ArrowUpRight } from "lucide-react";
import { DataTable } from "../../shared/DataTable.jsx";
import { RoundSelect } from "../../shared/RoundSelect.jsx";
import { canAccessConsoleRoute, consoleHref, parseConsoleRoute } from "../../shell/route.mjs";
import "./release-deferred.css";

const columns = [
  { key: "name", header: "任务名称" }, { key: "platform", header: "平台 / 型号" },
  { key: "artifact", header: "绑定制品 / 版本" }, { key: "window", header: "维护时间窗" },
  { key: "progress", header: "升级进度" }, { key: "status", header: "状态" }, { key: "actions", header: "操作" },
];
const artifactHref = consoleHref("files", "published", { purpose: "ota_firmware" });
const title = "OTA 升级任务";

export function DeferredReleaseWorkspace({ session }) {
  return <section className="rp-deferred-workspace" data-tab="ota" aria-label="系统与固件升级">
    <aside className="rp-deferred-notice" aria-label="能力说明">
      <div className="rp-deferred-notice-top">
        <div className="rp-deferred-tags"><span>Phase 2 · C-3</span><span>维护窗口与版本核对</span></div>
        {canAccessConsoleRoute(parseConsoleRoute(artifactHref), session) && <nav className="rp-deferred-links" aria-label="相关入口">
          <a href={artifactHref}>查看 OTA 制品<ArrowUpRight size={14} aria-hidden="true"/></a>
        </nav>}
      </div>
      <p>从下发制品库绑定适配平台与型号的制品，维护窗内完成重启确认及版本核对。</p>
      <p>固件须核对适配范围与原件摘要。高危重启需要独立人工确认。</p>
    </aside>
    <section className="panel rp-release-list rp-deferred-list" aria-labelledby="rp-deferred-title">
      <h2 id="rp-deferred-title">{title}</h2>
      <div className="rp-release-filters rp-deferred-filters" role="search" aria-label="搜索 OTA 任务">
        <label className="rp-release-search">
          <span className="shared-sr-only">搜索 OTA 任务</span>
          <input type="search" disabled placeholder="搜索任务、范围或制品"/>
        </label>
        <RoundSelect className="rp-release-status-filter" label="筛选任务状态" value="" disabled
          options={[{ value: "", label: "全部状态" }]}/>
      </div>
      <DataTable name={title} rows={[]} columns={columns} showEmptyTable empty="任务查询随 Phase 2 开放。"/>
    </section>
  </section>;
}
