const ready = [ "就绪", "success" ];
const active = [ "已生效", "success" ];
const pending = [ "待处理", "warning" ];
const succeeded = [ "成功", "success" ];
const failed = [ "失败", "danger" ];
const cancelled = [ "已取消", "neutral" ];
const attending = [ "人工接管中", "info" ];
const unknown = [ "状态待确认", "neutral" ];

const shared = { pending, ready, succeeded, failed, cancelled };
const domains = {
  device: { online: ["在线", "success"], offline: ["离线", "neutral"],
    error: ["故障", "danger"], maintenance: ["维护中", "warning"] },
  releaseTask: { ...shared, draft: ["草稿", "neutral"], running: ["执行中", "info"],
    completed: ["已完成", "success"], paused: ["已暂停", "warning"], scheduled: ["已排期", "info"] },
  releaseBatch: { ...shared, draft: ["草稿", "neutral"], pushing: ["下发中", "info"],
    paused: ["已暂停", "warning"], completed: ["已完成", "success"] },
  releaseBatchDevice: { ...shared, downloading: ["下载中", "info"], downloaded: ["已下载", "success"],
    installing: ["安装中", "info"], installed: ["已安装", "success"], retrying: ["重试中", "warning"],
    download_failed: ["下载失败", "danger"], install_failed: ["安装失败", "danger"],
    needs_attended: ["需人工接管", "warning"], attending },
  releaseAttendance: { dispatching: attending, attending, succeeded: ["人工安装成功", "success"],
    failed: ["人工安装失败", "danger"], dispatch_failed: ["接管下发失败", "danger"],
    delivery_unknown: ["接管送达待核验", "warning"], needs_reconciliation: ["待对账", "warning"] },
  deviceObservability: { available: ["采集正常", "success"], partial: ["部分采集", "warning"],
    stale: ["历史快照", "warning"], unavailable: ["未采集", "neutral"] },
  remoteDesktopAudit: { pending: ["待确认", "warning"], active: ["已确认", "info"],
    ended: ["已结束", "neutral"], expired: ["已过期", "neutral"], denied: ["已拒绝", "danger"] },
  deviceLog: { low: ["低", "neutral"], medium: ["中", "info"], high: ["高", "warning"], critical: ["严重", "danger"] },
  recoveryExecution: {
    pending, queued: ["已排队", "info"], scheduled: ["已安排重启", "info"], effect_unknown: ["效果待核验", "warning"],
    verified: ["已独立核验", "success"], unhealthy: ["核验不健康", "danger"], expired: ["已过期", "neutral"], failed, cancelled,
  },
  recoveryProposal: { proposed: ["待具名审批", "warning"], approved: ["已审批", "success"],
    expired: ["已过期", "neutral"], rejected: ["已拒绝", "danger"] },
  enrollment: { pending: ["待审批", "warning"], approved: ["已批准", "success"], active,
    rejected: ["已拒绝", "danger"], revoked: ["已撤销", "neutral"], expired: ["已过期", "neutral"] },
  approval: { pending: ["待审批", "warning"], approved: ["已批准", "success"],
    rejected: ["已拒绝", "danger"], expired: ["已过期", "neutral"] },
  credential: { active: ["有效", "success"], revoked: ["已吊销", "neutral"], expired: ["已到期", "neutral"],
    exhausted: ["额度用尽", "warning"] },
  alert: { critical: ["严重", "danger"], error: ["错误", "danger"], warning: ["警告", "warning"],
    info: ["提示", "info"], pending: ["待处置", "warning"], resolved: ["已处理", "success"] },
  signing: { active, registered: ["已登记", "success"], withdrawn: ["已撤回", "neutral"],
    expired: ["已过期", "neutral"], revoked: ["已撤销", "neutral"], verified: ["已验证", "success"],
    superseded: ["已被替代", "neutral"] },
  shadow: { passed: ["通过", "success"], pass: ["通过", "success"], rejected: ["已拒绝", "danger"],
    blocked: ["已拦截", "danger"], needs_evidence: ["待补证据", "warning"], actionable: ["待处置", "info"],
    resolved: ["已处置", "success"], enabled: ["已启用", "success"], disabled: ["已停用", "neutral"], pending, failed },
  canary: { ...shared, hold: ["暂停推进", "warning"], advancing: ["推进中", "info"],
    draft: ["草稿", "neutral"], observing: ["观察中", "info"], rejected: ["已拒绝", "danger"],
    passed: ["通过", "success"], rolled_back: ["已回滚", "neutral"] },
  file: { ready, active, removed: ["已移除", "neutral"], pending, failed },
  incident: { open: ["待处理", "warning"], investigating: ["调查中", "info"],
    resolved: ["已处理", "success"], closed: ["已关闭", "neutral"] },
  incidentAssociation: { linked: ["已关联", "info"], unlinked: ["待关联", "warning"] },
};

export function statusPresentation(domain, status) {
  const code = typeof status === "string" ? status.trim().toLowerCase() : "";
  const mapping = Object.hasOwn(domains, domain) && domains[domain];
  const [label, tone] = mapping && Object.hasOwn(mapping, code) ? mapping[code] : unknown;
  return { label, tone };
}
