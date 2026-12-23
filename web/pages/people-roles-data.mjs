export const peoplePermissionModules = [
  { name: "设备与远程协助", permissions: [
    ["devices.read", "查看设备"], ["desktop.connect", "连接远程桌面"], ["desktop.takeover", "强制接管会话", true],
  ] },
  { name: "发布与文件", permissions: [
    ["release.read", "查看发布和文件"], ["release.draft", "创建发布任务"],
    ["release.control", "控制批次与接管安装"], ["files.upload", "上传文件"],
  ] },
  { name: "终端入网", permissions: [
    ["enroll.read", "查看注册与装机记录"], ["enroll.approve", "批准与拒绝终端注册"],
    ["enroll.code", "生成与吊销装机安全码"], ["enroll.revoke", "管理长期装机凭据", true],
  ] },
  { name: "Jarvis 治理", permissions: [
    ["jarvis.read", "查看事件和观测"], ["recovery.write", "创建与更新恢复提案"],
    ["recovery.approve", "核验与审批恢复提案"], ["recovery.dispatch", "派发恢复指令"],
    ["shadow.write", "研判影子值守"], ["canary.read", "查看 Canary 评审"],
    ["canary.write", "开启观察与提交证据", true], ["signing.read", "读取签名目录", true],
    ["signing.write", "登记或撤回签名条目", true],
  ] },
  { name: "Agent 助手", permissions: [["agent.read", "查看 Agent 会话"], ["agent.use", "执行助手定位指令"]] },
  { name: "组织与系统", permissions: [
    ["org.read", "查看组织和权限"], ["org.write", "管理组织 / 角色 / Scope", true], ["p2p.write", "编辑分发策略", true],
  ] },
];

const reader = ["devices.read", "release.read", "enroll.read", "jarvis.read", "canary.read", "agent.read", "agent.use", "org.read"];

export const peoplePrototypeRoles = [
  { id: "admin", name: "全局管理员", builtin: true, description: "管理全站资源及治理流程",
    permissions: peoplePermissionModules.flatMap(module => module.permissions.map(([id]) => id)) },
  { id: "operator", name: "操作员", builtin: true, description: "在授权设备范围内执行日常值守", permissions: [
    ...reader, "desktop.connect", "release.draft", "release.control", "files.upload", "enroll.approve", "enroll.code",
    "recovery.write", "recovery.approve", "recovery.dispatch", "shadow.write",
  ] },
  { id: "viewer", name: "查看者", builtin: true, description: "浏览业务记录和设备状态", permissions: [...reader, "signing.read"] },
  { id: "field", name: "现场装机实施员", description: "办理现场安全码和终端注册",
    permissions: ["devices.read", "enroll.read", "enroll.approve", "enroll.code"] },
  { id: "desktop", name: "远程值守专员", description: "浏览设备并发起远程协助",
    permissions: ["devices.read", "desktop.connect", "jarvis.read", "shadow.write"] },
  { id: "release", name: "发布治理专员", description: "管理发布草稿与安装批次",
    permissions: ["devices.read", "release.read", "release.draft", "release.control", "files.upload"] },
];
