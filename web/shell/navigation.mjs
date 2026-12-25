import { canAccessConsoleRoute, consoleHref, firstConsoleRoute, parseConsoleRoute } from "./route.mjs";

import { extensions } from "../extensions/registry.mjs";

const groups = [
  { id: "home", label: "", defaultExpanded: true, pages: [
    ["overview", "运维总览", "overview"],
  ] },
  { id: "core", label: "核心运维", defaultExpanded: true, pages: [
    ["devices", "设备管理", "monitor"],
    ["release", "升级与下发", "layers"],
    ["operations", "操作复核", "shield"],
    ["files", "文件库", "folder"],
    ["enrollment", "终端入网", "key"],
    ["alerts", "告警与日志", "bell"],
  ] },
  { id: "jarvis", label: "Jarvis 智能运维", defaultExpanded: true, pages: [
    ...extensions.map(({ id, label, icon, phase2 }) => [id, label, icon, phase2]),
    ["ai-settings", "AI 模型配置", "cpu"],
  ] },
  { id: "system", label: "组织与系统", defaultExpanded: false, pages: [
    ["organization", "设备组织结构", "tree"],
    ["people", "人员组织与权限", "users"],
    ["terminal-policy", "终端策略与白名单", "policies", true],
    ["p2p", "分发与 P2P", "network"],
  ] },
  { id: "profile", label: "", defaultExpanded: true, pages: [
    ["profile", "我的", "user"],
  ] },
];

const tabs = {
  operations: [["approvals", "审批中心"], ["policy", "操作复核策略"]],
  devices: [
    ["running", "运行状态"],
    ["batches", "发布批次"],
    ["activity", "远程审计与日志"],
    ["capabilities", "标签与能力清单"],
    ["terminal-files", "终端文件", true],
  ],
  release: [["software", "软件与 Agent 升级"], ["config", "配置文件下发", true], ["ota", "系统与固件升级（OTA）", true]],
  files: [["published", "下发制品库"], ["pulls", "终端拉取文件", true]],
  enrollment: [["fast", "快速装机", true], ["register", "注册审批"], ["credentials", "自动化装机密钥"]],
  alerts: [["alerts", "设备告警"], ["logs", "设备日志"]],
  shadow: [["events", "观测事件"], ["rules", "观测规则"]],
  signing: [["entries", "签名条目"], ["signers", "签名者公钥"]],
  organization: [["tree", "组织树与归组"], ["dimensions", "项目维度定义"], ["labels", "标签字典"]],
  people: [["members", "组织与成员"], ["roles", "角色与权限管理"], ["policies", "部门默认授权策略", true], ["audit", "权限审计"]],
  "terminal-policy": [["pull", "文件拉取白名单"], ["apps", "业务应用配置与服务白名单"],
    ["params", "终端参数字典与模板"]],
  p2p: [["monitor", "P2P 监控"], ["bandwidth", "带宽状态"], ["policy", "P2P 策略"]],
};

const navigation = groups.map(({ pages, ...group }) => ({
  ...group,
  items: pages.map(([view, label, icon, phase2 = false]) => {
    const href = consoleHref(view);
    return { view, tab: parseConsoleRoute(href).tab, label, icon, href, phase2 };
  }),
}));

export function findConsoleNavigationItem(view) {
  return navigation.flatMap(group => group.items).find(item => item.view === view) ?? null;
}

export function consoleNavigation(access) {
  return navigation.map(group => ({
    ...group,
    items: group.items.flatMap(item => {
      const route = firstConsoleRoute(item.view, access);
      return route ? [{ ...item, tab: route.tab, href: route.canonicalHref }] : [];
    }),
  })).filter(group => group.items.length > 0);
}

export function consoleTabs(view, access, params = {}) {
  // Preserve the device address for its detail tabs. Other tab changes open
  // the target page's list, leaving incompatible table filters behind.
  if (view === "devices" && !params.device_id) return [];
  const target = view === "devices" ? { device_id: params.device_id } : {};
  return (Object.hasOwn(tabs, view) ? tabs[view] : []).flatMap(([tab, label, phase2 = false]) => {
    const href = consoleHref(view, tab, target);
    const liveSetup = view === "enrollment" && tab === "fast" && access?.modules?.setup === true;
    const liveConfig = view === "release" && tab === "config" && access?.modules?.terminalConfig === true;
    return href && canAccessConsoleRoute(parseConsoleRoute(href), access) ? [{ view, tab, label, href, phase2: phase2 && !liveSetup && !liveConfig }] : [];
  });
}
