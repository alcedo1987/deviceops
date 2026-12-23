// Server visibility is checked again at navigation time for this session.
export const desktop = true;
export const builtin = [
    ["agent", "Agent 控制台", "bot", true],
    ["agent-stats", "可观测性看板", "activity"],
    ["events", "多入口事件中心", "events"],
    ["shadow", "影子值守", "eye"],
    ["recovery", "恢复事件中心", "recovery"],
    ["canary", "Canary 评审", "shield"],
    ["signing", "签名目录", "signature"],
].map(([id, label, icon, phase2]) => ({
  id, label, icon, phase2,
  tabs: ({
  agent: [],
  "agent-stats": [],
  events: [],
  shadow: ["events", "rules"],
  recovery: [],
  canary: [],
  signing: ["entries", "signers"],
  })[id],
  permission: id === "agent" ? "agent.thread.read" : id === "agent-stats" ? "agent.stats.read" : "governance.read",
  experimental: ["recovery", "shadow"].includes(id),
  dependencies: ["unified"],
}));
