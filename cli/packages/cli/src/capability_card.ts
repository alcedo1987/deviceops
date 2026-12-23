// ============================================================
// capability_card.ts — 开场引导能力卡片(单一事实源)
// ============================================================
// 新用户进 chat 不知道"能问什么、怎么问"。本模块把能力按六域组织成
// 一张可照抄的示例卡片。printBanner()(开场)与 /help(主循环)共用此正源,
// 禁两处硬编码——任何文案改动只动这里一处,避免漂移。
//
// 六域对应已落地的 21 个直连 HTTP API 工具(不改其语义,仅作表现层引导):
//   A 设备查询盘点 / B 监控告警 / C P2P 流量策略 /
//   D 运维操作 / E 分组发布 / F 权限管理
// 标 ⚠ 的写操作已带 confirm 护栏,示例里注明"会先让你确认"。
// ============================================================

export interface CapabilityDomain {
  /** 域编号 A–F */
  key: string;
  /** 域名(中文关键词,测试据此守卫六域齐全) */
  title: string;
  /** 该域 1–2 条可直接照抄的示例问句;写操作注明"会先让你确认" */
  examples: string[];
}

// ─── 六域能力清单(单一事实源) ───────────────────────────
export const CAPABILITY_DOMAINS: CapabilityDomain[] = [
  {
    key: "A",
    title: "设备查询盘点",
    examples: [
      "列出华东地区所有设备",
      "查看设备 SH-PD-001 的网络和硬件信息",
    ],
  },
  {
    key: "B",
    title: "监控告警",
    examples: [
      "现在有哪些设备在告警",
      "看看最近一周 BJ-PD-002 的运行统计和故障日志",
    ],
  },
  {
    key: "C",
    title: "P2P 流量策略",
    examples: [
      "查一下上周的 P2P 省流量报告",
      "给华东标签新建一条 P2P 策略(写操作,会先让你确认)",
    ],
  },
  {
    key: "D",
    title: "运维操作",
    examples: [
      "检查 SH-PD-001 的固件版本",
      "重启设备 BJ-PD-002(写操作,会先让你确认)",
    ],
  },
  {
    key: "E",
    title: "分组发布",
    examples: [
      "给华东这批设备批量打上‘试点’标签(写操作,会先让你确认)",
      "为试点分组创建一个灰度发布任务(写操作,会先让你确认)",
    ],
  },
  {
    key: "F",
    title: "权限管理",
    examples: [
      "我现在是什么角色、有哪些权限",
      "给账号 ops-zhang 授予运维权限(写操作,会先让你确认)",
    ],
  },
];

// ─── 渲染能力卡片正文 ─────────────────────────────────────
/** 返回供 printBanner / /help 共用的卡片正文字符串。 */
export function capabilityCard(): string {
  const lines: string[] = [];
  lines.push("我能帮你做这些事(输入自然语言即可,示例可直接照抄):");
  lines.push("");
  for (const d of CAPABILITY_DOMAINS) {
    lines.push(`【${d.key} ${d.title}】`);
    for (const ex of d.examples) {
      lines.push(`  • ${ex}`);
    }
  }
  lines.push("");
  lines.push("⚠ 标注“会先让你确认”的是写操作,执行前我会再问你一次。");
  lines.push("随时输入 /help,或问“你能做什么”,可重看本清单。");
  return lines.join("\n");
}

// ─── /help 与"你能做什么"识别 ─────────────────────────────
/**
 * 判断一条用户输入是否为"重看能力清单"的请求。
 * 命中 /help、help,或自然语言"你能做什么 / 有什么功能 / 帮助"等。
 */
export function isHelpRequest(message: string): boolean {
  const raw = message.trim();
  const lower = raw.toLowerCase();
  if (lower === "/help" || lower === "help") return true;
  return /你能做(些)?什么|能做(些)?什么|有(什么|哪些)(功能|能力)|怎么(提问|问)|^帮助$/.test(raw);
}
