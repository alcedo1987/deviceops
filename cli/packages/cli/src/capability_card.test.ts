// ============================================================
// capability_card.test.ts — S1 开场引导卡片守卫
// ============================================================
// 守卫 capability_card.ts(printBanner / /help 的单一事实源):
//   - 卡片正文必须覆盖六域(A–F)关键词;
//   - 每域至少一条可照抄示例;
//   - 写操作示例注明"会先让你确认";
//   - /help 与"你能做什么"被识别 → 返回卡片;无关输入不误判。
//
// 反转证明(删某域 → FAIL):
//   从 CAPABILITY_DOMAINS 删掉任一域,"六域关键词齐全""恰好六域"两条断言即失败。
// ============================================================

import assert from "node:assert/strict";
import { SYSTEM_PROMPT } from "./prompts.js";
import { test } from "node:test";
import {
  CAPABILITY_DOMAINS,
  capabilityCard,
  isHelpRequest,
} from "./capability_card.js";

// 六域关键词(与 CAPABILITY_DOMAINS 的 title 对应)。删某域时本表仍要求其出现 → FAIL。
const SIX_DOMAIN_KEYWORDS = [
  "设备查询盘点", // A
  "监控告警",     // B
  "P2P",          // C
  "运维操作",     // D
  "分组发布",     // E
  "权限管理",     // F
];

test("能力卡片正文覆盖六域关键词(反转:删某域 → FAIL)", () => {
  const card = capabilityCard();
  for (const kw of SIX_DOMAIN_KEYWORDS) {
    assert.ok(
      card.includes(kw),
      `卡片正文缺少能力域关键词「${kw}」——printBanner / /help 必须覆盖六域。`
    );
  }
});

test("恰好六域,每域至少一条示例问句", () => {
  assert.equal(
    CAPABILITY_DOMAINS.length,
    6,
    `能力域应为六个(A–F),实际 ${CAPABILITY_DOMAINS.length} 个。`
  );
  const card = capabilityCard();
  for (const d of CAPABILITY_DOMAINS) {
    assert.ok(
      d.examples.length >= 1,
      `能力域「${d.key} ${d.title}」缺少示例问句,至少需要一条可照抄示例。`
    );
    // 每条示例须真实出现在渲染后的卡片里(避免示例与卡片漂移)。
    for (const ex of d.examples) {
      assert.ok(
        card.includes(ex),
        `示例「${ex}」未出现在卡片正文中。`
      );
    }
  }
});

test("写操作示例注明会先让你确认(护栏可见)", () => {
  const card = capabilityCard();
  assert.ok(
    card.includes("会先让你确认"),
    "卡片应在写操作示例上注明“会先让你确认”,提示 confirm 护栏。"
  );
});

test("/help 与“你能做什么”被识别为重看卡片请求", () => {
  for (const msg of ["/help", "/HELP", "help", "你能做什么", "你能做些什么", "有哪些功能", "帮助"]) {
    assert.ok(isHelpRequest(msg), `「${msg}」应被识别为 /help 请求。`);
  }
});

test("普通业务提问不被误判为 /help", () => {
  for (const msg of ["列出华东地区所有设备", "重启 BJ-PD-002", "查看 SH-PD-001 状态", "你好"]) {
    assert.ok(!isHelpRequest(msg), `「${msg}」不应被识别为 /help 请求。`);
  }
});

test("system prompt identifies the platform without assuming an industry", () => {
  assert.match(SYSTEM_PROMPT, /alcedo DeviceOps 智能终端运维与设备管理平台/);
  assert.doesNotMatch(SYSTEM_PROMPT, /购药机|售药机/);
});
