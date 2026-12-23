#!/usr/bin/env node
// ============================================================
// cli/src/index.ts - 命令行入口（主程序）
// ============================================================
// 这是整个程序的起点
// 负责：打印欢迎信息 → 创建 Agent → 读取用户输入 → 调用 Agent → 显示结果
// 类似一个聊天应用，但用命令行实现
// ============================================================
// Shebang：告诉系统这个文件用 node 执行
// 如果把文件设为可执行（chmod +x），可以直接运行 ./index.js

// ─── Node.js 内置模块 ─────────────────────────────────────
import readline from "node:readline";
import { stdin as input, stdout as output } from "node:process";
import { readFileSync, existsSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { redactDebugValue } from "./debug-redaction.js";

const __dirname = dirname(fileURLToPath(import.meta.url));

// ─── 加载 .env ────────────────────────────────────────────
function loadEnv() {
  // 从 cli 目录往上找 .env
  const candidates = [
    resolve(__dirname, "..", ".env"),        // packages/cli/.env
    resolve(__dirname, "..", "..", ".env"),  // packages/.env
    resolve(__dirname, "..", "..", "..", ".env"), // 项目根目录
  ];
  for (const path of candidates) {
    if (existsSync(path)) {
      const content = readFileSync(path, "utf-8");
      for (const line of content.split("\n")) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#")) continue;
        const eqIdx = trimmed.indexOf("=");
        if (eqIdx === -1) continue;
        const key = trimmed.slice(0, eqIdx).trim();
        const val = trimmed.slice(eqIdx + 1).trim();
        if (!process.env[key]) {
          process.env[key] = val;
        }
      }
      break;
    }
  }
}


import { createTerminalAgent, llmKeySetupHint, resolveLLMCredentials } from "./agent.js";
import { intelligenceIntent, prepareIntelligence, trackRecovery } from "./intelligence.js";
import { checkLoginStatus, ensureLoggedIn, logoutCurrentSession } from "./login_gate.js";
import { capabilityCard, isHelpRequest } from "./capability_card.js";
import { cleanupOldReports } from "@terminal-agent/tools";
// 导入创建 Agent 的函数

// ─── 打印欢迎信息 ─────────────────────────────────────────
// console.log()：向终端输出一行文本
// 卡片正文来自 capability_card.ts(单一事实源),/help 复用同一份,禁两处硬编码。
function printBanner() {
  console.log("alcedo DeviceOps · 智能终端运维与设备管理平台");
  console.log("");
  console.log(capabilityCard());
  console.log("");
  console.log("📊 统计类问题(分布/趋势/概览)我可以生成网页图表给你看。");
  console.log("");
  console.log("输入 /login 登录,/logout 登出,/help 重看能力清单,'退出' 或 Ctrl+C 结束会话。");
  console.log("");
}

function printMissingLLMKey(provider: string) {
  console.log(`⚠️  LLM_PROVIDER=${provider} 缺少 LLM API Key，暂无法进行自然语言对话。`);
  console.log(llmKeySetupHint(provider));
  console.log("仍可使用 /help、/login、/logout 和 退出。");
}

function printAgentFailure(detail: string, provider: string) {
  const { apiKey } = resolveLLMCredentials(provider);
  const safeDetail = apiKey ? detail.replaceAll(apiKey, "[REDACTED]") : detail;
  console.log(`\n助手> 处理失败：${safeDetail}`);
  console.log(llmKeySetupHint(provider));
}

// ─── 主函数 ─────────────────────────────────────────────
// async function：异步函数，可以使用 await
async function runIntelligence() {
  const config = prepareIntelligence(
    process.env.DEVICEOPS_INTELLIGENCE_BASE_URL ?? "",
    process.env.DEVICEOPS_INTELLIGENCE_TOKEN ?? "",
  );
  console.log("只读恢复观察 · 问当前恢复、输入 /track 事件ID，用 /cases 事件ID 查看案例，或用 /status 查看设备在线状态。");
  const rl = readline.createInterface({ input, output, terminal: input.isTTY, prompt: "运维> " });
  let selected = "";
  function show(view: Awaited<ReturnType<typeof config.readRecovery>>) {
    selected = view.eventID;
    if (view.reference) console.log(view.eventID + " · r" + view.reference.revision);
    console.log(view.state + " · " + view.message);
    for (const phase of view.phases) console.log(phase.label + " · " + phase.status + (phase.at ? " · " + phase.at : ""));
    console.log("人工审阅 " + view.dashboardURL);
  }
  rl.prompt();
  for await (const line of rl) {
    if (line.trim() === "退出") break;
    const caseCommand = line.trim().match(/^\/cases\s+([a-z0-9-]{1,64})$/);
    const command = line.trim().match(/^\/track(?:\s+([a-z0-9-]{1,64}))?$/);
    try {
      if (caseCommand) {
        const eventView = await config.readRecovery(caseCommand[1], AbortSignal.timeout(3000));
        const cards = await config.readCases(eventView.eventID, eventView.version);
        if (!cards.length) console.log("暂无合格案例，可核对当前诊断。");
        for (const card of cards) {
          console.log(`相似排序 #${card.rank} · ${card.status === "applicable" ? "适用" : "仅供排查"} · 证据等级 ${card.evidence === "isolated-loop" ? "隔离闭环" : "合成回归"}`);
        }
      } else if (command) {
        const id = command[1] || selected;
        if (!id) console.log("请先查看当前恢复或指定事件。");
        else if (await trackRecovery(config.readRecovery, id, show) === "TIMEOUT") {
          console.log("追踪窗口结束，可按同一事件继续读取账本。");
        }
      } else if (line.trim() === "/status") {
        const summary = await config.tools[0].execute("device-status", {});
        for (const item of summary.content) if (item.type === "text") console.log(item.text);
      } else if (intelligenceIntent(line)) {
        show(await config.readRecovery("", AbortSignal.timeout(5_000)));
      } else console.log("可查询获准目标的恢复状态，或用 /track 事件ID 继续追踪。");
    } catch (error) {
      selected = "";
      if (process.env.DEVICEOPS_LAB_MULTI_ENTRY_PREVIEW === "1" && output.isTTY) console.clear();
      console.log(error instanceof Error ? error.message : "恢复视图暂不可用");
    }
    rl.prompt();
  }
  rl.close();
}

async function main() {
  if (process.argv[2] === "plan-diagnostics") {
    const { planDiagnostics } = await import("./diagnostic-planning.js");
    const result = await planDiagnostics(process.argv[3] ?? "", process.env.DEVICEOPS_LAB_PROPOSAL_TOKEN ?? "",
      process.env.DEVICEOPS_INTELLIGENCE_TOKEN ?? "");
    console.log(JSON.stringify(result));
    return;
  }
  loadEnv();
  if (process.argv[2] === "intelligence") {
    await runIntelligence();
    return;
  }
  // 0. `login` 子命令:浏览器引导登录拿 token(Slice 4)。登录后即退出。
  if (process.argv[2] === "login") {
    const { runLogin } = await import("./login.js");
    await runLogin();
    return;
  }

  // 1. 打印欢迎信息
  printBanner();

  // 会话启动清理上一会话遗留的统计快照 HTML(D7:临时文件不长期堆积)。
  cleanupOldReports();

  const agent = await createTerminalAgent();
  const { provider, apiKey } = resolveLLMCredentials(agent.state.model.provider);
  if (!apiKey) {
    printMissingLLMKey(provider);
    console.log("");
  }

  let authenticated = false;

  // 4. 状态标记：是否正在处理中
  let waiting = false;

  // ─── Agent 事件订阅 ─────────────────────────────────
  // agent.subscribe()：注册事件监听器
  // Agent 会发出各种事件：消息开始、消息结束、Agent 结束等
  let accumulatedContent = "";  // 累积助手回复内容（用于流式输出）

  agent.subscribe((event) => {
    // DEBUG: 打印所有事件类型
    if (process.env.DEBUG_AGENT) {
      console.log(`[DEBUG] event: ${event.type}`, JSON.stringify(redactDebugValue(event)).slice(0, 200));
    }

    // 事件：助手消息内容更新（流式输出）
    if (event.type === "message_update" && event.message?.role === "assistant") {
      const texts = event.message.content
        ?.filter((c: any) => c.type === "text")
        ?.map((c: any) => c.text) || [];

      if (texts.length > 0) {
        const newContent = texts.join("\n");
        if (newContent.length > accumulatedContent.length) {
          accumulatedContent = newContent;
        }
      }
    }

    // 事件：Agent 处理结束 - 打印累积的内容
    if (event.type === "agent_end") {
      if (agent.state.error) {
        printAgentFailure(agent.state.error, provider);
      } else if (accumulatedContent) {
        process.stdout.write(`\n\n助手> ${accumulatedContent}\n`);
      }
      accumulatedContent = "";
      waiting = false;
      console.log("");      // 空一行
      // 用 setImmediate 延迟显示提示符，确保消息先打印出来
      setImmediate(() => {
        rl.prompt();
      });
    }
  });

  // ─── 入口登录态提示 ─────────────────────────────────
  // 进 REPL 前探一次登录态。非阻塞:不自动跳浏览器、不硬挡进入。
  // 对标 Claude Code —— 未登录只在入口提示,由用户主动 /login。
  try {
    const status = await checkLoginStatus();
    if (status.authenticated === true) {
      authenticated = true;
      console.log("✅ 已登录。");
    } else {
      const reason = status.reason === "invalid" ? "本地登录已失效或已过期" : "当前未登录";
      console.log(`⚠️  ${reason}。输入 /login 登录后再操作。`);
    }
  } catch {
    console.log("ℹ️  暂时无法校验登录态(server 未启动?)。需要时输入 /login 登录。");
  }
  console.log("");

  // ─── 创建 readline 接口 ─────────────────────────────
  // createInterface()：创建一个读取行的接口
  // { input, output }：指定输入源和输出目标
  // prompt: "你> "：用户输入前显示的提示符
  const rl = readline.createInterface({ input, output, prompt: "你> " });

  // 显示第一次提示符
  rl.prompt();

  // ─── 监听用户输入 ─────────────────────────────────
  // rl.on("line", callback)：每输入一行就触发一次
  rl.on("line", async (line) => {
    // .trim()：去掉首尾空白
    const message = line.trim();

    // 空行：直接显示提示符，不做处理
    if (!message) {
      rl.prompt();
      return;  // 提前返回，不执行后面的代码
    }

    // 退出命令
    // ["退出", "exit", "quit"].includes()：检查数组是否包含某个值
    // .toLowerCase()：转小写（不区分大小写）
    if (["退出", "exit", "quit"].includes(message.toLowerCase())) {
      rl.close();  // 关闭 readline 接口
      return;
    }

    if (message.toLowerCase() === "/login") {
      try {
        await ensureLoggedIn();
        authenticated = true;
        console.log("✅ 登录成功。");
      } catch (error) {
        const detail = error instanceof Error ? error.message : String(error);
        console.log(`\n助手> 登录失败：${detail}`);
      }
      console.log("");
      rl.prompt();
      return;
    }

    if (message.toLowerCase() === "/logout") {
      const result = await logoutCurrentSession();
      authenticated = false;
      if (result.revoked) {
        console.log("✅ 已登出:本地 token 已清除,server token 已吊销。");
      } else if (result.hadToken) {
        console.log("✅ 已清除本地 token。server 端吊销未确认,旧 token 可能需等 TTL 过期。");
      } else {
        console.log("✅ 当前没有本地 token。");
      }
      console.log("需要继续操作时,请输入 /login 重新登录。");
      rl.prompt();
      return;
    }

    // /help 或"你能做什么":重打印能力卡片(复用 capability_card.ts 正源)。
    // 放在登录态校验之前——查看能力清单不需要登录。
    if (isHelpRequest(message)) {
      console.log("");
      console.log(capabilityCard());
      console.log("");
      rl.prompt();
      return;
    }

    // 正在处理中：拒绝新输入
    if (waiting) {
      console.log("正在处理中，请稍候...");
      return;
    }

    if (!authenticated) {
      try {
        const status = await checkLoginStatus();
        if (status.authenticated === true) {
          authenticated = true;
        } else {
          const reason = status.reason === "invalid" ? "本地登录已失效或已过期" : "当前未登录";
          console.log(`\n助手> ${reason}。请输入 /login 完成登录后再继续。`);
          console.log("");
          rl.prompt();
          return;
        }
      } catch (error) {
        const detail = error instanceof Error ? error.message : String(error);
        console.log(`\n助手> 无法校验登录态：${detail}`);
        console.log("请确认 server 已启动,或稍后输入 /login 重试。");
        console.log("");
        rl.prompt();
        return;
      }
    }

    if (!resolveLLMCredentials(provider).apiKey) {
      console.log("");
      printMissingLLMKey(provider);
      console.log("");
      rl.prompt();
      return;
    }

    // 5. 调用 Agent 处理用户消息
    waiting = true;  // 标记为处理中

    try {
      // agent.prompt()：发送消息给 Agent，等待处理
      await agent.prompt({
        role: "user",           // 消息角色：用户
        content: message,       // 消息内容
        timestamp: Date.now()   // 时间戳（毫秒）
      });
    } catch (error) {
      // 捕获异常
      // instanceof Error：检查 error 是不是 Error 类型
      // 是的话取 error.message，不是的话转成字符串
      const detail = error instanceof Error ? error.message : String(error);
      printAgentFailure(detail, provider);

      accumulatedContent = "";
      waiting = false;
      console.log("");
      rl.prompt();
    }
  });

  // ─── 监听关闭事件 ─────────────────────────────────
  // readline 接口关闭时（用户输入"退出"或 Ctrl+C）
  rl.on("close", () => {
    console.log("\n会话已结束。再见！👋");
    process.exit(0);  // 退出程序，0 表示正常退出
  });
}

// ─── 启动程序 ─────────────────────────────────────────
// 调用 main()，捕获任何未处理的异常
main().catch((error) => {
  // console.error()：输出到标准错误（通常也是终端，但语义上是错误信息）
  console.error(`启动失败：${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);  // 退出程序，1 表示异常退出
});
