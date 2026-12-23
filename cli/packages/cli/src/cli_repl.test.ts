import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";

function openREPL(t: TestContext, env: NodeJS.ProcessEnv = {}) {
  const dir = mkdtempSync(join(tmpdir(), "deviceops-cli-test-"));
  const token = join(dir, ".deviceops", "token");
  const preload = `
    import fs from "node:fs";
    import os from "node:os";
    import { syncBuiltinESMExports } from "node:module";
    const exists = fs.existsSync;
    fs.existsSync = path => !String(path).endsWith("/.env") && !String(path).endsWith("\\\\.env") && exists(path);
    os.homedir = os.tmpdir = () => process.env.DEVICEOPS_CLI_TEST_DIR;
    syncBuiltinESMExports();
    globalThis.fetch = async (input, init) => {
      const { pathname } = new URL(input);
      if (new Headers(init?.headers).get("Authorization") !== "Bearer synthetic-login") {
        throw new Error("Unexpected HTTP request");
      }
      if (pathname === "/api/v1/auth/whoami" && init.method === "GET") return new Response();
      if (pathname === "/api/v1/auth/logout" && init.method === "POST") return new Response();
      throw new Error("Unexpected HTTP request");
    };
    const { Agent } = await import(${JSON.stringify(import.meta.resolve("@mariozechner/pi-agent-core"))});
    const prompt = Agent.prototype.prompt;
    Agent.prototype.prompt = function (message) {
      console.log("[fixture] agent.prompt");
      if (message.content === "触发异常") {
        delete process.env.LLM_API_KEY;
        throw new Error("合成认证异常");
      }
      if (message.content === "触发流异常") {
        this.streamFn = (_model, _context, options) => { throw new Error("合成网络异常 " + options.apiKey); };
        return prompt.call(this, message);
      }
      throw new Error("Unexpected agent.prompt");
    };
  `;
  const cli = fileURLToPath(new URL("./index.js", import.meta.url));
  const child = spawn(process.execPath, ["--import", "data:text/javascript," + encodeURIComponent(preload), cli], {
    env: { DEVICEOPS_CLI_TEST_DIR: dir, DEVICEOPS_API_BASE_URL: "http://127.0.0.1:1", ...env },
    stdio: "pipe",
  });
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk) => { stdout += chunk; });
  child.stderr.on("data", (chunk) => { stderr += chunk; });
  const closed = once(child, "close");
  t.after(() => {
    child.kill();
    rmSync(dir, { recursive: true, force: true });
  });

  function readPrompt(line?: string): Promise<string> {
    return new Promise((resolve, reject) => {
      const start = stdout.length;
      const timeout = setTimeout(() => done(new Error(`Timed out waiting for prompt\n${stdout}\n${stderr}`)), 8_000);
      const exit = () => done(new Error(`CLI exited before prompting\n${stdout}\n${stderr}`));
      function done(error?: Error) {
        clearTimeout(timeout);
        child.stdout.off("data", read);
        child.off("close", exit);
        if (error) reject(error);
        else resolve(stdout.slice(start));
      }
      function read() {
        if (stdout.slice(start).endsWith("你> ")) done();
      }
      child.stdout.on("data", read);
      child.once("close", exit);
      if (line !== undefined) child.stdin.write(line + "\n");
    });
  }

  return {
    readPrompt,
    token,
    seedToken() {
      mkdirSync(join(dir, ".deviceops"));
      writeFileSync(token, "synthetic-login");
    },
    async exit(line = "退出") {
      child.stdin.end(line + "\n");
      assert.deepEqual(await closed, [0, null]);
      assert.equal(stderr, "");
      assert.match(stdout, /会话已结束/);
      return stdout;
    },
  };
}

test("REPL 先检查登录态，再拦截无 Key 的自然语言，内置命令可用", async (t) => {
  const repl = openREPL(t, { LLM_API_KEY: "  ", OPENROUTER_API_KEY: "  ", OPENAI_API_KEY: "unrelated-provider" });

  const startup = await repl.readPrompt();
  assert.match(startup, /LLM_PROVIDER=openrouter 缺少 LLM API Key/);
  assert.match(startup, /LLM_API_KEY 或 OPENROUTER_API_KEY/);
  assert.match(await repl.readPrompt("查看设备状态"), /当前未登录。请输入 \/login/);
  assert.match(await repl.readPrompt("/help"), /能做什么/);
  assert.match(await repl.readPrompt("你能做什么"), /能做什么/);
  assert.equal(await repl.readPrompt(""), "你> ");

  repl.seedToken();
  assert.match(await repl.readPrompt("/login"), /登录成功/);
  const blocked = await repl.readPrompt("查看设备状态");
  assert.match(blocked, /LLM_PROVIDER=openrouter 缺少 LLM API Key/);
  assert.match(blocked, /LLM_API_KEY 或 OPENROUTER_API_KEY.*LLM_BASE_URL/);
  assert.match(blocked, /\/help、\/login、\/logout 和 退出/);

  assert.match(await repl.readPrompt("/logout"), /已登出/);
  assert.equal(existsSync(repl.token), false);
  assert.match(await repl.readPrompt("再次查看设备状态"), /当前未登录。请输入 \/login/);
  assert.doesNotMatch(await repl.exit(), /\[fixture\] agent\.prompt/);
});

test("只设 LLM_API_KEY 不报警，Agent 异常与 agent_end 错误都恢复 REPL", async (t) => {
  const repl = openREPL(t, { LLM_PROVIDER: "openai", LLM_MODEL: "gpt-4o-mini", LLM_API_KEY: " synthetic-test-key " });
  repl.seedToken();
  const startup = await repl.readPrompt();
  assert.doesNotMatch(startup, /缺少 LLM API Key/);
  assert.match(startup, /已登录/);

  const streamedError = await repl.readPrompt("触发流异常");
  assert.match(streamedError, /处理失败：合成网络异常 \[REDACTED\]/);
  assert.match(streamedError, /LLM_API_KEY 或 OPENAI_API_KEY/);
  assert.doesNotMatch(streamedError, /synthetic-test-key/);

  const thrownError = await repl.readPrompt("触发异常");
  assert.match(thrownError, /处理失败：合成认证异常/);
  assert.match(thrownError, /LLM_API_KEY 或 OPENAI_API_KEY/);

  const blocked = await repl.readPrompt("查看设备状态");
  assert.match(blocked, /LLM_PROVIDER=openai 缺少 LLM API Key/);
  assert.doesNotMatch(blocked, /\[fixture\] agent\.prompt/);
  await repl.exit("quit");
});
