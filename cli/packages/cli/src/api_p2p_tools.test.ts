import assert from "node:assert/strict";
import { test } from "node:test";
import { createApiP2PTools, createApiP2PWriteTools, createApiReadTools, createApiActionTools, createApiAuthTools } from "@terminal-agent/tools";

// ADR-20260613-02 S1:chat P2P 只读工具应暴露 4 个工具,各有名字与 parameters。
test("createApiP2PTools exposes the 4 read-only p2p tools", () => {
  const tools = createApiP2PTools();
  const names = tools.map((t) => t.name).sort();
  assert.deepEqual(names, ["device_grouping", "p2p_policy_list", "p2p_policy_resolve", "p2p_report"]);
  for (const tool of tools) {
    assert.ok(typeof tool.name === "string" && tool.name.length > 0, "tool has name");
    assert.ok(tool.parameters, `tool ${tool.name} has parameters schema`);
    assert.ok(typeof tool.execute === "function", `tool ${tool.name} has execute`);
  }
});

// 这 4 个工具必须与既有 device/action/auth 工具同被 chat 装配(名字不冲突、可聚合)。
test("p2p tools coexist with existing chat tools without name clash", () => {
  const all = [
    ...createApiReadTools(),
    ...createApiActionTools(),
    ...createApiAuthTools(),
    ...createApiP2PTools()
  ];
  const names = all.map((t) => t.name);
  assert.equal(new Set(names).size, names.length, "no duplicate tool names across chat tool set");
  // P2P 工具确实进了总集
  for (const n of ["p2p_report", "p2p_policy_resolve", "device_grouping"]) {
    assert.ok(names.includes(n), `chat tool set includes ${n}`);
  }
});

// 端点正确性:p2p_report 命中 /api/v1/reports/p2p(注入假 fetch 拦截 URL)。
test("p2p_report hits /api/v1/reports/p2p with from/to/label query", async () => {
  const tools = createApiP2PTools();
  const report = tools.find((t) => t.name === "p2p_report")!;

  const orig = globalThis.fetch;
  let calledURL = "";
  globalThis.fetch = (async (input: any) => {
    calledURL = String(input);
    return {
      ok: true,
      status: 200,
      text: async () => JSON.stringify({ p2p_hit_rate: 0.5 })
    } as Response;
  }) as unknown as typeof fetch;

  try {
    const res: any = await report.execute("call-1", {
      from: "2026-06-01T00:00:00Z",
      to: "2026-06-02T00:00:00Z",
      label_key: "客户",
      label_value: "医院A"
    });
    assert.equal(res.details.ok, true);
    assert.ok(calledURL.includes("/api/v1/reports/p2p"), `url should hit reports/p2p: ${calledURL}`);
    assert.ok(calledURL.includes("from="), "url carries from");
    assert.ok(decodeURIComponent(calledURL).includes("label.客户="), "url carries label.客户");
  } finally {
    globalThis.fetch = orig;
  }
});

// ════════════════════════════════════════════════════════════
// S2 写工具:3 个 + confirm 护栏 + 端点正确性
// ════════════════════════════════════════════════════════════

test("createApiP2PWriteTools exposes the 3 write tools with confirm param", () => {
  const tools = createApiP2PWriteTools();
  const names = tools.map((t) => t.name).sort();
  assert.deepEqual(names, ["grouping_batch_label", "p2p_policy_create", "release_create"]);
  for (const tool of tools) {
    const props = (tool.parameters as any).properties || {};
    assert.ok("confirm" in props, `${tool.name} 必须有 confirm 护栏参数`);
  }
});

// 护栏:confirm 不填/false 时绝不发请求(注入会抛错的 fetch,被调用即失败)。
test("write tools do NOT call fetch without confirm=true (preview only)", async () => {
  const tools = createApiP2PWriteTools();
  const orig = globalThis.fetch;
  let called = false;
  globalThis.fetch = (async () => {
    called = true;
    throw new Error("fetch should not be called in preview mode");
  }) as unknown as typeof fetch;
  try {
    for (const t of tools) {
      const res: any = await t.execute("c", {
        key: "客户", value: "医院A",
        name: "p", file_id: "f1", file_type: "firmware", target_type: "all"
      });
      assert.equal(called, false, `${t.name} 在无 confirm 时不应发请求`);
      assert.equal(res.details.preview, true, `${t.name} 应返回预览`);
    }
  } finally {
    globalThis.fetch = orig;
  }
});

// 端点正确性:confirm=true 时各写工具命中正确 POST 路径。
test("write tools hit correct POST endpoints when confirm=true", async () => {
  const cases: { tool: string; input: any; path: string }[] = [
    { tool: "grouping_batch_label", input: { key: "客户", value: "医院A", device_ids: ["d1"], confirm: true }, path: "/api/v1/ops/grouping/batch-label" },
    { tool: "p2p_policy_create", input: { name: "禁蜂窝", cellular_seeding_enabled: false, selector_key: "客户", selector_value: "医院A", confirm: true }, path: "/api/v1/ops/p2p/policies" },
    { tool: "release_create", input: { name: "v2", file_id: "f1", file_type: "firmware", target_type: "label", target_value: "客户=医院A", confirm: true }, path: "/api/v1/releases" }
  ];
  const tools = createApiP2PWriteTools();
  for (const c of cases) {
    const tool = tools.find((t) => t.name === c.tool)!;
    const orig = globalThis.fetch;
    let calledURL = "";
    let method = "";
    globalThis.fetch = (async (input: any, init: any) => {
      calledURL = String(input);
      method = init?.method || "";
      return { ok: true, status: 200, text: async () => JSON.stringify({ id: 1 }) } as Response;
    }) as unknown as typeof fetch;
    try {
      const res: any = await tool.execute("c", c.input);
      assert.equal(res.details.ok, true, `${c.tool} 应成功`);
      assert.ok(calledURL.includes(c.path), `${c.tool} 应命中 ${c.path}: ${calledURL}`);
      assert.equal(method, "POST", `${c.tool} 应为 POST`);
    } finally {
      globalThis.fetch = orig;
    }
  }
});

test("p2p_report uses account scope when labels are omitted and does not drop partial selectors", async () => {
  const report = createApiP2PTools().find((t) => t.name === "p2p_report")!;
  const originalFetch = globalThis.fetch;
  const requests: URL[] = [];
  globalThis.fetch = async (input) => {
    requests.push(new URL(String(input)));
    return new Response('{"message":"当前范围不可查看 P2P 监控"}', { status: 403 });
  };
  try {
    const omitted = await report.execute("scope", {});
    assert.equal(requests.length, 1);
    assert.equal(requests[0].search, "");
    assert.equal(omitted.details.ok, false);
    assert.match(JSON.stringify(omitted.content), /当前范围不可查看/);

    const partial = await report.execute("scope", { label_key: "region" });
    assert.equal(partial.details.ok, false);
    assert.equal(requests.length, 1);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
