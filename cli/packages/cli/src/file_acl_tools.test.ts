import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { createDeviceManagementTools } from "@terminal-agent/tools";
import { createTerminalAgent } from "./agent.js";
import { prepareIntelligence } from "./intelligence.js";
import { SYSTEM_PROMPT } from "./prompts.js";

function tool(name: string) {
  const t = createDeviceManagementTools().find(entry => entry.name === name);
  assert.ok(t, name);
  return t;
}

type RequestCall = { url: URL; method: string; body: RequestInit["body"] };

function capture(t: TestContext, reply: (request: RequestCall) => Response) {
  const calls: RequestCall[] = [];
  t.mock.method(globalThis, "fetch", async (url: string | URL, init?: RequestInit) => {
    const request = { url: new URL(url), method: init?.method || "GET", body: init?.body };
    calls.push(request);
    return reply(request);
  });
  return calls;
}

async function packageFixture(t: TestContext) {
  const directory = await mkdtemp(join(tmpdir(), "acl-tools-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const file = join(directory, "fixture.zip");
  await writeFile(file, "synthetic bytes");
  return file;
}

function assertAPIRejection(output: any, status: number, code: string, reason: string) {
  assert.deepEqual(output.details, { ok: false, status, code });
  assert.ok(output.content[0].text.includes(reason));
  assert.ok(output.content[0].text.includes(`HTTP ${status}`));
}

test("file ACL tools are unique in the human registry and absent from the intelligence agent", async () => {
  const expected = ["list_files", "get_file", "upload_package", "release_create",
    "create_bootstrap_link", "list_bootstrap_links", "revoke_bootstrap_link"];
  const human = await createTerminalAgent({ maxSkillsInPrompt: 0 });
  const names = human.state.tools.map(t => t.name);
  for (const name of expected) assert.equal(names.filter(x => x === name).length, 1, name);
  assert.equal(new Set(names).size, names.length);
  assert.ok(expected.every(name => SYSTEM_PROMPT.includes(name)));
  const { tools } = prepareIntelligence("http://127.0.0.1:18700", "intelligence1_" + "a".repeat(64));
  const agent = await createTerminalAgent(undefined, tools);
  assert.deepEqual(agent.state.tools.map(t => t.name), ["read_device_summary"]);
});

test("file catalog keeps the server's ACL metadata, count and page", async t => {
  const row = { file_id: "id-01", file_name: "fixture.zip", file_type: "system",
    scope_mode: "restricted", scope_key: "site", scope_value: "A" };
  const page = { files: [row], total: 45, page: 2, page_size: 5 };
  const calls = capture(t, req => Response.json(req.url.pathname.endsWith("/id-01") ? row : page));
  const list = await tool("list_files").execute("fixture", { file_type: "system", page: 2, page_size: 5 });
  const detail = await tool("get_file").execute("fixture", { file_id: "id-01" });
  assert.deepEqual(list.details, { ok: true, data: page });
  assert.deepEqual(detail.details, { ok: true, data: row });
  assert.deepEqual(calls.map(c => [c.method, c.url.pathname]), [["GET", "/api/v1/files"], ["GET", "/api/v1/files/id-01"]]);
  assert.deepEqual(Object.fromEntries(calls[0].url.searchParams), { file_type: "system", page: "2", page_size: "5" });
  for (const id of ["../releases", "id/download", "x?scope=other", "%2f"]) {
    assert.equal((await tool("get_file").execute("fixture", { file_id: id })).details.ok, false);
  }
  assert.equal(calls.length, 2);
});

test("file catalog forwards 403 and the same 404 for missing or invisible file IDs", async t => {
  const calls = capture(t, c => c.url.pathname === "/api/v1/files"
    ? Response.json({ error: "FORBIDDEN", message: "账号没有当前标签授权" }, { status: 403 })
    : Response.json({ error: "FILE_NOT_FOUND", message: "文件不存在" }, { status: 404 }));
  assertAPIRejection(await tool("list_files").execute("fixture", {}), 403, "FORBIDDEN", "账号没有当前标签授权");
  for (const id of ["missing", "invisible"]) {
    assertAPIRejection(await tool("get_file").execute("fixture", { file_id: id }), 404, "FILE_NOT_FOUND", "文件不存在");
  }
  assert.equal(calls.length, 3);
});

test("upload preview never reads a missing file and does not call the API", async t => {
  const dir = await mkdtemp(join(tmpdir(), "acl-preview-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const calls = capture(t, () => Response.json({}, { status: 500 }));
  const input = { file_path: join(dir, "not-present.zip"), scope_mode: "restricted", scope_key: "site", scope_value: "A" };
  for (const confirm of [undefined, false, "true"]) {
    const output = await tool("upload_package").execute("fixture", { ...input, confirm });
    assert.equal(output.details.preview, true);
    assert.deepEqual(output.details.payload, { ...input, file_type: "system" });
  }
  const compat = await tool("upload_package").execute("fixture", { file_path: input.file_path });
  assert.equal(compat.details.preview, true);
  assert.equal(Object.hasOwn(compat.details.payload, "scope_mode"), false);
  assert.equal(calls.length, 0);
});

test("upload rejects partial or ambiguous scope before preview and before confirm", async t => {
  const calls = capture(t, () => Response.json({}, { status: 500 }));
  const variants = [
    { scope_mode: "restricted", scope_key: "site" },
    { scope_mode: "restricted", scope_value: "A" },
    { scope_mode: "restricted", scope_key: " site", scope_value: "A" },
    { scope_key: "site", scope_value: "A" },
    { scope_mode: "global_shared", scope_key: "site", scope_value: "A" },
    { scope_mode: "unknown" }
  ];
  for (const params of variants) for (const confirm of [undefined, true]) {
    const output = await tool("upload_package").execute("fixture", { file_path: "/synthetic/fixture.zip", confirm, ...params });
    assert.equal(output.details.ok, false);
    assert.match((output.content[0] as any).text, /scope_key|scope_mode/);
  }
  assert.equal(calls.length, 0);
});

for (const mode of ["restricted", "global_shared", "legacy_global", undefined] as const) {
  test(`confirmed upload preserves multipart scope ${mode ?? "omitted"}`, async t => {
    const path = await packageFixture(t);
    const response = { file_id: "new-id", file_name: "fixture.zip", file_type: "system", file_size: 15,
      scope_mode: mode ?? "legacy_global", ...(mode === "restricted" ? { scope_key: "site", scope_value: "院区 A" } : {}) };
    const calls = capture(t, () => Response.json(response, { status: 201 }));
    const input = { file_path: path, confirm: true,
      ...(mode ? { scope_mode: mode } : {}),
      ...(mode === "restricted" ? { scope_key: "site", scope_value: "院区 A" } : {}) };
    const output = await tool("upload_package").execute("fixture", input);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].method, "POST");
    assert.equal(calls[0].url.pathname, "/api/v1/files/upload");
    const form = calls[0].body;
    assert.ok(form instanceof FormData);
    assert.equal(form.get("file_type"), "system");
    assert.equal(form.get("scope_mode"), mode ?? null);
    assert.equal(form.get("scope_key"), mode === "restricted" ? "site" : null);
    assert.equal(form.get("scope_value"), mode === "restricted" ? "院区 A" : null);
    const file = form.get("file");
    assert.ok(file instanceof File);
    assert.equal(file.name, "fixture.zip");
    assert.equal(await file.text(), "synthetic bytes");
    assert.deepEqual(output.details, { ok: true, data: response });
    assert.match((output.content[0] as any).text, mode === "restricted" ? /仅可绑定/ : /create_bootstrap_link/);
  });
}

test("upload forwards server reasons for 400 and 403 with scope guidance", async t => {
  const path = await packageFixture(t);
  let status = 400;
  let code = "INVALID_FILE_SCOPE";
  let reason = "文件分区无效";
  const calls = capture(t, () => Response.json({ error: code, message: reason }, { status }));
  for (let i = 0; i < 2; i++) {
    const output = await tool("upload_package").execute("fixture", { file_path: path, confirm: true });
    assertAPIRejection(output, status, code, reason);
    assert.match((output.content[0] as any).text, /scope_mode=restricted.*scope_key.*scope_value/);
    status = 403; code = "FORBIDDEN"; reason = "未获该文件分区授权";
  }
  assert.equal(calls.length, 2);
});

test("release preview sends nothing and preserves the server's 400, 403 and 404 decisions", async t => {
  let status = 400;
  let code = "INVALID_FILE_TYPE";
  let reason = "file_type 与已登记文件不一致";
  const calls = capture(t, () => Response.json({ error: code, message: reason }, { status }));
  const input = { name: "fixture", file_id: "fixture-01", file_type: "system", target_type: "label", target_value: "site=A" };
  const preview = await tool("release_create").execute("fixture", input);
  assert.equal(preview.details.preview, true);
  assert.equal(calls.length, 0);
  for (const row of [[400, "INVALID_FILE_TYPE", "file_type 与已登记文件不一致"],
    [403, "FORBIDDEN", "文件分区或调用者范围未覆盖全部发布目标"],
    [404, "FILE_NOT_FOUND", "文件不存在"]] as const) {
    [status, code, reason] = row;
    assertAPIRejection(await tool("release_create").execute("fixture", { ...input, confirm: true }), status, code, reason);
  }
  assert.equal(calls.length, 3);
  for (const c of calls) {
    assert.equal(c.method, "POST");
    assert.equal(c.url.pathname, "/api/v1/releases");
    const body = JSON.parse(c.body as string);
    assert.equal(body.file_id, input.file_id);
    assert.equal(body.file_type, input.file_type);
    assert.deepEqual(body.target, { type: "label", value: "site=A" });
  }
});

test("bootstrap create, list and revoke keep their existing contract and guard", async t => {
  let denied = false;
  const calls = capture(t, c => {
    if (c.method === "GET") return Response.json({ bootstrap_links: [], total: 0 });
    if (c.url.pathname.endsWith("/revoke")) return Response.json({ revoked: true });
    return denied
      ? Response.json({ error: "FORBIDDEN", message: "装机引导不能绑定分区文件" }, { status: 403 })
      : Response.json({ bootstrap_url: "http://127.0.0.1/bootstrap/fixture", link: { id: "link-01" } }, { status: 201 });
  });
  const create = tool("create_bootstrap_link"), revoke = tool("revoke_bootstrap_link");
  assert.equal((await create.execute("fixture", { installer_key_id: "key-01", confirm: true })).details.ok, false);
  const createBody = { installer_key_id: "key-01", server_host: "fixture.test", file_id: "file-01" };
  assert.equal((await create.execute("fixture", createBody)).details.preview, true);
  assert.equal((await revoke.execute("fixture", { link_id: "link-01" })).details.preview, true);
  assert.equal(calls.length, 0);
  assert.equal((await create.execute("fixture", { ...createBody, confirm: true })).details.ok, true);
  assert.deepEqual(JSON.parse(calls[0].body as string), createBody);
  denied = true;
  const deniedResult = await create.execute("fixture", { ...createBody, file_id: "restricted", confirm: true });
  assert.match((deniedResult.content[0] as any).text, /装机引导不能绑定分区文件.*HTTP 403/);
  assert.equal((await tool("list_bootstrap_links").execute("fixture", {})).details.ok, true);
  assert.equal((await revoke.execute("fixture", { link_id: "link-01", confirm: true })).details.ok, true);
  assert.deepEqual(calls.map(c => [c.method, c.url.pathname]), [
    ["POST", "/api/v1/ops/bootstrap-links"], ["POST", "/api/v1/ops/bootstrap-links"],
    ["GET", "/api/v1/ops/bootstrap-links"], ["POST", "/api/v1/ops/bootstrap-links/link-01/revoke"]
  ]);
});
