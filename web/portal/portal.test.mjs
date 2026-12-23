import { test } from "node:test";
import assert from "node:assert/strict";
import { pollBoard, stateName } from "./board.mjs";
import { requestBoard } from "./share.mjs";

test("share confirmation sends only a whitelisted page to the authenticated browser route", async () => {
  const token = "ab".repeat(32);
  const path = "/dashboard/p2p?grant=" + token;
  const link = await requestBoard("p2p", async (url, init) => {
    assert.equal(url, "/dashboard/share-request");
    assert.equal(init.method, "POST");
    assert.equal(init.credentials, "same-origin");
    assert.equal(init.redirect, "error");
    assert.deepEqual(JSON.parse(init.body), {page:"p2p"});
    assert.equal(init.headers.Authorization, undefined);
    return Response.json({url:path});
  });
  assert.equal(link, path);
});
test("share failure or a mismatched destination cannot navigate", async () => {
  for (const url of ["", "https://outside.invalid", "/dashboard/?grant=xx", "/dashboard/p2p?grant=xx&next=offsite"])
    await assert.rejects(requestBoard("p2p", async () => Response.json({url})));
  await assert.rejects(requestBoard("bandwidth", assert.fail));
  for (const status of [401,403,503]) await assert.rejects(requestBoard("tasks", async () => new Response(null, {status})));
});
test("live board retains filters, drops grants and stops on revocation or expiry", async () => {
  for (const status of [401,403,404]) {
    const updates = [], queue = [];
    let count = 0;
    const stop = pollBoard(new URL("https://example.test/dashboard/p2p?from=1&to=2&grant=spent"), x => updates.push(x),
      async (url, init) => {
        assert.equal(url, "/dashboard/p2p?from=1&to=2");
        assert.equal(init.redirect, "error");
        return ++count === 1 ? Response.json({page:"p2p",data:{}}) : new Response(null,{status});
      }, (fn, delay) => { assert.equal(delay,10000); queue.push(fn); });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(updates[0].board.page, "p2p");
    await queue.shift()();
    assert.deepEqual(updates.at(-1), {error:status});
    assert.equal(queue.length,0);
    stop();
  }
});
test("board release states include operator handoff and unknown future states", () => {
  for (const [status, label] of Object.entries({needs_attended:"需人工接管",installing:"安装中",installed:"已安装",install_failed:"安装失败",downloading:"下载中",future:"future"}))
    assert.equal(stateName(status),label);
});
