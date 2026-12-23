import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { devServer } from "./dev.mjs";

test("development mode only accepts an explicit loopback backend", () => {
  for (const host of ["http://localhost:8080","https://example.invalid","http://127.0.0.1:8080/api","http://u@127.0.0.1:80"])
    assert.throws(() => devServer(host));
});

test("development assets require upstream success and preserve browser and API restrictions", async t => {
  const start = async server => {
    server.listen(0, "127.0.0.1");
    await once(server,"listening");
    t.after(() => {server.closeAllConnections(); server.close();});
    return "http://127.0.0.1:" + server.address().port;
  };
  let allowed = false;
  const base = await start(createServer((req,res) => {
    res.writeHead(allowed ? 200 : 401, {"Content-Type":"text/javascript"});
    res.end(req.headers["x-forwarded-host"] || "from Go");
  }));
  const dev = await start(devServer(base, new URL("./",import.meta.url)));
  assert.equal((await fetch(dev + "/ui/board.css")).status,401);
  allowed = true;
  const css = await fetch(dev + "/ui/board.css");
  assert.equal(css.status,200);
  assert.notEqual(await css.text(),"from Go");
  assert.equal(await (await fetch(dev + "/api/v1/example",{headers:{"X-Forwarded-Host":"invalid"}})).text(),"from Go");
  assert.equal((await fetch(dev + "/api",{headers:{Origin:"http://outside.invalid"}})).status,403);
});
