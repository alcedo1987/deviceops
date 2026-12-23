// Development only. Go still authorizes every session and document.
// Only explicit JS/CSS paths may be replaced after the corresponding Go 200.
import http from "node:http";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const assets = new Map([
  ["/dashboard/recovery-preview/app.js", "recovery_preview/app.js"],
  ["/dashboard/recovery-preview/app.css", "recovery_preview/app.css"],
  ["/setup/assets/setup.js", "setup_static/setup.js"],
  ["/setup/assets/setup.css", "setup_static/setup.css"],
  ...["board.js", "board.css", "portal.js", "portal.css"].map(n => ["/ui/" + n, "portal/" + n]),
]);

export function devServer(origin, root = new URL("./dist/", import.meta.url)) {
  const upstream = new URL(origin);
  if (!/^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/.test(origin) || upstream.origin !== origin)
    throw Error("DEVICEOPS_DEV_ORIGIN must be http://127.0.0.1:PORT");
  const server = http.createServer((req, res) => {
    const host = "127.0.0.1:" + server.address().port;
    const reject = code => { if (!res.headersSent) res.writeHead(code); res.end(); };
    if (req.headers.host !== host || upstream.host === host || !/^\/(?!\/)/.test(req.url) ||
        (req.headers.origin && req.headers.origin !== "http://" + host) ||
        !["none","same-origin",undefined].includes(req.headers["sec-fetch-site"])) return reject(403);
    const headers = { ...req.headers, "accept-encoding": "identity", connection: "close" };
    for (const key of Object.keys(headers)) {
      if (key.startsWith("x-forwarded-") || ["forwarded","upgrade","proxy-authorization"].includes(key)) delete headers[key];
    }
    const proxy = http.request({ hostname:"127.0.0.1", port:upstream.port, method:req.method,
      path:req.url, headers }, async reply => {
      const file = req.method === "GET" && reply.statusCode === 200 && assets.get(req.url);
      if (!file) {
        res.writeHead(reply.statusCode,reply.headers);
        reply.pipe(res);
        return;
      }
      reply.resume();
      try {
        const bytes = await readFile(new URL(file,root));
        res.writeHead(200, { "content-type": reply.headers["content-type"], "cache-control":"no-store",
          "x-content-type-options":"nosniff" });
        res.end(bytes);
      } catch { reject(503); }
    });
    proxy.on("error", () => reject(502));
    res.on("close", () => proxy.destroy());
    req.pipe(proxy);
  });
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const server = devServer(process.env.DEVICEOPS_DEV_ORIGIN);
  server.listen(5173, "127.0.0.1", () => console.log("http://127.0.0.1:5173/dashboard/"));
}
