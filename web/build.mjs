import { build } from "esbuild";
import { fileURLToPath } from "node:url";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { catalog } from "./catalog.mjs";
import { caseSpecification } from "./case-catalog.mjs";

import { releaseSpecification } from "./release-catalog.mjs";

import { specification as shadowSpecification } from "./shadow-catalog.mjs";

import { surfaceCatalog as multiEntryCatalog } from "./multi-entry-client.mjs";

const destination = new URL("./dist/recovery_preview/", import.meta.url);
const setupDestination = new URL("./dist/setup_static/", import.meta.url);
const options = {
  absWorkingDir: fileURLToPath(new URL(".", import.meta.url)),
  bundle: true, minify: true, write: false, metafile: true, format: "iife", jsx: "automatic", target: ["chrome120", "safari18"],
  define: { "process.env.NODE_ENV": '"production"' }, legalComments: "inline",
  loader: { ".woff2": "dataurl", ".woff": "dataurl", ".svg": "dataurl" },
};
const [built, setup] = await Promise.all([
  build({ ...options, entryPoints: ["app.jsx"], outfile: "app.js" }),
  build({ ...options, entryPoints: ["setup-entry.jsx"], outfile: "setup.js" }),
]);
const licenses = {
  "@astryxdesign/core": "licenses/astryx.txt", "@astryxdesign/theme-neutral": "node_modules/@astryxdesign/theme-neutral/LICENSE",
  "@stylexjs/stylex": "licenses/stylex.txt", react: "node_modules/react/LICENSE",
  "react-dom": "node_modules/react-dom/LICENSE", "lucide-react": "node_modules/lucide-react/LICENSE", scheduler: "node_modules/scheduler/LICENSE",
  "@formatjs/fast-memoize": "node_modules/@formatjs/fast-memoize/LICENSE.md",
  "@formatjs/icu-messageformat-parser": "node_modules/@formatjs/icu-messageformat-parser/LICENSE.md",
  "@formatjs/icu-skeleton-parser": "node_modules/@formatjs/icu-skeleton-parser/LICENSE.md",
  "intl-messageformat": "node_modules/intl-messageformat/LICENSE.md",
};

// Count only dependencies that contributed bytes after tree shaking.
async function licenseBanner(bundle) {
  const used = new Set();
  for (const output of Object.values(bundle.metafile.outputs)) {
    for (const [path, { bytesInOutput }] of Object.entries(output.inputs)) {
      if (!bytesInOutput || !path.includes("node_modules/")) continue;
      const [scope, child] = path.split("node_modules/").at(-1).split("/");
      const name = scope.startsWith("@") ? scope + "/" + child : scope;
      if (!Object.hasOwn(licenses, name)) throw new Error("Missing third-party notice for " + name);
      used.add(name);
    }
  }
  if (!used.size) return "";
  const groups = new Map();
  for (const [name, path] of Object.entries(licenses)) {
    if (!used.has(name)) continue;
    const text = (await readFile(new URL(path, import.meta.url), "utf8")).trimEnd();
    if (!text) throw new Error("Empty license for " + name);
    if (!groups.has(text)) groups.set(text, []);
    groups.get(text).push(name);
  }
  const notices = [...groups].map(([text, names]) => names.join("\n") + "\n" + text);
  return "/*! Third-party notices\n" + notices.join("\n\n").replaceAll("*/", "* /") + "\n*/\n";
}
const page = await readFile(new URL("./index.html", import.meta.url), "utf8");
await mkdir(destination, { recursive: true });
for (const file of built.outputFiles) {
  const name = file.path.endsWith(".css") ? "app.css" : "app.js";
  const preamble = name === "app.js" ? await licenseBanner(built) : "";
  await writeFile(new URL(name, destination), preamble + file.text);
}
await writeFile(new URL("index.html", destination), page);
await mkdir(setupDestination, { recursive: true });
for (const file of setup.outputFiles) {
  const name = file.path.endsWith(".css") ? "setup.css" : "setup.js";
  const preamble = name === "setup.js" ? await licenseBanner(setup) : "";
  await writeFile(new URL(name, setupDestination), preamble + file.text);
}
await writeFile(new URL("index.html", setupDestination), await readFile(new URL("./setup.html", import.meta.url)));
const catalogs = new URL("./dist/catalogs/", import.meta.url);
await mkdir(catalogs, { recursive: true });
await writeFile(new URL("./catalog.json", catalogs), JSON.stringify(catalog, null, 2) + "\n");
await writeFile(new URL("./cases.catalog.json", catalogs), JSON.stringify(caseSpecification, null, 2) + "\n");

for (const view of ["canary", "catalog"]) {
  await writeFile(new URL("./release-" + view + ".catalog.json", catalogs),
    JSON.stringify(releaseSpecification(view), null, 2) + "\n");
}

await writeFile(new URL("./shadow.catalog.json", catalogs), JSON.stringify(shadowSpecification, null, 2)+"\n");

await writeFile(new URL("./multi-entry.catalog.json", catalogs), JSON.stringify(multiEntryCatalog(), null, 2)+"\n");


// Static documents are compiled here. The server never interpolates user input.
const portal = new URL("./dist/portal/", import.meta.url);
await mkdir(portal, { recursive: true });
const input = name => readFile(new URL("./portal/" + name, import.meta.url), "utf8");
const save = (name, text) => writeFile(new URL(name, portal), text);
for (const name of ["favicon.svg", "favicon.ico", "apple-touch-icon.png"]) {
  await save(name, await readFile(new URL("./portal/" + name, import.meta.url)));
}
const login = await input("login.html");
for (const rejected of [false, true]) {
  await save(rejected ? "login-error.html" : "login.html", login
    .replace("  <!--error-->", rejected ? '  <p class="login-error" id="login-error" role="alert">用户名或口令错误</p>' : "")
    .replace("autofocus", rejected ? 'autofocus aria-describedby="login-error"' : "autofocus"));
}
const returnLink = '<p><a href="/dashboard/">返回控制台</a></p><p>如果此标签页由控制台打开，可以直接关闭此标签页返回原控制台。</p>';
const pages = {
  "share": ["打开只读大屏", '<p>按当前账号的授权范围查看，有效期 15 分钟。请在本人使用的浏览器中确认。</p><button id="share" disabled>确认打开只读大屏</button>'],
  "expired": ["会话已失效", '<p>请<a id="login" href="/login">重新登录</a>，或请分享人重新生成只读链接。</p>'],
  "denied": ["无权访问", '<p>当前账号没有此页面的访问权限。</p><a href="/dashboard/">返回控制台</a>'],
  "remote": ["正在进入远程桌面…", '<p id="rd">正在验证连接。</p>' + returnLink],
  "remote-expired": ["连接凭据无效或已过期", "<p>请回到控制台重新发起远程桌面预检。</p>" + returnLink],
};
for (const [name, [title, body]] of Object.entries(pages)) {
  await save(name + ".html", '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1"><title>' + title + ' · DeviceOps</title>' +
    '<link rel="icon" href="/favicon.ico" type="image/x-icon" sizes="16x16 32x32">' +
    '<link rel="icon" href="/favicon.svg" type="image/svg+xml" sizes="any">' +
    '<link rel="apple-touch-icon" href="/apple-touch-icon.png" sizes="180x180">' +
    '<link rel="stylesheet" href="/ui/portal.css"><script defer src="/ui/portal.js"></script></head>' +
    '<body><main><header>DeviceOps</header><h1>' + title + '</h1>' + body + '<p role="status"></p></main></body></html>\n');
}
await save("board.html", await input("board.html"));
await save("portal.css", await input("portal.css"));
for (const [name, source] of [["board", "board.jsx"], ["portal", "portal.mjs"]]) {
  const bundle = await build({ ...options, entryPoints: ["portal/" + source], outfile: name + ".js" });
  for (const file of bundle.outputFiles) {
    const css = file.path.endsWith(".css");
    const license = css ? "" : await licenseBanner(bundle);
    await save(name + (css ? ".css" : ".js"), license + file.text);
  }
}
