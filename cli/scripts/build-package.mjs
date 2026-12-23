import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const packageDir = process.argv[2];
const root = fileURLToPath(new URL("../", import.meta.url));
if (!packageDir) {
  console.error("缺少包目录参数");
  process.exit(1);
}

const compiler = join(root, "node_modules", "typescript", "bin", "tsc");
try {
  const lock = JSON.parse(readFileSync(join(root, "package-lock.json"), "utf8"));
  const installed = JSON.parse(readFileSync(join(root, "node_modules", "typescript", "package.json"), "utf8"));
  if (installed.version !== lock.packages["node_modules/typescript"]?.version) {
    throw new Error("unexpected TypeScript version");
  }
  readFileSync(compiler);
} catch {
  console.error("缺少与 package-lock.json 一致的本地 TypeScript 编译器");
  process.exit(1);
}

const result = spawnSync(process.execPath, [compiler, "-p", join(root, packageDir, "tsconfig.json")], {
  cwd: root,
  stdio: "inherit",
});
process.exit(result.status ?? 1);
