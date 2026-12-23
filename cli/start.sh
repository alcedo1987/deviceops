#!/bin/bash
# Terminal Agent 启动脚本
cd "$(dirname "$0")"
# 用 source 加载 .env:set -a 自动导出,bash 原生识别整行/行内注释(#)与含空格的值,
# 比 `export $(... | xargs)` 健壮(后者会把行内注释词当成 export 参数报错)。
if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi
node packages/cli/dist/index.js "$@"
