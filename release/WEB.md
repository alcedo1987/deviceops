# 控制台构建与运行

## 本地开发

本仓的 [离线构建锁](monorepo.json) 适用于 macOS arm64。配置本机工具和缓存后，先执行 `make check`。它会核对当前源码快照、镜像、工具和共享协议。开发时可独立进入四个目录。

- Web 可在 `web/` 使用锁定依赖执行 `npm run build` 和 `npm test`。已有候选缓存可用根目录 `make web`。独立使用 npm 需要完整缓存。装入候选已核对的解包依赖后，勿在同一副本用 npm ci 覆盖。需要两项完整 Schema 测试时，设置 `A2UI_SCHEMA_DIR` 指向已核验的样例目录，`A2UI_AJV` 指向 Ajv 2020 模块的绝对路径。
- CLI 可在 `cli/` 执行 `npm ci --offline --ignore-scripts` 和 `npm test`。`make cli` 仅在 node_modules 不存在时使用私有缓存副本安装。发布对照始终在全新目录安装。运行命令及模型配置见 [CLI 说明](../cli/README.md)。
- Go 可在 `server/` 执行 `go build -mod=readonly -trimpath -buildvcs=false ./cmd/device-ctl`，需要保留同级 `protectedproto/` 和已准备的 Go 依赖。直接执行 Go 命令不检查 Web 源码，一致性验收使用根入口。
- 桌面设备端可用 `make agent`。沿用设备目录 CMake、锁定的本机库、根共享协议与断网编译选项。Android 和其他平台另行验证。

已获准使用本机测试后端时，在单独的终端执行以下命令。端口需与合成服务配置匹配。

```sh
DEVICEOPS_DEV_ORIGIN=http://127.0.0.1:8080 make dev
```

在独立测试浏览器打开 `http://127.0.0.1:5173/dashboard/`。只接入隔离的本机服务，切勿使用真实账号、设备或生产数据库。开发服务只接受明确指定的 IPv4 回环 HTTP 源，保留原 Host 和 Origin，拒绝跨站请求。浏览器仍通过服务端鉴权。仅对应 JS 与 CSS 成功返回时，内容替换为本地构建版本。编辑后在另一终端运行 `make web` 再刷新。Ctrl+C 停止。开发服务不支持升级隧道，远程桌面和可信代理请使用正式嵌入程序。

## 嵌入与部署

`make build` 重新构建 Web 并对照 [资源清单](web-assets.json)，再编译服务端。清单记录 Web 源输入集合摘要以及 21 份静态文件、6 份目录 JSON 的逐件 SHA-256。`make server` 可在没有 node_modules 和 Web 构建输出的情况下使用已审定资产。源码和产物不一致、资源缺失、额外文件、空文件或软链接均应停止构建。更新时先调查差异，在确认变更后执行 `make web-sync` 并审查清单、目录和静态资源。缺失受跟踪文件请先从对应审定版本恢复。每次全套构建均通过编译后的 HTTP 处理器核对资源。

运行只需分发 `device-ctl`，不随附 Web 工程、node_modules、开发代理或 AI CLI。数据库、证书、设备连接配置及存储目录仍按部署环境准备。在已经完成数据库迁移、明确设置了独立 `DATABASE_URL` 和端口的授权环境中，可使用以下入口。示例省略生产证书和密钥值。

```sh
./device-ctl --version
./device-ctl serve --help
./device-ctl serve --http-port 8080 --grpc-port 9090 --metrics-loopback
```

HTTP 和 gRPC 可能对外监听，切勿在未隔离的机器直接试跑。直接 HTTPS 使用 `--https-port`、`--tls-cert`、`--tls-key` 和匹配的 `--base-url`。生产环境需要限制明文、gRPC 及指标端口的可见性。浏览器访问 `/dashboard/` 登录，Go 使用同源 Cookie，角色与数据范围由 API 再核验。应用通过服务端固定能力标记确定可见模块，目录 JSON 用于构建一致性检查，不作为公开文件目录。

### 迁移行为

- 任务、批次、设备、审批、装机凭据、带宽及 P2P 的旧 URL 继续映射到 React 视图。事件 ID 和版本随恢复深链接保留。恢复及专项评审仍要求相应模块和授权。无法进入生产管理路由的历史设备编号保留受控只读视图。
- `open_dashboard` 输出同源确认地址，浏览器登录并确认后才申请原有范围的只读分享。分享逐次鉴权，刷新沿用同一路径和筛选，每十秒读取一次。出现 401、403 或 404 会丢弃旧数据并停止刷新。带宽仍要求全局人类会话。远程桌面先兑换一次性授权，再以 HttpOnly Cookie 打开指定会话的桥接页。
- 生产服务默认启用 React。升级前如需检索器或 Buddy，分别显式设置 `DEVICEOPS_JARVIS_RETRIEVER=1` 或 `DEVICEOPS_JARVIS_BUDDY=1`。Buddy 还需只读数据库配置。草稿预览继续要求独立预览密钥及模型配置，Agent 继续要求显式启动参数、独立回环 mTLS 和授权文件。以上能力均保留实验环境限制。
- Web 装机仍要求 `--web-setup`、HTTPS 或可信代理、设备 TLS gRPC、签名和会话配置。OTA 读取保留 PG 与显式 L1 夹具限制，真实执行保持关闭。RBAC 管理和 Mole 仍独立开启。回退时应使用配套的旧二进制、配置及兼容数据库状态。

### 可选 Nginx

默认由 Go 处理所有页面与 API。已有 TLS 终止代理时，可在 Nginx 的 `http` 块中加入以下映射，再在仅处理预期域名的 HTTPS `server` 块内 include [nginx-dashboard.conf](nginx-dashboard.conf)。未知域名由另一默认站点拒绝。示例不托管独立静态副本。

```nginx
map $http_upgrade $deviceops_connection {
    default upgrade;
    ''      close;
}
```

服务端增加 `--dashboard-proxy-socket /run/deviceops/dashboard.sock --dashboard-proxy-origin https://console.example.invalid`，将示例域名替换为真实部署域名。Host 和外部 HTTPS origin 必须一致。Unix socket 的父目录须存在，路径无符号链接、服务用户所有、权限 0700。代理进程需有同一受限身份的访问权。不要为代理放宽目录权限。按制品大小显式设置上传限制。不要缓存带会话的响应，别把含 grant 的查询字符串写入访问日志。由 Go 直接承担设备 gRPC。

`python3 -B scripts/test_proxy.py` 只核对模板配置约定。具备 Nginx 的隔离环境应把片段和映射放入完整测试配置，执行 `nginx -t -c /absolute/path/to/nginx.conf`，再核对登录、Secure Cookie、Host 拒绝、退出和大屏刷新。配置文本检查不代表已经通过代理实测。
