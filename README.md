# alcedo DeviceOps

**v0.1.0 Developer Preview** · 智能终端运维与设备管理平台 · Full

DeviceOps 把分散的终端放进同一个控制台。运维人员可以查看设备状态与配置，按范围安排发布，跟踪执行进度和审计记录。设备端负责上报和执行，服务端按会话、角色和设备范围检查每次请求。

源码仓库 [QF1987/deviceops](https://github.com/QF1987/deviceops)。本预览仅提供源码，不含二进制或预制镜像。

[快速启动](#15-分钟快速启动) · [平台支持矩阵](#平台支持矩阵) · [变更记录](CHANGELOG.md) · [贡献指南](CONTRIBUTING.md) · [安全报告](SECURITY.md)

![运维总览展示 39 台演示终端的健康状态、待处理事项和告警](docs/assets/overview.png)

<details>
<summary>查看设备列表和单台设备详情</summary>

以下画面来自本地预览，设备名称、编号、状态和告警均为演示数据。

![设备管理列表，可按名称、平台和状态筛选](docs/assets/devices.png)

![单台演示设备的运行状态、数据采集情况和发布入口](docs/assets/device-detail.png)

</details>

[功能范围](docs/features.md) · [架构](docs/architecture.md) · [开发指南](docs/development.md) · [部署与升级](docs/deployment.md) · [扩展开发](docs/extensions.md)

## 15 分钟快速启动

准备支持 Linux 容器的 Docker 和新版 Compose 插件（`docker compose up --help` 应包含 `--wait`、`--wait-timeout`）。在解压后的源码根目录运行。宿主机无需安装 Go、Node.js 或 PostgreSQL，也无需接入设备或配置 AI 密钥。

```sh
docker compose up -d --wait --wait-timeout 900
docker compose ps -a
docker compose exec -T db cat /bootstrap/admin-password
```

1. 确认 `db` 和 `app` 为 `healthy`，`compile` 和 `init` 为 `Exited (0)`。最后一条命令只在本机终端显示初始口令，请勿分享或写入日志。
2. 打开 [本机控制台](http://127.0.0.1:18080/login)，以 `admin` 和该口令登录。登录后请修改口令。初始口令文件不会随改密更新。
3. 打开 **设备管理**，或登录后访问 [设备列表](http://127.0.0.1:18080/dashboard/devices)。新库应显示 39 台药房示例设备，可点开一台查看资料。示例数据用于熟悉界面，设备没有实际连接。

第一次运行会按需获取官方 `golang:1.26.2-bookworm` 和 `postgres:18.3` 镜像。编译容器通过 `proxy.golang.org` 获取锁定模块，从源码编译 Full 服务端，使用随仓嵌入的 Web 资源。初始化容器完成迁移、校验和示例数据写入。15 分钟是启动目标，首次下载耗时取决于网络和缓存。等待超时后可以查看日志，修复问题后重跑启动命令。

### 停止、重启和排查

```sh
docker compose logs --tail=50 compile db init app
docker compose down
docker compose up -d --wait --wait-timeout 900
```

- `down` 保留本项目的数据卷。使用同一目录和项目名重新启动，保留数据库、文件和口令。只有确定丢弃该预览全部数据时才执行 `docker compose down -v`。
- 端口占用时，在同一终端先执行 `export DEVICEOPS_PORT=18081`，再启动并访问 `http://127.0.0.1:18081/login`。默认只有 HTTP 映射到宿主机回环，数据库、设备 gRPC 和指标端口都不对宿主机发布。
- 若编译失败，检查镜像与模块代理是否可用。若初始化失败，检查数据库健康状态及卷是否完整。请勿把已有业务库或生产数据卷接入此编排。
- 这是单机 HTTP 预览。数据库管理口令、应用口令和初始登录口令随机生成，保存在 Docker 卷中。能管理本机 Docker 的人员可以访问这些数据。对外部署前请阅读[部署说明](docs/deployment.md)，配置 TLS、访问策略、备份和独立凭据。

### 已有离线缓存

预先在本机准备上述两个镜像及与 `server/go.sum` 匹配的 Go 文件代理目录（通常是模块缓存的 `cache/download`）。在 macOS 或 Linux 的独立终端执行以下命令，将路径换成已有缓存的绝对路径。保持这两个环境变量，再使用上面的查看口令、排查和停止命令。

```sh
export DEVICEOPS_GO_PROXY_DIR=/absolute/path/to/cache/download
export COMPOSE_FILE=compose.yaml:docker/preview/offline.yaml
docker compose up -d --wait --wait-timeout 900 --pull never
```

离线配置关闭编译容器的网络，只读挂载本地代理。Go 日志仍会显示 `downloading`。缺少依赖时会停止编译。

## 平台支持矩阵

| 组件或平台 | 本预览验证范围 |
|---|---|
| 服务端与 Web · Docker Compose | 已在本机 Linux arm64 容器中用缓存从源码启动。Chromium 实测登录、总览、39 台演示设备列表及详情。 |
| macOS arm64 Agent | 已完成本地 Full 编译与 9 项 CTest。未验收实机接入，不提供安装包。 |
| Windows Agent | 提供源码和平台脚本。本预览未做 Windows 实机验证。 |
| Linux Agent | 提供源码。本预览未做 Linux 设备实机验证。 |
| Android Agent | 提供源码和构建配置。需另备原生依赖及可信 Gradle Wrapper JAR，未验证 APK 和真机。 |

## 可选 AI CLI

设备查询、配置和发布等控制台操作无需模型。要使用自然语言对话，先按 [CLI 说明](cli/README.md) 在 `cli/` 安装依赖并构建。自行设置 `LLM_PROVIDER`、`LLM_MODEL` 和 `LLM_API_KEY`。使用默认 OpenRouter 时也可用 `OPENROUTER_API_KEY`。如需自定义模型服务地址，设置 `LLM_BASE_URL`。

在同一终端从 `cli/` 运行 `DEVICEOPS_API_BASE_URL=http://127.0.0.1:18080 npm start`，按提示登录本地预览。模型凭据与平台登录凭据分别管理。使用外部模型前先确认数据使用范围，勿在对话中粘贴敏感内容。

## 开发与范围

| 目录 | 主要内容 |
|---|---|
| [server](server/) | Go 服务端、PostgreSQL 迁移、管理 API 和嵌入式控制台 |
| [web](web/README.md) | React 控制台、只读看板、装机页和浏览器测试 |
| [device-agent](device-agent/README.md) | 桌面与 Android 设备端、平台适配和可选执行程序 |
| [cli](cli/README.md) | 独立的 AI CLI、工具和报表读取 |
| [proto](proto/) 与 [protectedproto](protectedproto/) | 共享协议、生成物和独立 Go 模块 |

Full 是本预览的源码与构建基线。快速启动只运行服务端、Web 和数据库。设备端、独立 CLI、远程桌面和实验功能各有前置条件。旧 Go 模块名和协议导入路径为兼容性保留，仓内模块通过相对路径解析。

完整的[离线构建](release/README.md)目前锁定 macOS arm64 工具和缓存。无 Git 历史的源码包请使用[源码指纹校验流程](docs/build.md#从无-git-历史的源码包构建)。Android 原生依赖和 Gradle Wrapper JAR 需单独准备，详见[第三方清单](THIRD_PARTY_NOTICES.md)。

## 许可与反馈

自有源码由 alcedo1987 署名，采用 [Apache-2.0](LICENSE)。保留的版权声明见 [NOTICE](NOTICE)。第三方组件沿用[各自的许可条款](THIRD_PARTY_NOTICES.md)。本预览不分发二进制或预制镜像。

安全问题请按[安全报告说明](SECURITY.md)私下提交。普通问题请在 Issue 中附上预览版本、操作系统与架构、Compose 版本、最短复现步骤和脱敏后的错误信息。请勿提交口令、会话信息、设备标识或真实业务数据。
