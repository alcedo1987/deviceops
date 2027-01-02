# alcedo DeviceOps

[English](README.md) · **简体中文**

**v0.1.0 Developer Preview** · 智能终端运维与设备管理平台 · Full

DeviceOps 把分散的终端放进同一个控制台。运维人员可以查看设备状态与配置，按范围安排发布，跟踪执行进度和审计记录。设备端负责上报和执行，服务端按会话、角色和设备范围检查每次请求。

源码仓库 [alcedo1987/deviceops](https://github.com/alcedo1987/deviceops)。本预览提供 Go 服务端容器镜像（`ghcr.io/alcedo1987/deviceops`，Linux amd64 / arm64，不含 C++ Agent 或 `libtorrent`），并在 [GitHub Releases](https://github.com/alcedo1987/deviceops/releases) 随附预构建的 Guacamole 远程桌面扩展 JAR、Linux Ubuntu 24.04 双 `.deb`（含 `libtorrent` P2P）、Windows x64 P2P `.zip` 套件与 Android 双 ABI 签名 P2P APK（及完整第三方许可包）。macOS `Device Agent.app` 暂以源码构建提供，安装包计划于后续版本跟进。

[演示视频](#80-秒首发演示视频) · [在线体验](#在线体验) · [快速启动](#15-分钟快速启动) · [预构建发布产物](#预构建发布产物) · [平台支持矩阵](#平台支持矩阵) · [变更记录](CHANGELOG.md) · [贡献指南](CONTRIBUTING.md) · [安全报告](SECURITY.md)

## 80 秒首发演示视频

https://github.com/user-attachments/assets/1c847ba8-6c9b-466e-b9c1-87fd9f228005

80 秒预览版实拍（隔离容器、Windows 11 VM 与 Android 34 Debug AVD，不含生产现场验收）。

国内高速播放（1080p60 原画）可前往 [B 站观看](https://www.bilibili.com/video/BV1TumTzTEDv/)。

![运维总览展示 39 台演示终端的健康状态、待处理事项和告警](docs/assets/overview.png)

<details>
<summary>查看设备列表和单台设备详情</summary>

以下画面来自本地预览，设备名称、编号、状态和告警均为演示数据。

![设备管理列表，可按名称、平台和状态筛选](docs/assets/devices.png)

![单台演示设备的运行状态、数据采集情况和发布入口](docs/assets/device-detail.png)

</details>

[功能范围](docs/features.md) · [架构](docs/architecture.md) · [开发指南](docs/development.md) · [部署与升级](docs/deployment.md) · [扩展开发](docs/extensions.md)

## 在线体验

无需本地部署即可直接体验公开演示控制台（运行 `ghcr.io/alcedo1987/deviceops:v0.1.0-preview`）：

- **演示地址**：https://deviceops.alcedo1987.com/login
- **只读体验账号**：`demo`
- **只读体验密码**：`DeviceOps@Demo2027`

**演示环境边界说明：**
- 当前演示站内置 **39 台跨平台药房样例设备**（Windows / Linux / macOS / Android 模拟数据，未接入真实物理终端），可自由浏览运维总览、设备列表与详情、告警日志、升级发布、治理视图以及右下角 **Jarvis 快查（本地规则模式）**。
- 公开体验账号为**严格只读权限**，已关闭改密、会话管理、任务下发、远程桌面控制、AI 模型配置与多轮大模型会话写入；如需体验完整管理能力、接入真实设备或配置自定义大模型（DeepSeek / OpenAI / 本地 Ollama 等），请按下方 **15 分钟快速启动** 自部署。
- 演示站为轻量级试跑实例，不承诺高可用或数据持久留存，请勿在任何页面输入敏感信息。

## 15 分钟快速启动

在与镜像版本匹配的仓库根目录运行。准备支持 Linux 容器的 Docker 和新版 Compose 插件（`docker compose up --help` 应包含 `--wait`、`--wait-timeout`）。不需要在宿主机安装 Go、Node.js 或 PostgreSQL，也无需接入设备或配置 AI 密钥。

默认从 GHCR 拉取 `ghcr.io/alcedo1987/deviceops:main`（Linux amd64 / arm64）和官方 `postgres:18.3`。如需无网或在隔离环境中从源码构建，请展开下方源码方式。

```sh
docker compose pull
docker compose up -d --wait --wait-timeout 900
docker compose ps -a
docker compose exec -T db cat /bootstrap/admin-password
```

1. 确认 `db` 和 `app` 为 `healthy`，`stage` 和 `init` 为 `Exited (0)`。最后一条命令只在本机终端显示初始口令，请勿分享或写入日志。
2. 打开 [本机控制台](http://127.0.0.1:18080/login)，以 `admin` 和该口令登录。登录后请修改口令。初始口令文件不会随改密更新。
3. 打开 **设备管理**，或登录后访问 [设备列表](http://127.0.0.1:18080/dashboard/devices)。新库应显示 39 台药房示例设备，可点开一台查看资料。示例数据用于熟悉界面，设备没有实际连接。
4. 打开左侧 **Jarvis 智能运维 → Agent 控制台**（或任意页面的 Jarvis 快查），默认已开箱启用内置规则模式，可直接点选示例问题查询 39 台演示设备。若要接入外部或本地大模型，前往 **Jarvis 智能运维 → AI 模型配置**，选择厂商预设、粘贴 API Key、点击「测试连接」并保存即可热生效，**无需重启容器**。

`stage` 断网复制镜像内的 `device-ctl` 到专用卷。`init` 在 PostgreSQL 镜像中用该程序执行迁移、校验和示例数据初始化。`app` 以非 root 用户运行，使用独立应用角色，不挂载管理口令卷。15 分钟是启动目标，首次下载耗时取决于网络和缓存。

`main` 会随主分支更新。需要固定版本时，在拉取前设置 `DEVICEOPS_IMAGE` 为 `ghcr.io/alcedo1987/deviceops:v0.1.0-preview` 或完整摘要引用 `ghcr.io/alcedo1987/deviceops@sha256:<摘要>`。

### 停止、重启和排查

```sh
docker compose logs --tail=50 stage db init app
docker compose down
docker compose up -d --wait --wait-timeout 900
```

- `down` 保留本项目的数据卷。使用同一目录和项目名重新启动，保留数据库、文件和口令。只有确定丢弃该预览全部数据时才执行 `docker compose down -v`。
- 端口占用时，在同一终端先执行 `export DEVICEOPS_PORT=18081`，再启动并访问 `http://127.0.0.1:18081/login`。默认只有 HTTP 映射到宿主机回环，数据库、设备 gRPC 和指标端口都不对宿主机发布。
- 若拉取失败，检查 GHCR 权限、镜像标签和网络。若初始化失败，检查数据库健康状态及卷是否完整。请勿把已有业务库或生产数据卷接入此编排。
- 这是单机 HTTP 预览。数据库管理口令、应用口令和初始登录口令随机生成，保存在 Docker 卷中。能管理本机 Docker 的人员可以访问这些数据。对外部署前请阅读[部署说明](docs/deployment.md)，配置 TLS、访问策略、备份和独立凭据。

<details>
<summary>从源码构建或离线启动</summary>

在 macOS 或 Linux 独立终端中设置 `COMPOSE_FILE`，后续查看口令、排查和停止都在同一终端执行。源码方式使用 BuildKit 在 `golang:1.26.2-bookworm` 中通过 `proxy.golang.org` 读取锁定模块，嵌入随仓 Web 资源，生成本地 `deviceops-preview:local`，无需访问 GHCR。

```sh
export COMPOSE_FILE=compose.yaml:compose.build.yaml
docker compose build stage
docker compose up -d --wait --wait-timeout 900
docker compose exec -T db cat /bootstrap/admin-password
```

若已缓存服务端和 PostgreSQL 镜像，直接用默认配置执行 `docker compose up -d --pull never --wait --wait-timeout 900`。要**离线编译**，请使用能访问本地镜像的 Docker BuildKit，预先缓存 `golang:1.26.2-bookworm`、`debian:bookworm-slim` 和 `postgres:18.3`，并准备与 `server/go.sum` 匹配的 Go 文件代理目录。将下方路径换成其绝对路径。

```sh
export DEVICEOPS_GO_PROXY_DIR=/absolute/path/to/cache/download
export COMPOSE_FILE=compose.yaml:compose.build.yaml:docker/preview/offline.yaml
docker compose build stage
docker compose up -d --pull never --wait --wait-timeout 900
docker compose exec -T db cat /bootstrap/admin-password
```

离线配置关闭构建步骤的网络，只读挂载本地 Go 代理。Go 日志仍会显示 `downloading`。缺少依赖时构建会失败。

</details>

## 预构建发布产物

`v0.1.0-preview` 的 GitHub Release 提供下列预构建文件及统一校验清单 `SHA256SUMS.txt`：

| 产物文件名 | 适用平台与说明 |
|---|---|
| `deviceops-android-nav-0.1.0-preview.jar` | 纯 Apache-2.0 Guacamole 远程桌面导航扩展，直接挂载到官方 `guacamole/guacamole:1.5.5` 容器 |
| `deviceops-agent_0.1.0-preview_ubuntu24.04_amd64.deb` | Ubuntu 24.04 x86_64 无头终端 Agent（含 `libtorrent` P2P） |
| `deviceops-agent-desktop_0.1.0-preview_ubuntu24.04_amd64.deb` | Ubuntu 24.04 x86_64 桌面终端 Agent（含 `libtorrent` P2P 与 GNOME Wayland/X11/NetworkManager/systemd-logind 适配） |
| `deviceops-agent-windows-x64-p2p-0.1.0-preview.zip` | Windows x64 终端 Agent P2P 装机套件（含 `install-device-agent.ps1/.cmd`、`DEVICE_AGENT_MANIFEST.txt`、`SHA256SUMS.txt` 与全部 vcpkg 第三方许可原文；**不含** Microsoft VC++ 运行库） |
| `deviceops-agent-android-0.1.0-preview.apk` | Android 双 ABI（`arm64-v8a`、`armeabi-v7a`）正式签名 P2P APK |
| `deviceops-agent-android-0.1.0-preview-notices.tar.gz` | Android APK 对应的完整 62 项运行期 Maven 依赖清单与原生库上游许可/NOTICE 原文包 |

下载后请先校验文件摘要：

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
```

- **Guacamole 远程桌面扩展**：配合官方镜像运行，无需自建 Guacamole 镜像：
  ```sh
  export GUAC_JSON_SECRET=<32位十六进制密钥>
  export DEVICEOPS_GUAC_EXTENSION_JAR=/path/to/deviceops-android-nav-0.1.0-preview.jar
  docker compose -f server/deploy/remote-desktop/docker-compose.prebuilt.yml up -d
  ```
- **Linux Ubuntu 24.04 x86_64**：使用 `sudo apt-get install ./deviceops-agent_0.1.0-preview_ubuntu24.04_amd64.deb`（桌面环境换用 `-desktop` 包），按需编辑 `/etc/device-agent/config.json` 并启动服务。
- **Windows x64 P2P 套件**：目标机器需提前自行安装 **Microsoft Visual C++ Redistributable (x64)**（因许可限制套件未捆绑 `vc_redist.x64.exe`）。解压套件后校验 `SHA256SUMS.txt`，按 `install-device-agent.ps1` 说明配置并安装。
- **Android 双 ABI APK**：安装前可用 `apksigner verify --print-certs` 核对发布签名证书（`CN=alcedo DeviceOps, O=alcedo1987`）SHA-256 指纹：
  `22:A5:AA:1A:8C:BA:7A:BB:B9:3F:9B:09:B5:E9:A0:F9:28:B3:9C:69:8E:75:44:29:9F:5A:2D:25:21:2A:51:FA`。

## 平台支持矩阵

| 组件或平台 | 本预览交付与验证范围 |
|---|---|
| 服务端与 Web · Docker Compose | 发布 Linux amd64 / arm64 容器镜像（`ghcr.io/alcedo1987/deviceops`）。本地 Linux arm64 容器实测冷启动、登录、查询 39 台演示设备和保留卷重建；Chromium 实测登录、总览、设备列表及详情。 |
| Guacamole 远程桌面扩展 | 发布独立扩展 JAR（`deviceops-android-nav-0.1.0-preview.jar`）与预构建 Compose 配置。已在官方 `guacamole/guacamole:1.5.5` + `guacamole/guacd` 容器实测扩展加载与 `/guacamole/` HTTP 200 就绪。 |
| Linux Agent (Ubuntu 24.04 x86_64) | 发布 headless 与 desktop 双 `.deb`（含 `libtorrent` P2P）。已完成干净 Ubuntu 24.04 容器安装冒烟，以及对接单仓 `device-ctl` 的隔离 TLS gRPC 心跳、状态/能力上报与 `CommandStream` 稳定连接实测；未含生产物理机现场验收。 |
| Windows Agent (x64) | 发布 P2P `.zip` 套件（不含 `vc_redist`，零 LGPL DLL）。已完成 Windows 11 VM 全量原生/P2P 单元测试、打包脚本单测、Gate 0 依赖核查，以及对接单仓 `device-ctl` 的隔离 TLS gRPC 接入、`p2p_config` 下发与 `CommandStream` 实测；未含生产现场验收。 |
| Android Agent (`arm64-v8a` / `armeabi-v7a`) | 发布双 ABI 签名 P2P APK 与第三方许可包。已完成签名校验、NDK `llvm-objdump` seccomp 审计（零 `openat2`）及 Android 34 arm64 AVD 安装、JNI/`libtorrent` 初始化与 gRPC 心跳实测；未含物理真机现场验收。 |
| macOS arm64 Agent | 已完成本地 Full 编译与 9 项 CTest。暂不提供预编译安装包，计划于后续版本提供。 |

## AI 控制台与大模型配置

Web 控制台的 **Agent 控制台**、**Jarvis 快查** 与内置 **BM25 检索** 在默认预览和正式 Full 模式下均开箱开放：

- **零密钥开箱体验**：未配置大模型时自动运行在内置规则模式，支持结构化设备状态、异常、平台统计、页面跳转与远控选台查询。
- **控制台热配置（推荐）**：全局管理员进入 **Jarvis 智能运维 → AI 模型配置**，内置 DeepSeek、OpenRouter、OpenAI、通义千问（DashScope）、智谱 GLM、Moonshot（Kimi）、本地 Ollama 及自定义 OpenAI 兼容端点预设，支持一键「测试连接」与保存热生效。API Key 使用 32 字节主密钥（`DEVICEOPS_CONFIG_ENCRYPTION_KEY` / `DEVICEOPS_CONFIG_ENCRYPTION_KEY_FILE`，预览编排自动生成）经 **AES-256-GCM 加密存库**，页面与日志永不回显明文。
- **安全边界与生产锁定**：远程端点强制 `https://` 且拦截私网/云元数据 SSRF；本地模型支持 `127.0.0.1`、`localhost` 与 Docker 宿主机 `host.docker.internal`（可免 API Key）。生产环境如需禁止控制台改写，可设置 `DEVICEOPS_LLM_CONFIG_LOCKED=1` 并通过 `DEVICEOPS_JARVIS_PLANNER_*` / `DEVICEOPS_JARVIS_EMBEDDING_*` 环境变量只读托管。

### 可选独立 AI CLI

如需在终端命令行中以自然语言交互，先按 [CLI 说明](cli/README.md) 在 `cli/` 安装依赖并构建，复制 [`cli/.env.example`](cli/.env.example) 为私有 `cli/.env` 填写 `LLM_PROVIDER`、`LLM_MODEL`、`LLM_API_KEY`（及自建/兼容端点所需的 `LLM_BASE_URL`）。

在同一终端从 `cli/` 运行 `DEVICEOPS_API_BASE_URL=http://127.0.0.1:18080 npm start`，按提示登录本地预览。服务端不会向外部 CLI 下发管理员 API Key，模型凭据与平台登录凭据分别管理。使用外部模型前先确认数据使用范围，勿在对话中粘贴敏感内容。

## 开发与范围

| 目录 | 主要内容 |
|---|---|
| [server](server/) | Go 服务端、PostgreSQL 迁移、管理 API 和嵌入式控制台 |
| [web](web/README.md) | React 控制台、只读看板、装机页和浏览器测试 |
| [device-agent](device-agent/README.md) | 桌面与 Android 设备端、平台适配和可选执行程序 |
| [cli](cli/README.md) | 独立的 AI CLI、工具和报表读取 |
| [proto](proto/) 与 [protectedproto](protectedproto/) | 共享协议、生成物和独立 Go 模块 |

Full 是本预览的源码与构建基线。快速启动只运行服务端、Web 和数据库。设备端、独立 CLI、远程桌面和实验功能各有前置条件。旧 Go 模块名和协议导入路径为兼容性保留，仓内模块通过相对路径解析。

完整的[离线构建](release/README.md)目前锁定 macOS arm64 工具和缓存。无 Git 历史的源码包请使用[源码指纹校验流程](docs/build.md#从无-git-历史的源码包构建)。Android 源码已随仓提供经 SHA-256 核验的官方 Gradle 8.5 Wrapper JAR 并固定发行包摘要，可配合 `scripts/release/build-android-apk.sh` 构建，详见[第三方清单](THIRD_PARTY_NOTICES.md)。

## 许可与反馈

自有源码由 alcedo1987 署名，采用 [Apache-2.0](LICENSE)。保留的版权声明见 [NOTICE](NOTICE)。第三方组件沿用[各自的许可条款](THIRD_PARTY_NOTICES.md)。服务端镜像内的许可与声明见 `/licenses/`。

安全问题请按[安全报告说明](SECURITY.md)私下提交。普通问题请在 Issue 中附上预览版本、操作系统与架构、Compose 版本、最短复现步骤和脱敏后的错误信息。请勿提交口令、会话信息、设备标识或真实业务数据。
