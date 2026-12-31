# 单仓离线构建与复核

`scripts/pair-ci.py` 只在本地运行。历史双仓 CI、受保护发布脚本和冻结的 `release/pair-ci/manifest.json` 未随候选导入。这里定义了新的本地构建约定。旧 P5 的逻辑角色、样例签名、锚点和验收条件保持原样。任何本地清单都没有发布授权。

## 准备

当前 [构建锁](monorepo.json) 只覆盖 macOS arm64。运行前将匹配的 Homebrew 工具、Node 与系统工具放在 PATH 前面。需使用和 PATH 中 python3 相同的解释器。核对时读取 Xcode 选中的 clang++ 和 make，检查工具文件 SHA-256、可用的版本输出、四个 pkg-config 版本和十二份输入摘要和 Web 依赖文件集合摘要。动态库及完整 SDK 没有逐字节封存。更换工具链应单独审查锁文件变更。

- Go 只读 `GOMODCACHE/cache/download` 的文件代理，缺省位置为 `~/go/pkg/mod/cache/download`。在新目录解包，禁用 VCS 拉取、自动切换工具链与外部模块代理。日志中的 `go: downloading` 也用于从本地文件取包。
- Web 依赖位于 `.private-migrations/web-0feb832cc788/node_modules/`。目录后缀取自 `web/package-lock.json` 摘要前 12 位。当前私有基线含 15 个匹配该锁的平台包，仅含包目录，无链接和 .bin。复制后按相对文件名、SHA-256 与执行位核对 `webModulesSHA256`，缺件或漂移即失败。普通 Web 开发也可在 `web/` 下使用已备齐的离线 npm 缓存安装。
- CLI 使用仓内 `.private-migrations/npm-cli-<cli/package-lock.json 的 SHA-256 前 12 位>/` 的副本。当前后缀为 `563ef3f6c2d2`。执行 `npm ci --offline --ignore-scripts` 和 `npm test`。无需预先安装 node_modules。缓存、产物与私有日志均不入 Git。
- 完整测试使用 `.private-migrations/a2ui-1.0/` 下的三份本地 Schema，文件名和摘要见 [web-schemas.json](web-schemas.json)。构建在新目录逐一复核，Ajv 2020 来自锁定的 CLI 安装。缺件或不匹配会停止完整构建。独立运行 Web 单测时未提供样例则跳过两项。
- 版本 `0.0.0-local.1` 专用于本地比对。服务端用 Go 链接参数注入，桌面端用 CMake 传入。两端均执行 `--version`。CLI 工作区保留各自的 npm 版本。受保护程序检查默认模式退出码 2 和禁用提示，未开启开发提供方。

## 使用

以下默认命令覆盖 Full。选择 Core、核对清单 v2、可选扩展和各模式的测试范围见[双模式构建说明](../docs/build.md)。

根目录的 `make test` 使用预览快照、完整离线测试和临时产物。`make all` 复用下述干净提交模式，保留产物与清单供再次核验。组件构建与代理配置参见[运行说明](WEB.md)。

在根目录运行。若系统有多套编译器，可先用 `export PATH="/opt/homebrew/bin:$(dirname "$(command -v node)"):/usr/bin:/bin:/usr/sbin:/sbin"` 选择本机工具。每次构建使用新名称。请单独保存构建结束打印的清单摘要，复核时传入原值。

```sh
python3 -B scripts/test_monorepo.py
python3 -B scripts/pair-ci.py check
python3 -B scripts/pair-ci.py build --run local01
python3 -B scripts/pair-ci.py verify --run local01 --sha256 "$EXPECTED_SHA256"
```

默认要求干净的 Git 提交。脚本检查文件集合、原始 blob 和执行位，记录同一 HEAD、根树以及 server、cli、web、device-agent、proto、protectedproto 六棵子树。显式给三个命令都加 `--preview` 可验证未提交改动。预览包含已跟踪文件及 Git 未忽略的新文件，记录 `baseCommit`、全量和各目录内容摘要。预览不会获得提交身份。预览前检查 `git status -uall`，工作区的未暂存删除、冲突和链接会被拒绝。

构建在 `.private-migrations/pair-ci/` 下的独立临时目录完成。构建结束复核源快照，成功才写 `<run>/manifest.json` 和 `<run>/artifacts/`。清单按相对路径记录大小、执行位及 SHA-256，不含时间和本机路径。`verify` 核验外部给定的摘要、当前源码、构建锁、工具与产物集合，不运行已保存的二进制。摘要用于发现漂移，来源可信度取决于独立保存的摘要。

| 范围 | 构建与校验 |
|---|---|
| 协议 | 复用根 `scripts/proto.py check`、布局和 P5 合成回归。完整重新生成另用 `scripts/proto.py verify`，需要额外的历史插件 |
| 服务端 | 编译 device-ctl 和 protected-host，测试 internal/cmd、internal/server 与 internal/webui 的嵌入内容，编译 internal/protectedhost 和 protectedproto，另跑历史夹具离线测试 |
| Web 与 CLI | 独立重建 Web，校验 21 份静态资源与 6 份目录 JSON 及其源文件摘要，Go 测试用重建结果核对控制台及装机页嵌入和 HTTP 响应。运行含两份 A2UI 校验的 Web Node 测试与 CLI 合成报表读取。重新编译 CLI 三个工作区，保留 JS 比对文件，含测试代码 |
| 设备端 | Release 配置构建 device-agent，执行文件与配置相关七项 CTest，另验能力清单。另编译 protected-native-worker、C++ protected-broker-release 及两份受保护协议静态库，库仅检查编译兼容性 |
| 可选扩展 | `build` 与 `verify` 同时加 `--with-go-broker` 要求额外产出 Go protected-broker。需要完整的 protected-transport 模块缓存，含 golang.org/x/sys v0.47.0。缺包时构建失败，不能用标准清单替代 |

本入口不会执行 Android 依赖下载、macOS 安装打包、Windows 引导、部署或签发。组件开发入口仍可独立使用，见根 README 和 `server/Makefile`。服务启动、真实设备、其他平台、历史发布等价性都不在本地验证范围内。

## 数据库历史夹具

[测试读取器](../server/internal/server/legacy_fixtures_test.go) 保留原有 SHA-256 和显式输入变量。默认相对 `server/internal/server/` 读取下表文件。只解析旧 Go 文件的字符串常量，不编译历史源文件。显式输入缺失或摘要不符时直接失败。共用的 Jarvis SQL 继续从 pre_batch0 读取并校验。

| 测试引用 | 默认相对路径 | 候选状态 |
|---|---|---|
| a257fe44 | `testdata/legacy/a257fe44/schema.go` | 原件已核对，仅供测试 |
| 8b65e3e7 | `testdata/legacy/8b65e3e7/schema.go` | 原件已核对，仅供测试 |
| 8b65e3e7 | `../store/testdata/pre_batch0/account_security_schema.sql` | 原哈希匹配 |
| 3ce1824d | `../store/testdata/pre_batch0/terminal_policy_schema.sql` | 原哈希匹配 |

`TestLegacyFixturePins` 在无数据库的环境核对四份历史夹具和共用 SQL，解析两份 schemaSQL 常量，并验证错误输入会被拒绝。实际升级测试另需隔离的 PostgreSQL 实例。禁止将这些历史文件用于生产初始化或编入服务端。
