# 开发指南

体验控制台请用[Docker 快速启动](../README.zh-CN.md#15-分钟快速启动)。以下 Make 命令供 Git 工作区使用。无历史的源码包请先阅读[源码包构建](build.md#从无-git-历史的源码包构建)。

在仓库根核对 [工具与离线依赖](../release/README.md)。构建锁目前覆盖 macOS arm64。以下命令都从根目录运行。

| 目的 | 命令 | 检查点 |
|---|---|---|
| 核对源码 | `make check` | 未提交的快照、工具链、协议、Web 资源 |
| Web 开发 | `make web`、`make dev` | 独立编译和回环开发服务。参考 [Web](../web/README.md) |
| Web 资源更新 | `make web-sync` | 同时审阅源码、嵌入内容和清单差异 |
| 服务端 | `make server`、`make build` | 前者使用审定资产，后者先重建 Web |
| AI CLI | `make cli` | 编译 core、tools、cli。参考 [CLI](../cli/README.md) |
| 设备端 | `make agent` | 桌面 Release 构建、版本校验 |
| 协议 | `python3 -B scripts/proto.py check` | 校验共享输入和生成物 |
| 全量预览 | `make test` | Full 一次性快照测试 |

单独调试时，Web 使用 `node --test`，CLI 使用 `npm test`，分别在对应工程目录执行。Web 的两项 A2UI 校验依赖本地固定样例和 Ajv，完整构建强制校验。后端在 `server/` 中运行 `go test -mod=readonly ./internal/server ./internal/cmd ./internal/store ./internal/capability`。按需使用只读本地模块缓存，禁用工具链自动下载。真实数据库、浏览器及设备测试有独立配置要求。

变更协议时需复核全部提供方、消费方和生成物。不要修改历史迁移或更新摘要来掩盖缺件。设备端实验选项的依赖关系见[功能范围](features.md)。提交前使用 [双模式构建](build.md) 检查是否引入了隐式依赖。

## 共享协议

只在根目录 `proto/terminal_agent/` 编辑协议。Go 服务端、集成测试模块、两个设备端工具通过相对 replace 指向同一份 `protectedproto/go.mod`。在仓库根执行以下命令。脚本依据自身位置定位仓库，支持从其他目录调用。

```sh
python3 -B scripts/proto.py check
python3 -B scripts/proto.py verify download
python3 -B scripts/proto.py verify
python3 -B scripts/proto.py generate
python3 -B scripts/test_proto.py
python3 -B scripts/p5-wp1-test.py
```

- `check` 只读检查 6 个源文件、39 个物理产物和描述符摘要。服务端和客户端逻辑视图分别含 11、30 个产物，其中两个受保护 Go 文件共用。双方摘要必须一致。
- `verify` 先做全量检查，再在临时目录重新生成、逐文件比对，不改工作区。
- `generate` 先在临时目录生成，全部目标成功后只替换内容有变化的生成文件。源文件仍匹配锁时，要求生成结果也精确匹配。手工修改现有协议后可重新生成并审查差异。旧锁不会自动更新，此时 `check` 应继续失败，直至协议和发布锁另行审查。增删协议文件需同步修改目标清单。
- `verify` 和 `generate` 均接受可选目标 `go`、`desktop`、`android`、`cpp`、`protected`、`download`，默认 `all`。例如 `python3 -B scripts/proto.py generate go`。原有两端的 `scripts/gen-proto.sh`、`scripts/proto-check.sh` 和 `make -C server proto` 转发至统一入口。旧受保护协议脚本须明确传入 `--check-only` 或 `--generate`。
- 历史双仓静态验收仍要求原始配对提交。离线样例测试只在临时目录还原两套逻辑视图，不对 Monorepo 作双仓发布认证。

### 本地工具

使用 Python 3.10+。脚本不下载依赖，按 `scripts/proto-tools.json` 校验固定工具的 SHA-256。该文件保留基线工具的二进制指纹，其他平台的同版本程序可能不同。可用环境变量指定已安装的可执行文件，勿提交本机路径。

| 环境变量 | 用途 | 默认查找 |
|---|---|---|
| `PROTOC_DESKTOP` | 36.2 描述符、诊断和任务 Go、受保护与纯下载 Go 和桌面 C++ | `protoc` |
| `PROTOC_LEGACY` | 35.0 基础 device/service 的 Go 和桌面 C++ | `protoc-35.0` |
| `PROTOC_ANDROID` | 31.1 Android C++ | `protoc-31.1` |
| `PROTOC_GEN_GO`、`PROTOC_GEN_GO_GRPC` | Go 插件 1.36.11 和 1.6.1 | `protoc-gen-go`、`protoc-gen-go-grpc` |
| `GRPC_CPP_PLUGIN` | 基础协议与纯下载 C++ 插件 | `grpc_cpp_plugin` |
| `GRPC_CPP_PLUGIN_PROTECTED` | 受保护协议独立锁定的 C++ 插件 | 优先设备端 Android 预编译目录的 host-tools，再查 PATH |

### 构建路径

服务端在 `server/` 运行 Go 命令，AI CLI 在 `cli/` 运行 npm 命令。基础 Go 生成物在 `server/gen/`，共享 Go 生成物在 `protectedproto/terminal_agent/`。设备端的锁定快照保留在 `device-agent/gen-desktop/` 与 `device-agent/gen-android/`。

原生桌面 CMake 默认用当前工具链从共享协议生成到构建目录，避免把本机 protobuf 运行库与旧快照混用。可通过 `DEVICE_AGENT_DESKTOP_GENERATED_DIR` 指定已匹配的生成目录。Windows、诊断和任务编排模块使用相同的协议根，Android 继续使用单独的生成物。更换目录结构后使用全新构建目录，避免沿用旧 CMake 缓存。

```sh
cmake -S device-agent -B device-agent/build-local -DCMAKE_BUILD_TYPE=Release
cmake --build device-agent/build-local --target device-agent
```
