# alcedo DeviceOps 第三方软件与许可清单

本清单覆盖 Developer Preview 源码、随仓嵌入资源、Go 服务端镜像和构建声明。锁文件含可选平台包与开发工具。表中记录本地可核对的许可证，不能据此认定二进制或容器已获再分发许可。第三方组件保留各自条款、版权和署名。

## Go 服务端容器

本预览提供 Go 服务端容器镜像（`ghcr.io/alcedo1987/deviceops`，Linux amd64 / arm64，不含 C++ Agent 或 `libtorrent`）。多平台预构建设备端与远程桌面扩展产物见下方独立章节；macOS 设备端安装包计划于后续版本提供。

- 镜像内 `/licenses/` 包含项目的 `LICENSE`、`NOTICE` 和本清单。仓内共享协议模块同用项目许可。嵌入 Web 资源中的声明随服务端一起保留。
- `/licenses/go/` 提供 Go 运行库许可、专利声明、版本与标准库所带依赖声明。`/licenses/modules.txt` 是目标架构下的外部模块列表，`/licenses/modules/<路径>@<版本>/` 保留上游许可、NOTICE 等原文。构建时将 `go list -deps` 与二进制中的模块记录核对。下方全仓依赖表的范围大于该镜像。
- 运行基底为 `debian:bookworm-slim`。`/licenses/debian/packages/` 指向系统包文档（各包的 `copyright`），`common-licenses/` 指向 Debian 通用许可。公共 CA 证书束来自构建镜像，同目录提供 `ca-certificates.copyright`。时区数据和 Bash 由运行基底提供。PostgreSQL 单独运行。

## 预构建客户端与扩展发布产物（v0.1.0-preview）

下列预构建产物随 `v0.1.0-preview` GitHub Release 分发，并各自随附或配套对应的许可声明与摘要清单（`SHA256SUMS.txt`）：

| 产物 | 打包范围与第三方许可处置 | 机械合规核查结论 |
|---|---|---|
| `deviceops-android-nav-0.1.0-preview.jar` | 仅含项目自有静态脚本/样式、`guac-manifest.json` 与 `META-INF/{LICENSE,NOTICE}`（Apache-2.0）。运行期直接以只读卷挂载到上游官方 `guacamole/guacamole:1.5.5` 容器，本项目不再再分发自定义 Guacamole 镜像。 | 确定性打包校验通过（重复构建字节级一致），官方 1.5.5 容器扩展加载实测通过。 |
| `deviceops-agent_0.1.0-preview_ubuntu24.04_amd64.deb` 与 `deviceops-agent-desktop_0.1.0-preview_ubuntu24.04_amd64.deb` | 仅包含 `device-agent` 可执行文件、systemd 单元、示例配置与 `/usr/share/doc/deviceops-agent*/` 下的 `LICENSE`、`NOTICE` 与本清单；动态链接 Ubuntu 24.04 官方发行版共享库（含 `libtorrent-rasterbar2.0t64` 2.0.10、`libgrpc++`、`libprotobuf`、`libssl3t64`、`libcurl4t64`；`desktop` 变体另含 GNOME/X11/NetworkManager/systemd 系统库），不捆绑第三方 `.so`。 | 构建期扫描编译器依赖图确认 `libtorrent` 已链接且零引用 `include/libtorrent/aux_/route.h`（APSL-2.0 / BSD-4-Clause 仅限 iOS 分支）。 |
| `deviceops-agent-windows-x64-p2p-0.1.0-preview.zip` | 含 `device-agent.exe`、17 个 Release 运行期 DLL、安装脚本、`DEVICE_AGENT_MANIFEST.txt`、`SHA256SUMS.txt`，以及 `licenses/` 下的项目许可文本、全部 79 个 vcpkg 端口上游 `copyright` 原文（`licenses/vcpkg/`）与 `vcpkg-packages.txt`（核心库：`libtorrent 2.0.11` / CI overlay 固定 `2.0.16`、`grpc 1.81.1`、`protobuf 6.33.4#2`、`openssl 3.6.3`、`curl[openssl] 8.21.0#1`、`abseil 20260107.1#3`、`c-ares 1.34.8`、`re2 2025-11-05`、`zlib 1.3.2#1`、`nlohmann-json 3.12.0#2`、`Boost 1.91.0`）。**不捆绑** Microsoft `vc_redist.x64.exe`（由用户单独安装），**不含** Debug CRT，**不含** LGPL-2.1 `libiconv`/`libcharset` DLL。 | `ninja -t deps` 机械核查确认 `libtorrent` 已链接且零引用 `aux_/route.h`；`SHA256SUMS.txt` 104/104 文件校验通过。 |
| `deviceops-agent-android-0.1.0-preview.apk` 与 `deviceops-agent-android-0.1.0-preview-notices.tar.gz` | 双 ABI（`arm64-v8a`、`armeabi-v7a`）正式签名 APK；配套 `-notices.tar.gz` 随附项目 `LICENSE`/`NOTICE`/本清单、`normalRelease` 变体完整解析的 62 项运行期 Maven 依赖清单（100% Apache-2.0 / BSD-3-Clause / MIT / Public Domain，零 GPL/LGPL），以及全部静态链接原生库的上游许可/NOTICE 原文（gRPC `v1.80.0` 含 `NOTICE.txt`、Protobuf、Abseil、c-ares、RE2、zlib、`libtorrent v2.0.11`、`try_signal`、Boost `1.84.0`）。 | 原生交叉编译依赖图零引用 `aux_/route.h`；NDK `llvm-objdump` 审计双 ABI `libdevice-agent.so` 零 `openat2`（syscall 437）引用；`apksigner` 校验通过。 |

## 随源码交付的内容

| 位置 | 许可依据和处置 |
|---|---|
| server/internal/webui/dist/recovery_preview/app.js | 11 个包。文件开头保留 React、React DOM、scheduler、Astryx Core 与 theme-neutral、StyleX、Lucide React、三个 FormatJS 包和 intl-messageformat 的声明。Lucide 另含原 Feather 图标的 MIT 声明。 |
| server/internal/webui/dist/portal/board.js | 3 个包。保留 React、React DOM、scheduler 的 MIT 声明。两份脚本共用 web/build.mjs 的 esbuild 输出清单，按实际贡献字节归属，完全相同的许可证文本合并列名。 |
| web/licenses/ | Astryx Core 和 StyleX 的 MIT 文本随源码保存。两份文本与上游版本标签下的根许可一致，详见下表。其余 9 份从锁定包读取。 |
| device-agent/android/gradle/wrapper/gradle-wrapper.jar | 随仓提供官方 Gradle 8.5 Wrapper JAR（Apache-2.0，JAR 内含 `META-INF/LICENSE`），SHA-256 已核验为 `d3b261c2820e9e3d8d639ed084900f11f4a86050a8f83342ade7b6bc9b0d2bdd`，并在 `gradle-wrapper.properties` 中固定官方 `gradle-8.5-bin.zip` SHA-256（`9d926787066a081739e8200858338b4a69e837c3a821a33aca9db09dd4a41026`）；构建脚本每次运行均强制复验。 |
| device-agent/tools/protected-native-worker/third-party-notices/ | 保留 Go-LICENSE、index.json 及 15 个模块的 27 份原文。已对照 index 核验长度和 SHA-256。包括 gRPC NOTICE、AUTHORS、libc 的 musl 等次级声明、Memory 的附加许可、SQLite 公有领域说明和 sqlite-vec MIT 文本。 |
| proto/、protectedproto/、server/gen/、device-agent/gen-*/ | 仓内协议和生成物由协议锁管理。保留生成器标记，外部运行库按下表单独处理。两套 P5 golden 目录仅含合成样本及测试签名。 |

## Web 上游 MIT 许可

两个 npm 包的 `package.json` 均声明 MIT，包根目录未附独立 LICENSE。下列随仓文本已与对应版本标签下的仓库根 LICENSE 逐字节核对。Web 构建将这些声明保留在嵌入的 JavaScript 中。

| 包与版本 | 上游原文与随仓副本 | 核对结果 |
|---|---|---|
| `@astryxdesign/core@0.7.16` | [meta/astryx v0.7.16](https://github.com/meta/astryx/blob/v0.7.16/LICENSE) · [astryx.txt](web/licenses/astryx.txt) | 根许可署名为 Copyright (c) 2026 Meta Platforms, Inc.。包内 `src/BaseProps.ts` 的文件头另署 Copyright (c) Meta Platforms, Inc. and affiliates.，保留两处原有署名。 |
| `@stylexjs/stylex@0.19.2` | [facebook/stylex 0.19.2](https://github.com/facebook/stylex/blob/0.19.2/LICENSE) · [stylex.txt](web/licenses/stylex.txt) | 根许可和包内 `lib/cjs/inject.d.ts` 文件头均署 Copyright (c) Meta Platforms, Inc. and affiliates. |

## Go

预览源码包内五份 go.mod 的直接和间接 require 去除仓内 replace 后，按模块与版本去重共 33 项。依据为本地同版本模块的许可文件或上述随仓原文。目录列按 go.mod 所在目录简称列示。go.sum 中仅作校验的历史记录未计入。自行分发其他二进制时，需按目标平台、构建标签和实际链接模块另行核对原文及 NOTICE。

| 模块 | 版本 | 许可 | 声明目录 |
|---|---|---|---|
| github.com/beorn7/perks | v1.0.1 | MIT | server |
| github.com/cespare/xxhash/v2 | v2.3.0 | MIT | server |
| github.com/dustin/go-humanize | v1.0.1 | MIT | protected-native-worker, protected-transport |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause | protected-native-worker, protected-transport, server |
| github.com/inconshreveable/mousetrap | v1.1.0 | Apache-2.0 | server |
| github.com/kr/text | v0.2.0 | MIT | server |
| github.com/lib/pq | v1.12.1 | MIT | server, ad4rs4 |
| github.com/mattn/go-isatty | v0.0.24 | MIT | protected-native-worker, protected-transport |
| github.com/munnerz/goautoneg | v0.0.0-20191010083416-a7dc8b61c822 | BSD-3-Clause | server |
| github.com/ncruces/go-strftime | v1.0.0 | MIT | protected-native-worker, protected-transport |
| github.com/prometheus/client_golang | v1.23.2 | Apache-2.0 | server |
| github.com/prometheus/client_model | v0.6.2 | Apache-2.0 | server |
| github.com/prometheus/common | v0.66.1 | Apache-2.0 | server |
| github.com/prometheus/procfs | v0.16.1 | Apache-2.0 | server |
| github.com/remyoudompheng/bigfft | v0.0.0-20230129092748-24d4a6f8daec | BSD-3-Clause | protected-native-worker, protected-transport |
| github.com/spf13/cobra | v1.10.2 | Apache-2.0 | server |
| github.com/spf13/pflag | v1.0.9 | BSD-3-Clause | server |
| go.yaml.in/yaml/v2 | v2.4.2 | Apache-2.0 + libyaml MIT | server |
| golang.org/x/crypto | v0.52.0 | BSD-3-Clause | server |
| golang.org/x/net | v0.49.0 | BSD-3-Clause | protected-native-worker, protected-transport, protectedproto |
| golang.org/x/net | v0.54.0 | BSD-3-Clause | server, ad4rs4 |
| golang.org/x/sys | v0.40.0 | BSD-3-Clause | protectedproto |
| golang.org/x/sys | v0.45.0 | BSD-3-Clause | server |
| golang.org/x/sys | v0.47.0 | BSD-3-Clause | protected-native-worker, protected-transport, ad4rs4 |
| golang.org/x/text | v0.33.0 | BSD-3-Clause | protected-native-worker, protected-transport, protectedproto |
| golang.org/x/text | v0.37.0 | BSD-3-Clause | server, ad4rs4 |
| google.golang.org/genproto/googleapis/rpc | v0.0.0-20260120221211-b8f7ae30c516 | Apache-2.0 | protected-native-worker, protected-transport, protectedproto, server, ad4rs4 |
| google.golang.org/grpc | v1.80.0 | Apache-2.0 | protected-native-worker, protected-transport, protectedproto, server, ad4rs4 |
| google.golang.org/protobuf | v1.36.11 | BSD-3-Clause | protected-native-worker, protected-transport, protectedproto, server, ad4rs4 |
| modernc.org/libc | v1.75.6 | BSD-3-Clause | protected-native-worker, protected-transport |
| modernc.org/mathutil | v1.7.1 | BSD-3-Clause | protected-native-worker, protected-transport |
| modernc.org/memory | v1.12.1 | BSD-3-Clause | protected-native-worker, protected-transport |
| modernc.org/sqlite | v1.58.0 | BSD-3-Clause | protected-native-worker, protected-transport |

## C++、桌面系统库和打包工具

| 组件 | 离线依据 | 分发条件与缺口 |
|---|---|---|
| protobuf 36.2.0、gRPC++ 1.85.4、OpenSSL 4.1.1 | release/monorepo.json 和本地安装包的 LICENSE、NOTICE | 分别为 BSD-3-Clause、Apache-2.0、Apache-2.0。保留 gRPC NOTICE，实包按动态库实际版本补齐。 |
| libtorrent-rasterbar（Linux 2.0.10 / Windows 2.0.11 & CI overlay 2.0.16 / Android 2.0.11 / macOS 本地参考 2.0.13） | 各发行版/源码树 `LICENSE`、`include/libtorrent/aux_/route.h` 及编译器依赖图核查 | 主许可 BSD-3-Clause（附录含 Boost、zlib 风格及公有领域片段）。含 Apple APSL 2.0 与 Berkeley 四条款的 `include/libtorrent/aux_/route.h` 仅在 `#ifdef TORRENT_BUILD_SIMULATOR` / iOS 条件下被包含；Linux、Windows 与 Android 发布构建均经编译器依赖图机械核查确认零引用该文件。源码仓不提交 `libtorrent` 源码；各预构建产物按上表随附上游许可文本，不将其重许可为项目代码。 |
| Abseil、c-ares、RE2、Boost、SQLite、nlohmann/json | 本机包的 SBOM 元数据和 CMake 选择项 | 分别标为 Apache-2.0、MIT、BSD-3-Clause、BSL-1.0、SQLite blessing、MIT。核对实际版本和链接范围。系统 SDK、Windows VC 运行库需单独核对再分发授权。 |
| 可选平台组件 | device-agent/CMakeLists.txt 和子目录 | curl、XCB、xkbcommon、libsystemd、GTK4、GIO、PipeWire、libei 等未随仓。按实际构建逐项核对，特别是 LGPL 系列库的版本、链接方式和替换条件。RFB 源文件注明依据 RFC 6143，不能由注释推定第三方权属。 |
| 快速启动 | compose.yaml | 默认拉取上述 Go 服务端镜像和官方 postgres:18.3。源码方式使用 golang:1.26.2-bookworm 构建，运行镜像不含编译器与依赖缓存。 |
| 容器与演示环境 | server/deploy/remote-desktop、device-agent/docker | 引用了 Guacamole 和 guacd 1.5.5、Temurin 21、Ubuntu 24.04、Alpine 3.20、opentracker、socat。仓内只有配方和项目扩展。预制镜像分发前单独盘点所有系统包、许可与源码提供义务。 |

## Android

源码仓未随附 Android 预编译目录、SDK、APK 或 AAR。`v0.1.0-preview` GitHub Release 提供的双 ABI P2P APK 已在构建时完整解析 `normalRelease` 运行期依赖（共 62 个 Maven 坐标，全部为 Apache-2.0 / BSD-3-Clause / MIT / Public Domain，零 GPL/LGPL）并随附 `deviceops-agent-android-0.1.0-preview-notices.tar.gz`；主要直接依赖如下：

| 坐标或工具 | 版本 | 许可及复核状态 |
|---|---|---|
| io.grpc:grpc-android、io.grpc:grpc-okhttp | 1.62.2 | Apache-2.0（已随 `normalRelease` 依赖图及上游 POM 复核） |
| com.google.protobuf:protobuf-javalite | 3.25.3 | BSD-3-Clause（已复核） |
| androidx.appcompat:appcompat、androidx.core:core-ktx、androidx.lifecycle:lifecycle-service | 1.6.1、1.12.0、2.7.0 | Apache-2.0（已复核） |
| org.json:json | 20231013 | Public Domain（已对照 POM 与实包复核） |
| org.jetbrains.kotlin:kotlin-stdlib、Kotlin Android 插件 | 1.9.22 | Apache-2.0（已复核，构建插件与运行库分开） |
| Android Gradle Plugin、JUnit | 8.2.2、4.13.2 | 构建与测试用（不进入发布 APK），Apache-2.0、EPL-1.0 |
| 原生静态依赖（随 `-notices.tar.gz` 附全文） | gRPC v1.80.0（含 Protobuf、Abseil、c-ares、RE2、zlib）、libtorrent v2.0.11（含 `try_signal`）、Boost 1.84.0 | 已随发布流程收集各库上游 LICENSE / NOTICE 原文并打包至 `-notices.tar.gz`；非 iOS 编译依赖图零引用 `aux_/route.h`。 |

## npm

依据 web/package-lock.json 和 cli/package-lock.json 的 packages，排除工作区自身及链接。每组按名称与版本去重。Web 共 40 个外部安装位置，CLI 289 个，分别有 15 和 281 个在本机核对到相同版本及清单许可字段。其余 25 和 8 个均为可选项，仅核到锁文件。CLI 的 @mistralai/mistralai 1.14.1 缺少 license 字段，已读同版本安装包 LICENSE 确认为 Apache-2.0。BlueOak-1.0.0、ISC、0BSD 保留各自名称。若分发生效的 node_modules，还需提供各包完整许可和附加声明。

### web（40 个名称与版本组合）

**Apache-2.0**（1）

- `playwright-core@1.65.1`

**BSD-3-Clause**（1）

- `intl-messageformat@11.2.15`

**ISC**（1）

- `lucide-react@1.73.0`

**MIT**（37）

- `@astryxdesign/core@0.7.16`、`@astryxdesign/theme-neutral@0.7.16`、`@esbuild/aix-ppc64@0.28.2`、`@esbuild/android-arm64@0.28.2`、`@esbuild/android-arm@0.28.2`
- `@esbuild/android-x64@0.28.2`、`@esbuild/darwin-arm64@0.28.2`、`@esbuild/darwin-x64@0.28.2`、`@esbuild/freebsd-arm64@0.28.2`、`@esbuild/freebsd-x64@0.28.2`
- `@esbuild/linux-arm64@0.28.2`、`@esbuild/linux-arm@0.28.2`、`@esbuild/linux-ia32@0.28.2`、`@esbuild/linux-loong64@0.28.2`、`@esbuild/linux-mips64el@0.28.2`
- `@esbuild/linux-ppc64@0.28.2`、`@esbuild/linux-riscv64@0.28.2`、`@esbuild/linux-s390x@0.28.2`、`@esbuild/linux-x64@0.28.2`、`@esbuild/netbsd-arm64@0.28.2`
- `@esbuild/netbsd-x64@0.28.2`、`@esbuild/openbsd-arm64@0.28.2`、`@esbuild/openbsd-x64@0.28.2`、`@esbuild/openharmony-arm64@0.28.2`、`@esbuild/sunos-x64@0.28.2`
- `@esbuild/win32-arm64@0.28.2`、`@esbuild/win32-ia32@0.28.2`、`@esbuild/win32-x64@0.28.2`、`@formatjs/fast-memoize@3.1.7`、`@formatjs/icu-messageformat-parser@3.5.18`
- `@formatjs/icu-skeleton-parser@2.1.11`、`@stylexjs/stylex@0.19.2`、`esbuild@0.28.2`、`react-dom@19.3.1`、`react@19.3.1`
- `scheduler@0.28.0`、`styleq@0.2.1`

### cli（281 个名称与版本组合）

**0BSD**（1）

- `tslib@2.8.1`

**Apache-2.0**（93）

- `@aws-crypto/crc32@5.2.0`、`@aws-crypto/sha256-browser@5.2.0`、`@aws-crypto/sha256-js@5.2.0`、`@aws-crypto/supports-web-crypto@5.2.0`、`@aws-crypto/util@5.2.0`
- `@aws-sdk/client-bedrock-runtime@3.1016.0`、`@aws-sdk/core@3.973.24`、`@aws-sdk/credential-provider-env@3.972.22`、`@aws-sdk/credential-provider-http@3.972.24`、`@aws-sdk/credential-provider-ini@3.972.24`
- `@aws-sdk/credential-provider-login@3.972.24`、`@aws-sdk/credential-provider-node@3.972.25`、`@aws-sdk/credential-provider-process@3.972.22`、`@aws-sdk/credential-provider-sso@3.972.24`、`@aws-sdk/credential-provider-web-identity@3.972.24`
- `@aws-sdk/eventstream-handler-node@3.972.11`、`@aws-sdk/middleware-eventstream@3.972.8`、`@aws-sdk/middleware-host-header@3.972.8`、`@aws-sdk/middleware-logger@3.972.8`、`@aws-sdk/middleware-recursion-detection@3.972.8`
- `@aws-sdk/middleware-user-agent@3.972.25`、`@aws-sdk/middleware-websocket@3.972.13`、`@aws-sdk/nested-clients@3.996.14`、`@aws-sdk/region-config-resolver@3.972.9`、`@aws-sdk/token-providers@3.1015.0`
- `@aws-sdk/token-providers@3.1016.0`、`@aws-sdk/types@3.973.6`、`@aws-sdk/util-endpoints@3.996.5`、`@aws-sdk/util-format-url@3.972.8`、`@aws-sdk/util-locate-window@3.965.5`
- `@aws-sdk/util-user-agent-browser@3.972.8`、`@aws-sdk/util-user-agent-node@3.973.11`、`@aws-sdk/xml-builder@3.972.15`、`@aws/lambda-invoke-store@0.2.4`、`@google/genai@1.46.0`
- `@mistralai/mistralai@1.14.1`、`@silvia-odwyer/photon-node@0.3.4`、`@smithy/abort-controller@4.2.12`、`@smithy/config-resolver@4.4.13`、`@smithy/core@3.23.12`
- `@smithy/credential-provider-imds@4.2.12`、`@smithy/eventstream-codec@4.2.12`、`@smithy/eventstream-serde-browser@4.2.12`、`@smithy/eventstream-serde-config-resolver@4.3.12`、`@smithy/eventstream-serde-node@4.2.12`
- `@smithy/eventstream-serde-universal@4.2.12`、`@smithy/fetch-http-handler@5.3.15`、`@smithy/hash-node@4.2.12`、`@smithy/invalid-dependency@4.2.12`、`@smithy/is-array-buffer@2.2.0`
- `@smithy/is-array-buffer@4.2.2`、`@smithy/middleware-content-length@4.2.12`、`@smithy/middleware-endpoint@4.4.27`、`@smithy/middleware-retry@4.4.44`、`@smithy/middleware-serde@4.2.15`
- `@smithy/middleware-stack@4.2.12`、`@smithy/node-config-provider@4.3.12`、`@smithy/node-http-handler@4.5.0`、`@smithy/property-provider@4.2.12`、`@smithy/protocol-http@5.3.12`
- `@smithy/querystring-builder@4.2.12`、`@smithy/querystring-parser@4.2.12`、`@smithy/service-error-classification@4.2.12`、`@smithy/shared-ini-file-loader@4.4.7`、`@smithy/signature-v4@5.3.12`
- `@smithy/smithy-client@4.12.7`、`@smithy/types@4.13.1`、`@smithy/url-parser@4.2.12`、`@smithy/util-base64@4.3.2`、`@smithy/util-body-length-browser@4.2.2`
- `@smithy/util-body-length-node@4.2.3`、`@smithy/util-buffer-from@2.2.0`、`@smithy/util-buffer-from@4.2.2`、`@smithy/util-config-provider@4.2.2`、`@smithy/util-defaults-mode-browser@4.3.43`
- `@smithy/util-defaults-mode-node@4.2.47`、`@smithy/util-endpoints@3.3.3`、`@smithy/util-hex-encoding@4.2.2`、`@smithy/util-middleware@4.2.12`、`@smithy/util-retry@4.2.12`
- `@smithy/util-stream@4.5.20`、`@smithy/util-uri-escape@4.2.2`、`@smithy/util-utf8@2.3.0`、`@smithy/util-utf8@4.2.2`、`@smithy/uuid@1.1.2`
- `ecdsa-sig-formatter@1.0.11`、`gaxios@7.1.4`、`gcp-metadata@8.1.2`、`google-auth-library@10.6.2`、`google-logging-utils@1.1.3`
- `long@5.3.2`、`openai@6.26.0`、`typescript@6.0.2`

**BSD-2-Clause**（5）

- `escodegen@2.1.0`、`esprima@4.0.1`、`estraverse@5.3.0`、`esutils@2.0.3`、`extract-zip@2.0.1`

**BSD-3-Clause**（17）

- `@protobufjs/aspromise@1.1.2`、`@protobufjs/base64@1.1.2`、`@protobufjs/codegen@2.0.4`、`@protobufjs/eventemitter@1.1.0`、`@protobufjs/fetch@1.1.0`
- `@protobufjs/float@1.0.2`、`@protobufjs/inquire@1.1.0`、`@protobufjs/path@1.1.2`、`@protobufjs/pool@1.1.0`、`@protobufjs/utf8@1.1.0`
- `buffer-equal-constant-time@1.0.1`、`diff@8.0.4`、`fast-uri@3.1.0`、`highlight.js@10.7.3`、`ieee754@1.2.1`
- `protobufjs@7.5.4`、`source-map@0.6.1`

**BlueOak-1.0.0**（5）

- `glob@13.0.6`、`lru-cache@11.2.7`、`minimatch@10.2.4`、`minipass@7.1.3`、`path-scurry@2.0.2`

**ISC**（13）

- `cli-highlight@2.1.11`、`cliui@7.0.4`、`get-caller-file@2.0.5`、`graceful-fs@4.2.11`、`hosted-git-info@9.0.2`
- `lru-cache@7.18.3`、`once@1.4.0`、`signal-exit@3.0.7`、`wrappy@1.0.2`、`y18n@5.0.8`
- `yaml@2.8.3`、`yargs-parser@20.2.9`、`zod-to-json-schema@3.25.1`

**MIT**（147）

- `@anthropic-ai/sdk@0.73.0`、`@babel/runtime@7.29.2`、`@borewit/text-codec@0.2.2`、`@cfworker/json-schema@4.1.6`、`@langchain/core@1.5.1`
- `@langchain/langgraph-checkpoint@1.2.3`、`@langchain/langgraph-sdk@1.17.0`、`@langchain/langgraph@1.7.5`、`@langchain/protocol@0.0.21`、`@mariozechner/clipboard-darwin-arm64@0.3.2`
- `@mariozechner/clipboard-darwin-universal@0.3.2`、`@mariozechner/clipboard-darwin-x64@0.3.2`、`@mariozechner/clipboard-linux-arm64-gnu@0.3.2`、`@mariozechner/clipboard-linux-arm64-musl@0.3.2`、`@mariozechner/clipboard-linux-riscv64-gnu@0.3.2`
- `@mariozechner/clipboard-linux-x64-gnu@0.3.2`、`@mariozechner/clipboard-linux-x64-musl@0.3.2`、`@mariozechner/clipboard-win32-arm64-msvc@0.3.2`、`@mariozechner/clipboard-win32-x64-msvc@0.3.2`、`@mariozechner/clipboard@0.3.2`
- `@mariozechner/jiti@2.6.5`、`@mariozechner/pi-agent-core@0.62.0`、`@mariozechner/pi-ai@0.62.0`、`@mariozechner/pi-coding-agent@0.62.0`、`@mariozechner/pi-tui@0.62.0`
- `@sinclair/typebox@0.34.48`、`@standard-schema/spec@1.1.0`、`@tokenizer/inflate@0.4.1`、`@tokenizer/token@0.3.0`、`@tootallnate/quickjs-emscripten@0.23.0`
- `@types/json-schema@7.0.15`、`@types/mime-types@2.1.4`、`@types/node@25.5.0`、`@types/retry@0.12.0`、`@types/yauzl@2.10.3`
- `agent-base@7.1.4`、`ajv-formats@3.0.1`、`ajv@8.18.0`、`ansi-regex@5.0.1`、`ansi-regex@6.2.2`
- `ansi-styles@4.3.0`、`any-promise@1.3.0`、`ast-types@0.13.4`、`balanced-match@4.0.4`、`base64-js@1.5.1`
- `basic-ftp@5.2.0`、`bignumber.js@9.3.1`、`bowser@2.14.1`、`brace-expansion@5.0.5`、`buffer-crc32@0.2.13`
- `chalk@4.1.2`、`chalk@5.6.2`、`color-convert@2.0.1`、`color-name@1.1.4`、`data-uri-to-buffer@4.0.1`
- `data-uri-to-buffer@6.0.2`、`debug@4.4.3`、`degenerator@5.0.1`、`emoji-regex@8.0.0`、`end-of-stream@1.4.5`
- `escalade@3.2.0`、`eventemitter3@4.0.7`、`eventemitter3@5.0.4`、`extend@3.0.2`、`fast-deep-equal@3.1.3`
- `fast-xml-builder@1.1.4`、`fast-xml-parser@5.5.8`、`fd-slicer@1.1.0`、`fetch-blob@3.2.0`、`file-type@21.3.4`
- `formdata-polyfill@4.0.10`、`get-east-asian-width@1.5.0`、`get-stream@5.2.0`、`get-uri@6.0.5`、`has-flag@4.0.0`
- `http-proxy-agent@7.0.2`、`https-proxy-agent@7.0.6`、`ignore@7.0.5`、`ip-address@10.1.0`、`is-fullwidth-code-point@3.0.0`
- `is-network-error@1.3.2`、`js-tiktoken@1.0.21`、`json-bigint@1.0.0`、`json-schema-to-ts@3.1.1`、`json-schema-traverse@1.0.0`
- `jwa@2.0.1`、`jws@4.0.1`、`koffi@2.15.2`、`langsmith@0.14.0`、`marked@15.0.12`
- `mime-db@1.54.0`、`mime-types@3.0.2`、`ms@2.1.3`、`mustache@4.2.0`、`mz@2.7.0`
- `netmask@2.0.2`、`node-domexception@1.0.0`、`node-fetch@3.3.2`、`object-assign@4.1.1`、`p-finally@1.0.0`
- `p-queue@6.6.2`、`p-queue@9.3.5`、`p-retry@4.6.2`、`p-retry@7.1.1`、`p-timeout@3.2.0`
- `p-timeout@7.0.2`、`pac-proxy-agent@7.2.0`、`pac-resolver@7.0.1`、`parse5-htmlparser2-tree-adapter@6.0.1`、`parse5@5.1.1`
- `parse5@6.0.1`、`partial-json@0.1.7`、`path-expression-matcher@1.2.0`、`pend@1.2.0`、`proper-lockfile@4.1.2`
- `proxy-agent@6.5.0`、`proxy-from-env@1.1.0`、`pump@3.0.4`、`require-directory@2.1.1`、`require-from-string@2.0.2`
- `retry@0.12.0`、`retry@0.13.1`、`safe-buffer@5.2.1`、`smart-buffer@4.2.0`、`socks-proxy-agent@8.0.5`
- `socks@2.8.7`、`std-env@3.10.0`、`string-width@4.2.3`、`strip-ansi@6.0.1`、`strip-ansi@7.2.0`
- `strnum@2.2.2`、`strtok3@10.3.5`、`supports-color@7.2.0`、`thenify-all@1.6.0`、`thenify@3.3.1`
- `token-types@6.1.2`、`ts-algebra@2.0.0`、`uint8array-extras@1.5.0`、`undici-types@7.18.2`、`undici@7.24.5`
- `web-streams-polyfill@3.3.3`、`wrap-ansi@7.0.0`、`ws@8.20.0`、`yargs@16.2.0`、`yauzl@2.10.0`
- `yoctocolors@2.1.2`、`zod@4.6.7`
