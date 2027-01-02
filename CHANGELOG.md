# 变更记录

## v0.1.0-preview

[DeviceOps](https://github.com/alcedo1987/deviceops) 首个 Developer Preview 以 Full 为源码基线。

- **本地体验与 AI 控制台**　[Docker Compose 快速启动](README.zh-CN.md#15-分钟快速启动) 优先拉取 GHCR 的 Linux amd64 / arm64 服务端镜像，也可从源码构建，自动初始化 PostgreSQL（含只读查询角色 `deviceops_ro` 与加密主密钥）和随机登录口令。内嵌控制台提供 39 台演示设备，并**默认开放 Agent 控制台与 Jarvis 快查**；全局管理员可在 **AI 模型配置** 页面一键预设厂商、测试连通性并热保存 OpenAI 兼容大模型与可选 Embedding（AES-256-GCM 加密存库，无需重启；生产支持 `DEVICEOPS_LLM_CONFIG_LOCKED=1` 只读锁定）。
- **源码范围**　提供 Go 服务端、Web、设备端、共享协议和可选 AI CLI。保留既有 Go 模块导入路径。使用传统控制台无需配置模型。
- **升级注意**　数据库命令需要显式连接配置。Android 未配对且无已存地址时默认使用回环地址。迁移步骤见[部署说明](docs/deployment.md)。
- **发布产物与验证范围**　除 Go 服务端容器镜像（`ghcr.io/alcedo1987/deviceops`，不含 C++ Agent 或 `libtorrent`）外，本预览还在 GitHub Releases 提供 Guacamole 独立扩展 JAR（搭配官方 `guacamole/guacamole:1.5.5` 挂载）、Ubuntu 24.04 x86_64 headless/desktop 双 `.deb`（含 `libtorrent` P2P）、Windows x64 P2P `.zip` 套件（不含 `vc_redist`，附全部 vcpkg 许可原文）及 Android 双 ABI 正式签名 P2P APK 与第三方许可包。上述产物均已在隔离容器 / Windows 11 VM / Android 34 AVD 环境下完成实测（非生产现场验收）。macOS `Device Agent.app` 暂以源码构建提供，安装包留待后续版本。详见[支持矩阵](README.zh-CN.md#平台支持矩阵)与[许可清单](THIRD_PARTY_NOTICES.md)。
