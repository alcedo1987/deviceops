# 变更记录

## v0.1.0-preview

[DeviceOps](https://github.com/QF1987/deviceops) 首个 Developer Preview 以 Full 为源码基线。

- **本地体验**　[Docker Compose 快速启动](README.md#15-分钟快速启动) 从源码编译 Full 服务端，初始化 PostgreSQL 和随机登录口令。内嵌控制台提供 39 台演示设备，可浏览运维总览、设备列表和详情。
- **源码范围**　提供 Go 服务端、Web、设备端、共享协议和可选 AI CLI。保留既有 Go 模块导入路径。使用传统控制台无需配置模型。
- **升级注意**　数据库命令需要显式连接配置。Android 未配对且无已存地址时默认使用回环地址。迁移步骤见[部署说明](docs/deployment.md)。
- **分发限制**　仅预览源码。暂不分发二进制、安装包或预制容器镜像。平台验证范围见[支持矩阵](README.md#平台支持矩阵)，第三方条款见[许可清单](THIRD_PARTY_NOTICES.md)。
