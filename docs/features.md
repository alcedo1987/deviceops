# 功能与支持范围

所有现有功能均以开源为目标。是否编入、是否配置启用、用户是否有权操作、设备是否就绪是四个独立条件。

| 功能 | Core | Full 默认构建 |
|---|---|---|
| 设备、监控、权限、审计、基础审批 | 保留 | 保留 |
| 文件、软件发布、配置与基础 P2P | 保留 | 保留 |
| AI CLI、基础查询与解释 | 保留 | 保留 |
| 远程桌面与平台协助 | 标准 Core 排除 | 含服务端和构建支持，各端仍检查授权及运行状态 |
| 实验恢复、影子值守、高级发布评审 | 排除 | 保留，受数据库、模块开关与权限限制 |
| 高级任务编排、实验诊断 | 排除 | 保留源码及可选编译目标，默认关闭 |
| 独立 AI Worker | 排除 | 保留，需独立配置 |
| Protected Host、C++ Broker、Native Worker | 排除 | 独立二进制，保留默认禁启约束 |
| 可选 Go Broker | 排除 | 需显式请求及完整的离线依赖 |
| 设备统计示例 | 按需编入 | 按需编入 |

## Agent 构建开关

开关均以 `DEVICE_AGENT_` 开头。选择 `TASK_ORCHESTRATION` 只编译任务库。启用 `LAB_RECOVERY` 还需要任务库、受支持的平台及 Agent 目标。桌面恢复客户端由 `JARVIS_RECOVERY` 单独控制。诊断库使用 `DIAGNOSTICS`。独立 Broker 可以使用 `PROTECTED_BROKER` 或原有独立 CMake 入口。构建 Broker 不会让 Agent 自动启动它。

`REMOTE_DESKTOP` 控制远程桌面基础目标。对应平台再配置 `MACOS_REMOTE_ASSISTANCE`、`ANDROID_REMOTE_ASSISTANCE`、`LINUX_X11_REMOTE_ASSISTANCE` 或 `LINUX_WAYLAND_REMOTE_ASSISTANCE`。关闭基础目标时不能声明远程就绪。Windows 的安装与远程功能共用会话启动代码，位于 `src/platform/`。

Android 调试构建使用 `deviceOpsTaskJournal`、`deviceOpsProtectedRecoveryLab` 和 `deviceOpsAndroidRemoteAssistance`。恢复实验会带上任务库。任务构建仍需指定原有主机工具。发布变体关闭这些实验配置。

## 验证边界

离线构建锁覆盖 macOS arm64。Windows、Linux、Android 仍需相应平台的编译及运行验证。四份[历史数据库夹具](../release/README.md#数据库历史夹具)已按原始摘要核对，仅作为测试输入。

Core 和 Full 均可在[单仓 DevLab](../scripts/devlab/README.md)中使用本机 PostgreSQL 和隔离 macOS Agent。严格纯下载默认关闭，需双方显式启用并完成注册审批和操作确认。范围限一台测试设备、一个普通批次和一个不超过 64 KiB 的非空 UTF-8 文本文件。测试覆盖有效期内的中断恢复。长期离线至许可过期后的状态处置、跨机生产运行、受保护执行、第三方代理和模型服务需另行验证。
