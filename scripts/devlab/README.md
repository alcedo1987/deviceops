# DevLab 单仓回环测试

本入口供已配备 DeviceOps DevLab 的 macOS 开发机使用。单仓构建仍使用 [构建指南](../../docs/build.md) 中的离线入口。日常双仓启动方式保持原样。

通过环境变量 `DEVLAB_CLI` 指定可信的本地 DevLab 入口绝对路径。适配器加载其 Profile、端口、证书、PostgreSQL 18.3 和进程管理函数，无需原业务仓。运行时使用受信的干净提交、独立保留的清单摘要和本地测试脚本。用例文件由 Bash 在当前进程中加载，具有调用者权限，须事先审查。仅在隔离的本地开发环境使用，不加载外部提交附带的测试脚本。

```sh
bash scripts/devlab/monorepo.sh full "$RUN" "$COMMIT" "$MANIFEST_SHA256" "$PROBE"
```

- `RUN` 指向候选根 `.private-migrations/pair-ci/` 中的构建名，`COMMIT` 为对应完整提交。Web 嵌入服务端，CLI 依赖按该提交锁文件离线安装。`core` 与 `full` 分别运行，清单必须与模式和提交匹配。
- 使用随机 `mono-` Profile，仅在标准 DevLab 临时目录保存 0600 凭据、测试身份和运行数据。开始前检查端口。测试用例在新建的空库就绪后运行。退出时仅停止所属进程，删除本次创建的临时目录。不要将凭据、数据库、日志或证书复制进源码或报告。
- 启动环境应限制为本机回环，使用独立 HOME 和明确的离线工具路径，禁用外部模型、远控及系统安装。入口不会运行多主机探测、VNC 中继、容器、虚拟机或系统级安装。使用者应单独保存脱敏的断言结果。

## 服务及数据库

在已审查的 Profile 用例里加载同目录的 `service.sh`，依次调用 `migrate_lab`、`start_lab_service`，需要重启时先 `stop_lab_service`。只在新 Profile 的空库使用。迁移用独立引导账号，服务和初始化数据用 `deviceops_app`。验证重复迁移、账本只读权限和管理账号。Core 和 Full 分别使用 41000、43000 起的两段独立端口，若已占用则拒绝启动。服务启用严格注册，仅绑定回环。临时 PKI 不安装进系统信任库。

## 本机 Agent

使用新实例和已验证的 macOS 构建。把以下片段放进受审查的 Profile 用例。运行期间使用严格命令通道。装机密钥有效一小时，须从本机测试 Agent 读取短码，在管理平台核对该设备并审批。首次申请后的重试等待上限为 12 秒。停用 Agent 后需要等心跳有效期届满才能判断离线。

```sh
source "$here/service.sh"
source "$here/macos.sh"
migrate_lab
start_lab_service
provision_lab_agent
start_lab_agent
# 在此执行受审查的交互或自动化验收，结束后由 Profile 统一清理。
```

不得启用宿主机远控、配置下发、安装或重启。脚本会在启动前检查宿主机的待重启标记。使用 `devlab_macos_stop` 和 `start_lab_agent` 在同一 Profile 复验本地身份保持。测试只使用临时状态目录，不要复用日常凭据。

## 严格模式纯下载（macOS 回环）

默认关闭。在专属 Profile 中为服务端和 Agent 显式设置 `DEVICEOPS_STRICT_DOWNLOAD=1`。服务端仍需严格注册和 PostgreSQL。使用 `start_lab_agent` 准备 0700 的下载目录。服务启动前在 Profile 的 0600 凭据文件中为操作预览生成独立随机的 32 字节十六进制密钥，仅将 `DEVICEOPS_OPERATION_PREVIEW_KEY` 传给服务进程。重启沿用同一份值。不要将凭据、短码或审批证明写进报告。

1. 使用短码审批本次全新的测试身份。必须同时看到有效心跳、`release_download` 及 `release_download_v1`。服务端和 Agent 都只在现有严格通道就绪时允许专用调用。旧 `download_ready`、通用发布回执、设备侧旧 HTTP 文件和种子入口继续拒绝。设备不能指定文件路径、下载地址或安装动作。
2. 使用授权的人类操作员。初始管理员可能没有发起权限。需要配置测试角色时，仅在独立实例启用 `DEVICEOPS_RBAC_MANAGEMENT=1`，由管理员通过正式管理接口向独立测试账号授予设备和组织读取、文件读写、发布创建及生命周期和 `operation.software_release.draft.create`。发起人不兼任复核人。禁止修改默认策略来跳过确认。
3. 在软件分发向导上传小于等于 64 KiB 的非空 UTF-8 合成 .txt，显式登记业务软件用途和 macOS 平台，使用普通本地制品存储。只选本次一台设备、一个非种子批次，选择仅下载，不填写安装和卸载参数。先核对草稿，再按策略确认或审批并推进批次。
4. `ReleaseDownload.Next` 领取或恢复原命令。`Fetch` 仅取已绑定文件。`Report` 校验命令、设备、任务、批次、文件、大小与摘要。在 `run/macos/downloads` 目录检查 `<命令 UUID>.txt`，按字节比较原文件、服务端与设备文件，检查 0600 权限。核对 Web、CLI API 客户端的任务和批次查询、命令、许可及 `request.settle` 审计。设备终态为 `downloaded`。
5. 排队时可撤回申请。下载中暂停会取消本次传输，保留任务暂停状态并拒绝迟到的结果。暂停不能证明已写入的字节已删除。回执尚未确认时可能有 .pending 暂存链接，重试只接受同一命令、内容和文件身份。发生冲突时禁止覆盖。环境退出统一交给 DevLab。

专项仅覆盖回环实验环境，不启用通用下载、P2P、远程安装、真实设备或生产网络。
