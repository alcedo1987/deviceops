# 工程架构

DeviceOps 在一个提交中维护四个可单独开发的工程。共用协议、依赖锁和构建入口位于仓库根目录。现有功能都按开源目标保留。构建模式用于选择模块，不代表授权等级。

| 工程 | 边界 | 交付物 |
|---|---|---|
| [server](../server/) | HTTP、gRPC、授权、范围过滤、审批、审计、持久化与内嵌 UI | device-ctl |
| [web](../web/) | React 控制台、独立静态页面、只读看板、装机页和测试 | 编译后由 Go Embed 收入服务端 |
| [cli](../cli/) | AI 交互、工具、报表读取和独立 Worker | 三个 TypeScript 工作区的 JS |
| [device-agent](../device-agent/) | 连接、心跳、清单、文件与配置、分发及平台适配 | 平台 Agent 和独立可选程序 |

## 从源码到请求

1. [协议工具](../scripts/proto.py) 以根目录 `proto/` 为源。Go 共用 `protectedproto/`。各语言的生成物由同一套锁校验。
2. [Web 构建](../web/build.mjs) 输出静态文件和目录数据。[资源检查](../scripts/web_assets.py) 对照源码与已审定文件。[Go Embed](../server/internal/webui/assets.go) 将静态页面放入二进制。
3. [HTTP 路由](../server/internal/server/router.go) 读取会话、权限和模块状态。服务端只向页面传入可用性标记。数据由同源 API 按请求重新鉴权、校验对象和范围。分享会话拥有单独的只读限制。
4. 设备声明平台能力和运行就绪状态。服务端按动作检查能力与时效，保留设备侧原有执行限制。编译成功不代表可启动受保护执行。

## 模块边界

[共享契约](../server/internal/contracts/) 包含模型、标识、摘要和输入校验。[实验库初始化](../server/internal/cmd/modules_full.go) 只在 Full 编译，沿用专用数据库绑定及原有开关。Core 遇到实验数据库请求会拒绝。历史迁移和 SQL 不随构建模式另建分支。

[模块注册](../server/internal/server/modules.go) 集中选择可选 HTTP 入口。Core 仍保留共享存储类型、兼容性解析与鉴权逻辑。Full 中的正式业务与隔离实验使用各自的授权来源。Web 在编译时选择页面组件，再结合会话能力控制菜单。独立报表的注册方式见[扩展开发](extensions.md)。

[构建选择器](../scripts/profiles.py) 在一次性源码副本中裁剪，保留原提交、排除清单、版本和依赖摘要。两个模式共享编译器、依赖锁和产物验证逻辑。
