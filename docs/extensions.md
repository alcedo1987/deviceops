# 扩展开发

模块按可信源码在构建期注册。浏览器没有远端脚本加载器。内置扩展使用 [Web 注册表](../web/extensions/registry.mjs)、[组件表](../web/extensions/components.jsx)和[服务端注册表](../server/internal/server/modules.go)。正式功能与实验功能的授权来源分开管理。

## 设备统计报表接口

[示例](../examples/extension-demo/README.md) 展示单个外部目录如何提供报表。当前构建一次接入一个独立目录。开发者必须可信，编入程序的 Go 与前端源码拥有进程内代码能力，编译前必须审阅。该机制没有为不可信代码提供沙箱。

| 输入 | 约束 |
|---|---|
| `manifest.json` | `id` 必须以 `x-` 加小写字母开头，之后只允许小写字母、数字和短横线。另声明菜单名称 `label`、权限 `<id>.read`、依赖 `["unified","device.read"]` 和布尔值 `experimental` |
| `server/report.go` | 导出 `Summarize([]string) map[string]int`。由宿主提供当前会话可见的设备状态，不传入数据库、完整设备对象、令牌或设备标识 |
| `web/Report.jsx` | 默认导出 React 组件。接收 `endpoint`、会话取消信号 `signal` 和失权处理函数 `reportAccessFailure`。切换会话时停止请求并清空结果 |

1. 构建时传入 `--extension <可信目录>`。宿主校验声明、记录三个输入的摘要，在一次性快照中生成注册文件并打包。默认构建不会发现或执行示例。
2. 运行时通过 `DEVICEOPS_REPORTS` 选择启用的 ID，`DEVICEOPS_REPORT_GRANTS` 配置逗号分隔的 `<id>.read=<user-id>`。变更配置后重启。缺省无授权。
3. [服务端](../server/internal/server/reports.go) 先核验本人浏览器会话、设备读取能力和独立授权。入口 `/dashboard/recovery-preview?view=<id>` 和 `GET /dashboard/extensions/<id>` 独立校验。API 在设备列表的既有权限范围内执行查询，结果禁止缓存。菜单可见性不能替代 API 检查。
4. 测试未编入、未启用、缺少独立授权、受限范围、正常访问和撤销。新增写操作时需单独设计审批、授权和审计，不能复用只读报表入口。
