# 设备统计报表示例

这是可选的开源示例。标准构建不会注册它。它只处理访问者可见设备的状态字符串，不需要数据库连接或任何新依赖。

从单仓根目录执行以下命令。也可以把整个示例复制到独立的可信源码目录，将目录路径传给 `--extension`。构建时读取清单、`server/report.go` 和 `web/Report.jsx`，在临时副本中生成注册代码。不要加载未经审查的源码。

```sh
go test examples/extension-demo/server/report.go examples/extension-demo/server/report_test.go
python3 -B scripts/build.py --profile full --extension examples/extension-demo --run report-local
```

运行时默认关闭。在按正常流程配置的测试服务上，设置以下两个环境变量并重启，示例用户 ID 需替换为已获设备读取权限的测试人员 ID。

```sh
export DEVICEOPS_REPORTS=x-device-stats
export DEVICEOPS_REPORT_GRANTS=x-device-stats.read=example-user
```

登录后从控制台进入「设备统计报表」，或打开 `/dashboard/recovery-preview?view=x-device-stats`。报表通过 `GET /dashboard/extensions/x-device-stats` 查询。只有同时满足浏览器本人会话、设备读取范围、独立报表授权的用户才能读取结果。管理员同样需要显式授权。独立授权采用启动配置，不能扩大原有设备权限。

撤掉授权并重启可阻止读取。清空 `DEVICEOPS_REPORTS` 并重启可关闭模块。省略构建参数可完全去除该示例。详见[扩展开发说明](../../docs/extensions.md)。
