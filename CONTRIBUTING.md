# 参与开发

请从 [alcedo1987/deviceops](https://github.com/alcedo1987/deviceops) 的最新 `main` 建立主题分支，例如 `fix/device-filter`。大改动先开 Issue 对齐范围和兼容性，再提交 PR。安全问题请走[私下报告渠道](SECURITY.md)。

## 验证改动

在单仓根目录运行涉及组件的命令。使用 Go 1.26.2、Node.js 24 和 Python 3.10+。首次安装需要依赖源或预备缓存。不要使用生产凭据、设备或数据库。

```sh
(cd web && npm ci --ignore-scripts --no-audit --no-fund && npm run build && npm test)
(cd cli && npm ci --ignore-scripts --no-audit --no-fund && npm test)
(cd server && go test -mod=readonly ./internal/webui ./internal/cmd ./internal/server ./internal/store ./internal/capability)
(cd protectedproto && go test -mod=readonly ./...)
```

- 协议只改 `proto/terminal_agent/` 下的源文件。按[开发指南](docs/development.md#共享协议)运行 `python3 -B scripts/proto.py generate`，同步提供方、消费方和生成物。单独审查锁文件变更，在锁定的 macOS 工具链上运行 `python3 -B scripts/proto.py check` 核对描述符。不要手改生成物或复用字段号。
- 改动 Web 后核对[嵌入资源](release/WEB.md)。完整 Full 构建的本机依赖见[构建指南](release/README.md)。缺少本地 A2UI 样例时，Web 测试会跳过两项校验。
- PR 写明变更动机、兼容性影响、跑过和未跑的测试。界面变更附脱敏截图。不要提交本地配置、日志或依赖缓存。

[最小 CI](.github/workflows/ci.yml) 运行上述测试，并对照协议锁检查源文件与生成物的清单及摘要。完整描述符检查还需要本机锁定的 protoc。提交到 `main` 或向其发起 PR 时会触发 [Preview checks](https://github.com/alcedo1987/deviceops/actions/workflows/ci.yml)。
