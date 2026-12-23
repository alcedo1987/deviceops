# alcedo DeviceOps AI CLI

智能终端运维与设备管理平台的命令行助手。药房和购药机仅用于演示数据。手动对话测试沿用运行环境的模型配置，脚本不提供 API 密钥。

在此目录运行以下命令。独立工作区沿用现有包名、锁文件和 Node 版本要求。离线安装需已备齐 npm 缓存，单仓缓存位置见[构建说明](../release/README.md)。

```sh
npm ci --offline --ignore-scripts --no-audit --no-fund
npm test
```

`npm test` 依次构建 core、tools 和 cli，然后运行本地测试。单独编译可用 `npm run build`。编译后从这里执行 `npm start` 可进入交互模式，需自行配置模型和服务端 API。默认 API 地址为 `http://127.0.0.1:8080`，可通过 `DEVICEOPS_API_BASE_URL` 指定。凭据通过环境变量或本目录私有 `.env` 提供。启动脚本会执行该文件，只用可信配置。不会读取相邻 server 的环境文件。技能位于 `skills/`。三个顶层 test-*.mjs 为历史交互脚本，可能连接服务，不在离线测试内。

Go 服务端和设备端可独立构建。Go 的多入口与任务容量集成测试需要先生成 CLI 的 dist。恢复深链接以事件 ID 和提案版本交给浏览器处理。该恢复查询只执行授权读取，原文核对、取消和提交在 Web 测试中覆盖。
