# 部署与升级

## 默认由 Go 提供管理平台

从同一份核验过的构建中取出 `device-ctl`。管理页面、登录页、只读看板和安装页已嵌入该程序。目标主机无需安装 Node.js 或 Nginx，也无需部署 Web 工程与 npm 缓存。独立 AI CLI 在其运行环境中需要 Node.js。

1. 在隔离的目标环境核对 `./device-ctl --version` 与 `./device-ctl serve --help`。复核清单、适用平台、数据库备份及迁移状态。为每个实例指定数据库地址和独立可写的绝对目录 `FILE_STORAGE_DIR`。未指定文件目录时，普通服务、上传与私有配置沿用运行用户主目录下的 `Alcedo/agent/files`。无法解析绝对主目录时请显式配置。更换服务账号或迁移旧数据时，将该变量指向已有存储根并检查访问权限，系统不会自动搬迁文件。
2. 明确监听范围、TLS 证书、公开基址与设备连接策略。HTTP、设备 gRPC 和指标端口分别控制。不要把本地测试值作为部署配置。
3. 通过 `/dashboard/` 登录，用受限角色核对菜单、设备范围、深链接、审批及审计。旧链接迁移、会话与分享行为见[运行说明](../release/WEB.md)。
4. 本地回退使用已验证的旧二进制、相应配置和兼容数据库状态。构建模式切换不会自动撤销迁移或变更授权。

## Developer Preview 默认配置迁移

- **AI 控制台与大模型配置**　正式 Full 模式默认开放 Agent 控制台、Jarvis 快查（提供只读角色连接 `DEVICEOPS_DB_READ_URL` 时自动启用）及内置 BM25 检索（分别支持 `DEVICEOPS_JARVIS_CONSOLE=0`、`DEVICEOPS_JARVIS_BUDDY=0`、`DEVICEOPS_JARVIS_RETRIEVER=0` 显式关闭）。控制台保存 API Key 需要 32 字节 Base64 主密钥（`DEVICEOPS_CONFIG_ENCRYPTION_KEY` 或 `DEVICEOPS_CONFIG_ENCRYPTION_KEY_FILE`），以 AES-256-GCM 加密存库。若生产环境通过密钥管理系统注入环境变量并禁止页面修改，请设置 `DEVICEOPS_LLM_CONFIG_LOCKED=1` 并提供 `DEVICEOPS_JARVIS_PLANNER_*` / `DEVICEOPS_JARVIS_EMBEDDING_*`。
- **PostgreSQL**　普通服务和需要存储的命令取消了内置本地连接串。升级前通过部署环境或密钥管理器注入 `DATABASE_URL`，用应用角色运行 `device-ctl db verify` 后再启动 `device-ctl serve`。缺失或全空白会在连接前报错。首次建库由迁移角色使用 `DEVICEOPS_MIGRATION_DSN` 运行 `device-ctl db migrate`。实验恢复环境仍使用专用 Unix socket 校验。若使用过旧示例口令，请更换并同步应用配置。不要把真实连接串写进仓库。空设备表会填充药房演示数据。
- **Android**　非配对模式下，无已存地址时默认使用 `http://127.0.0.1:8080`，回环指向设备本身。已保存地址和配对流程保持原有优先级。升级前把局域网 HTTP 地址换成设备信任的 HTTPS 地址，按原装机流程写入 `server_url` 并重启服务。Android 网络安全配置只对 `127.0.0.1` 和 `localhost` 开放明文 HTTP，不含子域。原生 gRPC 仍按既有端口和传输配置运行，不能从此 HTTP 规则推断已启用 gRPC TLS。

## 可选反向代理

已有入口网关需要统一 TLS、域名或流量管理时，可以按照[代理配置](../release/WEB.md#可选-nginx)接入 [Nginx 示例](../release/nginx-dashboard.conf)。示例通过专用 Unix socket 访问 Go，保留同源请求和连接升级，禁用缓存与缓冲。代理无需维护独立静态文件副本。部署前需在实际环境检查 socket 权限、主机名、转发头、长连接和配置语法。

实验库、独立 Worker、远程协助和受保护执行还需要自身的前置条件。切换到 Full 不会自动接入真实设备或开启这些服务。本文不代表真实环境验收或发布授权。
