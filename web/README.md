# Jarvis 控制台 v2 · Phase 1

已登录用户默认由 Dashboard 进入
`/dashboard/recovery-preview`，默认打开运维总览。入口 `app.jsx` 选择正式
`shell/ConsoleApp.jsx` 或 `legacy/LegacyPreview.jsx`。正式业务页面在 `pages/`，
公共控件在 `shared/`，读取和写入沿用同源 Dashboard Cookie、服务端角色及
Scope 校验。原有 `?view=` 地址规范化到对应页面或页签，`bootstrap-links`
落到自动化装机密钥。零 Scope 登录只开放个人中心；只读查看者可读取角色
和 Scope 所允许的数据。Phase 2 能力通过只读占位提示其边界。

分享由只读 React 大屏处理，每十秒在相同路径重新鉴权。独立恢复和评审深链继续由
`legacy/LegacyPreview.jsx` 处理。控制台由 Go 嵌入构建后的 `index.html`、`app.js` 和
`app.css`，页面依据当前会话追加能力 meta，静态资源响应禁止缓存。

## 独立开发

在已安装依赖的本目录执行 `DEVICEOPS_DEV_ORIGIN=http://127.0.0.1:8080 npm run dev`，或在单仓根设置相同变量后执行 `make dev`。开发服务只监听 `127.0.0.1:5173`。使用单独的合成服务和浏览器配置，编辑 JS 或样式后执行 `npm run build` 再刷新页面。Go 继续处理登录、页面授权与 API，开发服务仅在授权成功时替换对应 JS 和 CSS。HTML、能力标记、TLS 和代理的完整验收使用嵌入模式。详情见[运行说明](../release/WEB.md)。

## 本机离线验证

使用锁定的 Node 依赖和预备好的 npm、Go 缓存。在仓库根执行以下命令。
本机隔离环境只准环回 TCP 和专用 PG Unix socket。Chrome 使用已安装的浏览器，
可用 `CHROME_PATH` 指定路径。测试结果属于本机离线合成/隔离 PG 验证，
真实设备和生产验收另行执行。

```sh
(cd web && npm ci --offline --ignore-scripts --no-audit --no-fund)
(cd web && npm test && npm run build)
python3 -B scripts/web_assets.py check
cd server
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
go test ./internal/... -count=1
go build ./internal/... ./cmd/device-ctl
DEVICEOPS_RECOVERY_PREVIEW_BUILD_DIR="$PWD/../web/dist/recovery_preview" \
  DEVICEOPS_SETUP_BUILD_DIR="$PWD/../web/dist/setup_static" \
  go test ./internal/server -run '^Test(RecoveryPreview|Setup)EmbedMatchesBuild$' -count=1 -v
DEVICEOPS_TEST_RECOVERY_PREVIEW_BROWSER=1 DEVICEOPS_TEST_CONSOLE_SHELL_BROWSER=1 \
  go test ./internal/server -count=1 -v \
  -run '^Test(RecoveryPreviewBrowser|RecoveryApprovalConsoleBrowser|ManagementPreviewBrowser|UnifiedDashboardBrowser|UnifiedDashboardCatalogBrowser|Phase1ConsoleShellBrowser)$'
```

单独复制 `web/` 即可构建与执行 Node 测试。构建只写 `dist/`，其中 `portal/`、`recovery_preview/` 与 `setup_static/` 交给 Go 嵌入，`catalogs/` 对应本目录的六份目录 JSON。单仓根的 `scripts/web_assets.py check` 只比较，`sync` 重建并显式同步上述 24 份文件，刷新 `release/web-assets.json`。修改页面后请审查同步差异，再重新编译 Go。Go 的浏览器测试从本目录加载脚本，先执行 Web 构建。

`contracts/` 下两份 JSON 镜像自 `server/internal/jarvisquery/` 的同名 Go 嵌入文件。请只在 Go 包内维护原件，更新后同步到这里。单仓构建检查会拒绝镜像漂移。后续 Go 命令均在 `server/` 下执行。

`TestRecoveryPreviewEmbedMatchesBuild` 逐件输出 SHA-256，验证编译进 Go 的字节和
经过路由授权的响应。设置 `DEVICEOPS_RECOVERY_PREVIEW_BUILD_DIR` 可传入另一份
离线重建的资产目录做独立比对。

准备好本机 A2UI 1.0 官方 JSON Schema 和 Ajv 2020 时，设置 `A2UI_SCHEMA_DIR`
和 `A2UI_AJV` 后执行 `npm test`，一并运行两项官方目录兼容性测试。

### PostgreSQL 18 与浏览器矩阵

每次运行前先在 `web/` 执行 `npm run build`。
为各套件创建新的专用空库，并为测试角色授予各自数据库内的建表权限。
全部 DSN 只指向临时的本机 PostgreSQL 18 实例。

| 套件 | 环境变量 | 专用数据库与传输 |
| --- | --- | --- |
| `TestBusinessJarvisPostgres` | `DEVICEOPS_JARVIS_TEST_DSN` | `deviceops_jarvis_test`，环回 TCP |
| 旧入网审批 PG | `DEVICEOPS_PHASE1_TEST_DSN` | `deviceops_phase1_test`，临时 Unix socket |
| 统一迁移 PG | `DEVICEOPS_PHASE1_MIGRATION_TEST_DSN` | `deviceops_phase1_migration_test`，私有 Unix socket，PG 仅监听 socket |
| 四视口三角色浏览器 | `DEVICEOPS_PHASE1_BROWSER_DSN` | `deviceops_phase1_browser_test`，环回 TCP |

```sh
DEVICEOPS_TEST_RECOVERY_PREVIEW_BROWSER=1 \
  go test -tags=integration ./internal/server -run '^TestBusinessJarvisPostgres$' -count=1 -v
go test -tags=integration ./internal/store -run '^TestJarvisPhase1.*PG$' -count=1 -v
DEVICEOPS_TEST_RECOVERY_PREVIEW_BROWSER=1 \
  go test -tags=integration ./internal/server \
    -run '^TestJarvisPhase1FourViewportThreeRoleBrowser$' -count=1 -v
```

矩阵覆盖 1440×900、1280×800、1024×768、390×844，每个尺寸分别启动全局管理员、
受限操作员和只读查看者的独立浏览器上下文。全局查看者和零 Scope 个人中心各有
独立回执。查看 Go 详细测试输出中的 JSON。浏览器由真实登录路由建立 Cookie，
服务端使用隔离数据库、合成设备与 mTLS 回执，跨站请求在浏览器中拦截。

### 灰度与回滚顺序

1. 在隔离副本验证旧库升级、约束和重复启动。先部署能够读取新旧数据的服务端并完成
   幂等迁移，先在小范围部署新二进制，核对角色、Scope 和业务回执后扩大范围。
2. 回滚先停止新增写流，恢复上一版完整二进制及配置。旧 `file_type` 与可空扩展元数据
   兼容，保留列、数据及审批审计。
3. 降级到旧服务端前，显式停用并记录 B-7 项目根规则。如需恢复旧 CHECK，先核对规则依赖
   的事件和审计，再隔离项目根行。保留匹配三元组和全局规则的原语义。
4. 禁止新的 B-8 接管和重试。按已持久化的 attempt 和权威设备回执对账，终结已核实的
   在途记录，保留审计和历史记录。存在未核实接管时延后切回旧写链路。

## 独立恢复预览

默认入口是 React 控制台，原地址 `/dashboard/recovery`。在已有隔离恢复账本的网关上，启动前显式设置 `DEVICEOPS_LAB_RECOVERY_READONLY_UI=1` 后，可打开 `/dashboard/recovery-preview`。恢复实验未启用时，这个变量单独无效。预览接受 `event_id` 和 `version`（完整提案 SHA-256）。页面及嵌入资源均受开关与 Dashboard 登录保护。

预览沿用同源恢复 API 和 Dashboard Cookie。原件可见性来自详情响应的 `X-DeviceOps-Proposal-Original: 1`，原件 GET 再次核对身份、Scope 和版本。浏览器对原始字节计算 SHA-256，需要 HTTPS 或本机环回的 Web Crypto。

获准的人类会话可在有效的固定动作提案上打开模态确认，核对事件、目标、代际、有效期、摘要和原文后勾选提交。可信 React 宿主调用现有的 `POST /api/v1/ops/recovery/approve`，以服务端账本更新详情和六阶段时间线。Stop 和健康上报仍走独立通道。审批深链保留在同一详情中，分享继续限于签发路径。

A2UI 1.0 目录 ID 为 `deviceops:jarvis.readonly.v1`。`catalog.mjs` 先把 Go API 按白名单转为视图，再由本地适配器构造受限 `createSurface`。三个子组件的绑定和顺序固定，原字节只进宿主对话框。经 React 转义的文本用于呈现，图和数据均不接受外部指定的动作、RPC 或目录。Astryx 组件及 StyleX CSS 打包在 Go embed 专用目录中。未授权模块继续由服务端拒绝访问。

独立预览浏览器由 Go 测试启动内存账本与临时环回端口。

## P1-02 · scoped case advice

The lab gateway registers the case API only with `DEVICEOPS_LAB_SCOPED_CASES=1` and the existing private recovery database. The preview additionally requires `DEVICEOPS_LAB_RECOVERY_READONLY_UI=1`. Recovery links keep their routes and open the React entry. A dashboard login and explicit case purpose permit the same-origin GET `/api/v1/ops/recovery/{event_id}/cases?version=<proposal-sha>`. TS uses its dedicated named-event path with a minimal projection.

The host validates the fixed `deviceops:jarvis.cases.readonly.v1` surface separately from recovery. A refresh clears the displayed cases and closes inspect before starting the next read. Case titles, evidence and details are never persisted to browser storage. The inspector uses the current event's recovery evidence. These cards expose no action or approval.

Run `npm ci --offline --no-audit --no-fund`, `npm run build`, and `npm test` from this directory using the existing npm lock and offline cache. The opt-in Go test `TestP102TwoGatewayWithdrawal` runs `case-browser.mjs` with `DEVICEOPS_TEST_P102_CHROME=1`. It uses two loopback gateways and distinct PostgreSQL sessions. The test runner supplies a fresh private Unix-socket database and drives a real withdrawal and case-grant loss through that database. The Chrome test visits the same application bundle shipped by this build.

## P1-03 release review

The recovery preview adds the Canary and signed catalog views when
`DEVICEOPS_LAB_CANARY_REVIEW=1`, the recovery preview is enabled, and the
existing Unix-only recovery lab authority is configured. The review client
uses the same Dashboard cookie and follows exact versioned links. Viewers see
only projected evidence. Operators and admins with current Scope may verify
original bytes locally. All review requests are same-origin GET.

The private authority provisions the release scope, pinned public keys and
trusted interval, catalog envelopes, and signed plan in the `release_review`
schema. Plan originals stay fixed when accepted facts advance. Operation
snapshots append fields/targets and retain the original receipt; the observer
key is separate from the edge key. A missing, stale or mismatched observation
cannot count as independent health. The browser exposes no approval, dispatch,
rollback or Stop capability.

Run `npm run build && npm test` for the embedded asset and contract checks.
`TestP103PrivateTwoGateways` provisions a synthetic catalog and ledger on a
fresh Unix-only recovery cluster. With `DEVICEOPS_P103_CHROME=1` the test also
exercises the two embedded views through a real loopback gateway at 1440px and
390px. Set `DEVICEOPS_P103_CAPTURE` to collect screenshots.
