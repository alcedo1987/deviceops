# macOS Device Agent 应用与定位权限

macOS 版 `device-agent` 的 `CFBundleExecutable` 是真实 agent 主程序。经 Launch Services 打开 `.app` 时，程序显示本机设置窗口；用户点击“请求位置权限”后才调用 CoreLocation 授权 API。正常上报不读取坐标；BSSID 仍是可选字段。用户拒绝权限时，Wi-Fi IP/CIDR/type/metered/roaming 不应降级。

不要从 Terminal 或传统 LaunchAgent 直接执行 `Contents/MacOS/device-agent` 来取得 BSSID。当前 macOS 本机验证表明，这种启动会被系统归为独立可执行路径，即使同一 bundle ID 的应用已经获准定位，也可能返回空 BSSID。应由 Finder、Launch Services 或经单独验证的应用登录项启动主应用，并在它的进程内运行 agent。

## 打包与签名

在完成 CMake 构建后，用 `package.py` 指定二进制、输出目录、签名身份、Team ID、版本和依赖搜索目录。它递归复制所有非系统 dylib 到 `Contents/Frameworks`，改写为应用内相对引用，逐件签名，最后用 Hardened Runtime 和唯一 Location entitlement 签名主应用；严格验签和 `--version` 必须通过。

```bash
python3 scripts/macos-agent/package.py \
  --binary /absolute/path/to/build/bin/device-agent \
  --output '/absolute/path/to/Device Agent.app' \
  --identity 'Developer ID Application: Example (TEAMID)' \
  --team-id TEAMID \
  --version 1.0.0 \
  --search-dir /absolute/path/to/dependencies/lib
```

本机 Apple Development 测试可加 `--development`，不请求时间戳。正式交付需公司 Developer ID、Hardened Runtime、时间戳和公证；本机测试证书不能替代发布签名。依赖冲突、缺失、外部路径残留、签名或加载检查失败时不交付该包。

## 安装和回滚

`install.py` 先核 bundle ID、主程序、用途说明、Location entitlement、Team ID 和完整签名，再复制到同卷临时目录验证，以原子 rename 安装；有旧版本时保存一份回滚副本。它不改 TCC、网络、系统权限或其他应用文件，也不自动启动 agent。

```bash
python3 scripts/macos-agent/install.py install \
  --source '/absolute/path/to/Device Agent.app' \
  --destination "$HOME/Applications/Device Agent.app" \
  --team-id TEAMID

python3 scripts/macos-agent/install.py rollback \
  --destination "$HOME/Applications/Device Agent.app" \
  --team-id TEAMID
```

应用从“应用程序”打开后，在窗口中请求定位权限，选择当前用户可读的 JSON 配置文件并点击“启动 Agent”。“停止并退出”请求 agent 优雅停止；如果还未启动则直接退出。安装事务留下 manifest 和旧版本副本供回滚；回滚把新包改名保留为 `reverted` 证据并恢复旧包。一次待回滚事务完成前，脚本拒绝覆盖安装，避免丢失回滚点。

开机自动启动必须另行验证其 Launch Services/TCC 主体，不能用指向主可执行文件的传统 plist 代替。旧 CLI 发布形态仍可用于不要求 BSSID 的场景；本应用签名形态在实体 privacy allow→deny→restore 与安装/回滚实测完成前不声明 H-M 整体验收完成。

## 单屏远程协助试点

构建时启用 `-DDEVICE_AGENT_MACOS_REMOTE_ASSISTANCE=ON`，按上述流程签名打包。为图形应用设置 `DEVICE_AGENT_MACOS_REMOTE_ASSISTANCE=1`、`DEVICE_AGENT_RD_RELAY` 和 `DEVICE_AGENT_RD_TOKEN_FILE`。凭据文件应仅当前用户可读，内容为专用中继凭据。私有 TLS CA 用 `DEVICE_AGENT_RD_CA_FILE` 指定，证书名与中继地址不同时用 `DEVICE_AGENT_RD_SERVER_NAME` 指定 DNS 名。Mac Agent 使用自身上报的设备 ID，服务端按该 ID 配置中继。隔离网关须显式设置 `RD_MACOS_ASSISTANCE_ENABLED=1`。

启动 Agent 后，可在应用窗口或菜单栏「设备协助」开启单次远程协助。Agent 确认已取得辅助功能权限和键鼠事件发送权限后，打开系统显示器选择器。应用窗口会指出缺少的权限。每次共享一块本地活动显示器。多屏时，键盘输入仅发送到所选显示器内的焦点应用。终端就绪后，运维在控制台发起并确认。用户可以在应用窗口停止协助。Agent 会在会话期间持续检查两项权限。关闭浏览器、权限失效或中继断开后，重新连接须先在终端重新开启协助。

在本机试点遇到「辅助功能已开启，macOS 仍未允许远程键鼠控制」时，先确认系统日志中 Device Agent 的 `kTCCServicePostEvent` 请求被拒绝。已在 macOS 27.2.1 验证过一次定向恢复：退出测试 Agent，执行 `tccutil reset PostEvent com.alcedo.deviceops.agent`，重启同一个签名包并再次点击「开始远程协助」。该命令清除这个应用的键鼠事件授权决定。遇到 macOS 授权提示时，由本机用户确认。

当前接入使用隔离联调的专用静态中继凭据。严格注册模式保持远程协助关闭。正式放行前，需要单独验证注册设备身份与中继授权的绑定、吊销及正式制品覆盖范围。
