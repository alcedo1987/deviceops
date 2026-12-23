# DeviceOps VNC 远程桌面与 TLS 中继

Device Agent 在目标设备上采集画面、处理授权，并通过出站 TLS 中继提供 VNC。运维在控制台发起会话并确认后，后端重新检查设备最新能力和授权，再给 Guacamole 签发一次性 VNC 连接。Guacamole 只访问该会话的中继监听端口。客户端连设备的协议、用户范围、会话有效期及占用由后端控制。

## 启用中继和 Guacamole

| 参数 | 用途 |
| --- | --- |
| `RD_TUNNEL_ADDR` | 设备出站连接的中继监听地址。未设置时中继关闭 |
| `RD_TUNNEL_TLS_CERT`、`RD_TUNNEL_TLS_KEY` | 中继服务端证书和私钥 |
| `RD_TUNNEL_DEVICE_TOKENS` | 当前隔离联调使用的设备及独立隧道凭据绑定 |
| `GUAC_BASE_URL` | 浏览器可访问的 Guacamole 地址 |
| `GUAC_JSON_SECRET` | 后端与 Guacamole JSON-auth 共享密钥 |
| `RD_TUNNEL_LISTEN_HOST`、`RD_GUAC_RELAY_HOST` | guacd 与后端位于不同网络命名空间时使用的内部地址 |
| `RD_LINUX_X11_ASSISTANCE_ENABLED` | Linux VNC 门禁。未设置时允许报告了新鲜 VNC 能力的 Linux 设备，设为 `0` 可关闭。历史开关名同时用于 Xorg 和 Wayland |
| `RD_MACOS_ASSISTANCE_ENABLED`、`RD_ANDROID_ASSISTANCE_ENABLED` | 分别设为 `1` 启用对应平台的协助入口 |

同一网络命名空间下，会话监听默认绑定回环地址。容器部署需使 guacd 能访问对应中继监听，访问范围限定到内部容器网络。私钥、共享密钥和设备隧道凭据由部署流程提供。

## 设备侧启动

- Windows 使用 Device Agent 内置 VNC。测试路径使用活动交互桌面和经过验证的 TLS 中继。
- Linux 从本地图形用户会话启动。Linux 正式 Agent 默认内置 GNOME Wayland，使用桌面 Portal 授权。Xorg 使用包含相应适配器的构建。
- macOS 启动启用协助的签名图形应用，再按系统提示授权屏幕和辅助功能。
- Android 使用集成协助组件的 APK，通过本机入口确认辅助功能和系统屏幕共享。

普通心跳与 VNC 就绪能力分别上报。设备的 `remote_desktop_vnc` 缺失或过期时，控制台拒绝连接，并按当前平台显示处理提示。维护正式装机身份与独立中继授权的现有边界。

DevLab 的合成浏览器探针使用 `cmd/devlab-vnc-relay`，只接受显式回环地址，校验测试 CA，并把 VNC 测试画面转给 guacd。它用于自动化回归。
