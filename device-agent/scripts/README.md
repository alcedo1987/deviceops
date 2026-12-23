# 设备端脚本

从单仓根目录运行 `python3 -B scripts/proto.py check` 核对共享协议。此目录下的 `proto-check.sh`、`gen-proto.sh` 和 `gen-protected-proto.py` 是兼容入口。生成物更新流程见[开发指南](../../docs/development.md)。

- `build-grpc-android.sh` 和 `build-libtorrent-android.sh` 用于准备 Android 原生库。执行前检查平台、工具链、下载来源和许可要求。
- `macos-agent/` 和 `windows-bootstrap/` 包含平台部署工具。先阅读相应脚本并确认目标设备与权限。
- `fleet-*.sh` 和 `docker-runner-self-test.sh` 用于独立测试环境。控制台快速启动无需运行它们。

设备接入、构建和平台限制见[设备端说明](../README.md)。本地预览操作见[根目录说明](../../README.md)。
