.PHONY: build build-ts build-all dev run serve test clean proto

# 编译 Go 二进制
build:
	go build -o bin/device-ctl ./cmd/device-ctl

# 编译 TS 制品（core → tools → cli，顺序由 cli 根 build 脚本保证）
build-ts:
	npm --prefix ../cli run build

# 同时编译 Go 二进制 + TS 制品（两者同源）
build-all: build build-ts

# dev 可选参数（跨机 / Parallels VM 装机测试用；都不传则与原行为完全一致）：
#   make dev BASE_URL=http://192.0.2.2:8080 ENC_KEY=<32字节 hex 或 base64>
# BASE_URL：设备侧可访问的对外基址（写进引导链接 / 套件下载 URL）。不传 → serve 自动探测外部 IP，
#          那是路由器公网出口、VM 等其它机器访问不到；VM 测装机务必显式传 Parallels/LAN 网段地址。
# ENC_KEY ：installer key 加解密密钥（签发/拉取引导链接、设备自助注册必需）。也可改为在环境里 export
#          ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY；两者皆可，传 ENC_KEY 时以此为准。
DEV_BASE_FLAG := $(if $(strip $(BASE_URL)),-b $(BASE_URL),)
DEV_ENC_ENV   := $(if $(strip $(ENC_KEY)),ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY=$(ENC_KEY),)

# 开发期一键：先把 Go 二进制和 TS 制品一起从当前源码编译，再启动 chat。
# 保证 chat 用到的 bin/device-ctl 与 node dist 同源，杜绝二进制漂移（RV-20260602-23）。
# 生产环境不用本目标：生产应在 CI 一次性构建出不可变制品后只运行，不在启动时编译。
dev: build-all
	@echo "🚀 启动 server(后台) + chat;chat 经 HTTP API 直连 server(ADR-20260603-01)"
	@AUTH_IP_WHITELIST=127.0.0.1/32,::1/128 AUTH_TRUST_CHANNELS_AS_ADMIN=true $(DEV_ENC_ENV) ./bin/device-ctl serve $(DEV_BASE_FLAG) >/tmp/deviceops-serve.log 2>&1 & \
	SERVE_PID=$$!; \
	trap "echo; echo '🛑 停止 server (pid '$$SERVE_PID')'; kill $$SERVE_PID 2>/dev/null" EXIT INT TERM; \
	echo "✅ server 后台运行 (pid $$SERVE_PID · HTTP :8080 · base-url $(if $(strip $(BASE_URL)),$(BASE_URL),auto) · 日志 /tmp/deviceops-serve.log)"; \
	npm --prefix ../cli start

# 启动 gRPC 服务（默认端口 9090）
serve: build
	./bin/device-ctl serve

# 指定端口启动
serve-port: build
	./bin/device-ctl serve --port $(PORT)

# 统一协议生成入口
proto:
	python3 -B ../scripts/proto.py generate go

# 运行测试
test:
	go test ./...

# 清理编译产物
clean:
	rm -rf bin/

# go mod tidy
tidy:
	go mod tidy
