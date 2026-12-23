# Bootstrap turnkey 内网 HTTPS 测试

`GET /bootstrap/{token}` 返回的 CMD 含 installer key，因此多设备联调必须使用受信 HTTPS。下面仅用于本机和受控内网测试，不是生产证书方案。

## 1. 生成本地测试 CA 和服务端证书

将下文示例地址 `192.0.2.10` 换成测试服务端当前局域网 IP；IP 变化后必须重新签发证书并更新 `--base-url`。

```bash
scripts/generate-dev-bootstrap-cert.sh 192.0.2.10 /private/tmp/deviceops-dev-tls
```

私钥不得发送到 Windows、不得提交 Git。只把 `deviceops-dev-ca.crt` 通过受控渠道复制到测试机。

## 2. 在测试 Windows 导入 CA

在管理员命令提示符执行：

```bat
certutil -addstore -f Root deviceops-dev-ca.crt
```

这会改变本机信任锚，只允许在非生产测试设备执行。测试结束后在“受信任的根证书颁发机构”删除 `DeviceOps local test CA`。

## 3. 启动本机服务

HTTP `8080` 保留作本机调试；bootstrap 强制 HTTPS。`9090` 仍是当前明文 gRPC，因此签发链接时设备配置必须保持 `use_tls=false`。

```bash
export BOOTSTRAP_LINK_REQUIRE_HTTPS=1
device-ctl serve \
  --grpc-port 9090 \
  --http-port 8080 \
  --https-port 8443 \
  --tls-cert /private/tmp/deviceops-dev-tls/deviceops-dev-server.crt \
  --tls-key /private/tmp/deviceops-dev-tls/deviceops-dev-server.key \
  --base-url https://192.0.2.10:8443
```

防火墙只对测试网段放行 `8443` 和设备 gRPC `9090`，不要做公网端口映射。Metrics 端口无需对 Windows 开放。

## 4. 验证门禁

- 未导入 CA 的 Windows：HTTPS 下载应因证书不受信而失败。
- 导入 CA 后：访问同一个 HTTPS 地址应成功，证书名称必须匹配 `192.0.2.10`。
- HTTP `/bootstrap/{token}`：应返回 `403 HTTPS_REQUIRED`，且 `use_count` 不增加。
- HTTPS 拉取：应返回 `install-device-agent.cmd`；CMD 内套件 URL也必须以 `https://192.0.2.10:8443/` 开头。
- 测试链接使用非生产 installer key、短 TTL 和明确额度；完成后立即吊销链接和测试 key。

## 边界

- HTTPS 只覆盖浏览器/CMD/ZIP 下载；不代表 gRPC 已启用 TLS。
- 不允许使用 `-SkipCertificateCheck`、忽略证书错误或把服务端自签叶证书当长期信任方案。
- 正式部署应改用组织 CA 或受信公开 CA，并另行评估 gRPC TLS/mTLS。
