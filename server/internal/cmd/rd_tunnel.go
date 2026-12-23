// ============================================================
// rd_tunnel.go - 远程桌面隧道 relay 启动接线（S2a · ADR-20260614-04 D1/D2）
// ============================================================
// opt-in：仅当设置 RD_TUNNEL_ADDR 才启动 relay ingress，避免影响既有部署。
//   RD_TUNNEL_ADDR              relay ingress 监听地址，如 :7443（必填才启用）
//   RD_TUNNEL_TLS_CERT/_KEY     ingress TLS 证书/私钥（PEM 路径）
//   RD_TUNNEL_INSECURE=true     允许无 TLS 明文 ingress（仅开发；生产须给证书）
//   RD_TUNNEL_DEVICE_TOKENS     设备认证静态表 "dev1=tok1,dev2=tok2"（S2a-1 占位；
//                               S2a-2 换 store/装机 provision 派生的真实凭证）
//
// 注：会话→relay 编排（/connection 接实）属 S2a-2；本片只把 relay 跑起来并挂到 Server，
// 供 S2a-2 调 AllocateSession。
// ============================================================

package cmd

import (
	"crypto/tls"
	"log"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/guac"
	"github.com/QF1987/terminal-agent-go/internal/server"
	"github.com/QF1987/terminal-agent-go/internal/tunnel"
)

// startRemoteDesktopTunnel：按 env 启动 relay；未配置返回 nil（不启用）。
func startRemoteDesktopTunnel(httpSrv *server.Server) *tunnel.Relay {
	addr := strings.TrimSpace(os.Getenv("RD_TUNNEL_ADDR"))
	if addr == "" {
		return nil // 未启用
	}
	auth := tunnel.NewStaticAuthenticator(parseDeviceTokens(os.Getenv("RD_TUNNEL_DEVICE_TOKENS")))
	relay := tunnel.NewRelay(auth, log.Printf)
	// 每会话本地监听绑定主机(默认 127.0.0.1);guacd 跨网络命名空间(Docker)时设容器可达接口(RV-RD-05)。
	if h := strings.TrimSpace(os.Getenv("RD_TUNNEL_LISTEN_HOST")); h != "" {
		relay.SetListenHost(h)
		log.Printf("🔌 远程桌面隧道会话监听绑定到 %s(非默认回环;请确保仅 guacd 可达)", h)
	}

	ln, err := buildTunnelListener(addr)
	if err != nil {
		log.Printf("⚠️  远程桌面隧道未启动: %v", err)
		return nil
	}
	httpSrv.SetTunnelRelay(relay)
	go func() {
		log.Printf("🔌 远程桌面隧道 relay 监听 %s", addr)
		if err := relay.Serve(ln); err != nil {
			log.Printf("远程桌面隧道 relay 退出: %v", err)
		}
	}()

	// 只有设置 Guacamole 基址和 JSON-auth 密钥后，才启用 VNC 连接签发。
	configureRemoteDesktopGuac(httpSrv)
	return relay
}

// configureRemoteDesktopGuac：按 env 装配 guacd 编排依赖；任一缺失则不启用（/connection 退回占位）。
//
//	GUAC_BASE_URL      Guacamole web 基址，如 http://guac:8080/guacamole
//	GUAC_JSON_SECRET   16 字节(hex/base64)guacamole-auth-json 共享密钥
func configureRemoteDesktopGuac(httpSrv *server.Server) {
	baseURL := strings.TrimSpace(os.Getenv("GUAC_BASE_URL"))
	enc, encErr := guac.LoadEncoderFromEnv("GUAC_JSON_SECRET")
	if baseURL == "" || encErr != nil || enc == nil {
		if encErr != nil {
			log.Printf("⚠️  GUAC_JSON_SECRET 配置错误: %v", encErr)
		}
		log.Printf("ℹ️  远程桌面 guacd 编排未启用（缺 GUAC_BASE_URL/GUAC_JSON_SECRET）；/connection 走占位")
		return
	}
	httpSrv.SetRemoteDesktopGuac(enc, guac.NewHTTPIssuer(baseURL), baseURL)
	if h := strings.TrimSpace(os.Getenv("RD_GUAC_RELAY_HOST")); h != "" {
		httpSrv.SetGuacRelayHost(h) // guacd 跨网络命名空间(Docker)时连 relay 用的主机,如 host.docker.internal(RV-RD-05)
	}
	log.Printf("🖥️  远程桌面 guacd 编排已启用（base=%s）", baseURL)
}

// buildTunnelListener：构造 ingress 监听。给证书则 TLS；否则要求 RD_TUNNEL_INSECURE=true 才明文。
func buildTunnelListener(addr string) (net.Listener, error) {
	certPath := strings.TrimSpace(os.Getenv("RD_TUNNEL_TLS_CERT"))
	keyPath := strings.TrimSpace(os.Getenv("RD_TUNNEL_TLS_KEY"))
	insecure, _ := strconv.ParseBool(os.Getenv("RD_TUNNEL_INSECURE"))

	base, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if certPath != "" && keyPath != "" {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			base.Close()
			return nil, err
		}
		log.Printf("🔐 远程桌面隧道启用 TLS")
		return tls.NewListener(base, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}), nil
	}
	if !insecure {
		base.Close()
		return nil, errTunnelNeedsTLS
	}
	log.Printf("⚠️  远程桌面隧道以【明文】运行（RD_TUNNEL_INSECURE=true，仅限开发）")
	return base, nil
}

// parseDeviceTokens：解析 "dev1=tok1,dev2=tok2" 为 device_id→token。
func parseDeviceTokens(s string) map[string]string {
	out := map[string]string{}
	for _, pair := range strings.Split(s, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if ok && k != "" && v != "" {
			out[k] = v
		}
	}
	return out
}

type tunnelConfigError string

func (e tunnelConfigError) Error() string { return string(e) }

const errTunnelNeedsTLS = tunnelConfigError("缺 RD_TUNNEL_TLS_CERT/_KEY 且未设 RD_TUNNEL_INSECURE=true（拒绝明文隧道）")
