package cmd

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/server"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/spf13/cobra"
)

type setupServeConfig struct {
	on, trustProxyIP                               bool
	origin, kitSignerFile                          string
	grpcPort                                       int
	certFile, keyFile, authority, endpoint, caFile string
}

var serveSetup setupServeConfig

func addSetupServeFlags(command *cobra.Command) {
	f := command.Flags()
	f.BoolVar(&serveSetup.on, "web-setup", false, "启用 C-1 HTTPS 现场装机")
	f.StringVar(&serveSetup.origin, "web-setup-origin", "", "已配置的公开 HTTPS 装机 origin")
	f.StringVar(&serveSetup.kitSignerFile, "web-setup-kit-signer", "", "批准装机套件的 Ed25519 公钥文件（无填充 base64url）")
	f.BoolVar(&serveSetup.trustProxyIP, "web-setup-trust-private-proxy-ip", false, "仅在专用 Dashboard TLS Unix socket 接收已校验的客户端 IP")
	f.IntVar(&serveSetup.grpcPort, "grpc-tls-port", 0, "设备 TLS gRPC 独立端口（0=关闭）")
	f.StringVar(&serveSetup.certFile, "grpc-tls-cert", "", "设备 TLS gRPC 服务端 PEM")
	f.StringVar(&serveSetup.keyFile, "grpc-tls-key", "", "设备 TLS gRPC 服务端私钥 PEM")
	f.StringVar(&serveSetup.authority, "grpc-tls-authority", "", "设备应验证的服务端证书 SAN")
	f.StringVar(&serveSetup.endpoint, "grpc-tls-endpoint", "", "装机材料使用的 TLS gRPC 主机和端口")
	f.StringVar(&serveSetup.caFile, "grpc-tls-ca-file", "", "装机材料使用的可选可信 CA PEM")
}

func (c setupServeConfig) prepareTLS(otherPorts ...int) (*tls.Config, string, error) {
	if c.grpcPort == 0 {
		if c.on || c.certFile != "" || c.keyFile != "" || c.authority != "" || c.endpoint != "" || c.caFile != "" {
			return nil, "", errors.New("设备 TLS 配置需要独立 --grpc-tls-port")
		}
		return nil, "", nil
	}
	if c.grpcPort < 1 || c.grpcPort > 65535 || c.certFile == "" || c.keyFile == "" || c.authority == "" ||
		strings.ContainsAny(c.authority, "/\\[] \t\r\n") {
		return nil, "", errors.New("设备 TLS gRPC 需要有效端口、证书、私钥及名称")
	}
	for _, port := range otherPorts {
		if c.grpcPort == port {
			return nil, "", errors.New("设备 TLS gRPC 与现有监听端口冲突")
		}
	}
	info, err := os.Lstat(c.keyFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, "", errors.New("设备 TLS gRPC 私钥需要权限受限的普通文件")
	}
	pair, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, "", errors.New("设备 TLS gRPC 证书或私钥无效")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	now := time.Now()
	if err != nil || leaf.VerifyHostname(c.authority) != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, "", errors.New("设备 TLS gRPC 证书不匹配配置的名称或有效期")
	}
	var caPEM string
	if c.caFile != "" {
		f, err := os.Stat(c.caFile)
		if err != nil || !f.Mode().IsRegular() || f.Size() > 64<<10 {
			return nil, "", errors.New("设备 TLS gRPC 信任文件无效")
		}
		raw, err := os.ReadFile(c.caFile)
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(raw) {
			return nil, "", errors.New("设备 TLS gRPC 信任文件无效")
		}
		intermediates := x509.NewCertPool()
		for _, der := range pair.Certificate[1:] {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, "", errors.New("设备 TLS gRPC 证书链无效")
			}
			intermediates.AddCert(cert)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: c.authority, Roots: roots, Intermediates: intermediates, CurrentTime: now}); err != nil {
			return nil, "", errors.New("设备 TLS gRPC 证书链与配置的信任根不匹配")
		}
		caPEM = string(raw)
	}
	return &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}, caPEM, nil
}

func (c setupServeConfig) enable(srv *server.Server, db store.Store, artifactDir, proxyHost, caPEM string, directHTTPS bool) (*store.SetupStore, error) {
	if !c.on {
		if c.origin != "" || c.trustProxyIP || c.kitSignerFile != "" {
			return nil, errors.New("装机 origin 与代理信任选项需要 --web-setup")
		}
		return nil, nil
	}
	if c.grpcPort == 0 || !directHTTPS && proxyHost == "" ||
		c.trustProxyIP && proxyHost == "" {
		return nil, errors.New("Web 装机需要 HTTPS 和设备 TLS gRPC")
	}
	if !directHTTPS && !strings.EqualFold(c.origin, "https://"+proxyHost) {
		return nil, errors.New("Web 装机 origin 必须匹配可信 Dashboard 代理")
	}
	signerInfo, err := os.Stat(c.kitSignerFile)
	if err != nil || !signerInfo.Mode().IsRegular() || signerInfo.Size() > 128 {
		return nil, errors.New("Web 装机需要已配置的套件签名公钥文件")
	}
	rawSigner, err := os.ReadFile(c.kitSignerFile)
	signer, signerErr := base64.RawURLEncoding.Strict().DecodeString(strings.TrimSpace(string(rawSigner)))
	if err != nil || signerErr != nil || len(signer) != ed25519.PublicKeySize {
		return nil, errors.New("Web 装机套件签名公钥配置无效")
	}
	pepper, pepperErr := hex.DecodeString(os.Getenv("DEVICEOPS_SETUP_PEPPER"))
	key, keyErr := hex.DecodeString(os.Getenv("DEVICEOPS_SETUP_SESSION_KEY"))
	if pepperErr != nil || keyErr != nil {
		return nil, errors.New("Web 装机运行态密钥配置无效")
	}
	keyID := os.Getenv("DEVICEOPS_SETUP_PEPPER_ID")
	if keyID == "" {
		keyID = "current"
	}
	var previous map[string][]byte
	oldID, oldValue := os.Getenv("DEVICEOPS_SETUP_PREVIOUS_PEPPER_ID"), os.Getenv("DEVICEOPS_SETUP_PREVIOUS_PEPPER")
	if oldID != "" || oldValue != "" {
		raw, err := hex.DecodeString(oldValue)
		if err != nil || oldID == "" || len(raw) != 32 {
			return nil, errors.New("Web 装机的历史 pepper 配置无效")
		}
		previous = map[string][]byte{oldID: raw}
	}
	setup, err := store.NewSetupStore(db, store.SetupStoreConfig{PepperID: keyID,
		Pepper: pepper, SessionKey: key, PreviousPeppers: previous})
	if err != nil {
		return nil, errors.New("Web 装机需要 PostgreSQL 及独立运行态密钥")
	}
	endpoint := c.endpoint
	if endpoint == "" {
		endpoint = net.JoinHostPort(c.authority, strconv.Itoa(c.grpcPort))
	}
	dir, err := filepath.Abs(filepath.Join(artifactDir, "setup"))
	if err != nil {
		return nil, errors.New("Web 装机套件目录无效")
	}
	if err := srv.EnableSetup(setup, server.SetupHTTPConfig{Origin: c.origin, ArtifactRoot: dir,
		GRPCAddress: endpoint, GRPCServerName: c.authority, GRPCCAPEM: caPEM, TrustPrivateProxyIP: c.trustProxyIP,
		TrustedKitSigner: signer}); err != nil {
		return nil, err
	}
	return setup, nil
}
