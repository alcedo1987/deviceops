package cmd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/server"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

type deviceCarrierServeConfig struct {
	terminalConfig      bool
	addr, cert, key, ca string
}

func (cfg deviceCarrierServeConfig) resolve(legacy terminalFilePullServeConfig) (deviceCarrierServeConfig, error) {
	for _, alias := range []struct {
		flag     string
		value    *string
		previous string
	}{
		{"grpc-addr", &cfg.addr, legacy.addr},
		{"tls-cert", &cfg.cert, legacy.cert},
		{"tls-key", &cfg.key, legacy.key},
		{"client-ca", &cfg.ca, legacy.ca},
	} {
		if *alias.value != "" && alias.previous != "" && *alias.value != alias.previous {
			return cfg, errors.New("conflicting --device-carrier-" + alias.flag + " and --terminal-file-pull-" + alias.flag)
		}
		if *alias.value == "" {
			*alias.value = alias.previous
		}
	}
	return cfg, nil
}

func deviceCarrierBind(addr string, isolated, ephemeral bool) bool {
	host, port, err := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	number, portErr := strconv.Atoi(port)
	return err == nil && portErr == nil && ip != nil && number >= 0 && number <= 65535 &&
		(!isolated || ip.IsLoopback()) && (number != 0 || ephemeral && ip.IsLoopback())
}

func loadDeviceCarrierKeyPair(cert, key string) (tls.Certificate, error) {
	info, err := os.Lstat(key)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return tls.Certificate{}, errors.New("device carrier requires private regular PEM key files")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return tls.Certificate{}, errors.New("cannot load device carrier PEM material")
	}
	return pair, nil
}

type deviceCarrierRuntime struct {
	listener       net.Listener
	http           *http.Server
	router         *server.DeviceCarrier
	terminalFile   *terminalFilePullRuntime
	terminalConfig *server.TerminalConfigCarrier
	stopC4         sync.Once
	stopC2         sync.Once
	stopAll        sync.Once
	stopped        chan struct{}
}

func (cfg deviceCarrierServeConfig) open(srv *server.Server, st store.Store, c4 terminalFilePullServeConfig,
	recoveryCA, legacyDir string) (*deviceCarrierRuntime, error) {
	enableConfig := cfg.terminalConfig || cfg.configRecoveryNeeded(st)
	if !c4.active() && !enableConfig {
		return nil, nil
	}
	if !deviceCarrierBind(cfg.addr, false, enableConfig || c4.isolated) ||
		cfg.cert == "" || cfg.key == "" || cfg.ca == "" {
		return nil, errors.New("device carrier requires an explicit gRPC address and dedicated mTLS materials")
	}
	cert, err := loadDeviceCarrierKeyPair(cfg.cert, cfg.key)
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(cfg.ca)
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("cannot load device carrier client CA")
	}
	if recoveryCA != "" {
		recovery, err := os.ReadFile(recoveryCA)
		if err != nil || deviceCarrierCAOverlap(ca, recovery) {
			return nil, errors.New("device carrier client CA must be independent of Jarvis recovery")
		}
	}
	listener, err := net.Listen("tcp", cfg.addr)
	if err != nil {
		return nil, errors.New("cannot listen on the device carrier gRPC address")
	}
	runtime := &deviceCarrierRuntime{listener: listener, stopped: make(chan struct{})}
	var file *server.TerminalFilePullCarrier
	if c4.active() {
		runtime.terminalFile, err = c4.open(srv, st, cfg.addr, os.Getenv("TERMINAL_FILE_PULL_STORAGE_DIR"), legacyDir, cert, pool)
		if err != nil {
			log.Printf("终端文件专用入口启动失败: %v", err)
		} else {
			file = runtime.terminalFile.carrier
		}
	}
	if enableConfig {
		runtime.terminalConfig, err = srv.NewManagedTerminalConfigCarrier(cfg.terminalConfig)
		if err != nil {
			log.Printf("终端配置专用入口启动失败: %v", err)
		}
	}
	if file == nil && runtime.terminalConfig == nil {
		_ = listener.Close()
		return nil, errors.New("device carrier has no healthy services")
	}
	runtime.router = server.NewDeviceCarrier(file, runtime.terminalConfig)
	runtime.http = newDeviceCarrierHTTPServer(runtime.router, cert, pool)
	return runtime, nil
}

func (cfg deviceCarrierServeConfig) configRecoveryNeeded(st store.Store) bool {
	if cfg.addr == "" || cfg.cert == "" || cfg.key == "" || cfg.ca == "" {
		return false
	}
	ledger, ok := st.(interface {
		HasTerminalConfigRecovery(context.Context) (bool, error)
	})
	if !ok {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	recovery, err := ledger.HasTerminalConfigRecovery(ctx)
	if err != nil {
		log.Print("终端配置恢复账本暂不可用")
		return false
	}
	return recovery
}

func newDeviceCarrierHTTPServer(handler http.Handler, cert tls.Certificate, pool *x509.CertPool) *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	return &http.Server{
		Handler: handler, Protocols: protocols,
		HTTP2: &http.HTTP2Config{MaxConcurrentStreams: server.DeviceCarrierMaxConcurrentStreams},
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs: pool, Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"},
		},
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

func (r *deviceCarrierRuntime) start(ctx context.Context) {
	var uploadFailures <-chan error
	if r.terminalFile != nil {
		r.terminalFile.start(ctx)
		uploadFailures = r.terminalFile.failures
	}
	listenerFailures := make(chan error, 1)
	go func() {
		if err := r.http.ServeTLS(r.listener, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			listenerFailures <- errors.New("device carrier gRPC listener stopped unexpectedly")
		}
	}()
	go func() {
		for {
			select {
			case <-r.stopped:
				return
			case err := <-uploadFailures:
				log.Printf("终端文件专用入口异常: %v", err)
				uploadFailures = nil
				closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				r.stopTerminalFile(closeCtx)
				if !r.router.HasServices() {
					r.stop(closeCtx)
				}
				cancel()
			case err := <-listenerFailures:
				log.Printf("共享设备 mTLS 入口异常: %v", err)
				closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				r.stop(closeCtx)
				cancel()
				return
			}
		}
	}()
}

func (r *deviceCarrierRuntime) stopTerminalFile(ctx context.Context) {
	r.stopC4.Do(func() {
		r.router.StopTerminalFilePull()
		if r.terminalFile != nil {
			r.terminalFile.stop(ctx)
		}
	})
}

func (r *deviceCarrierRuntime) stopTerminalConfig() {
	r.stopC2.Do(func() {
		r.router.StopTerminalConfig()
		if r.terminalConfig != nil {
			r.terminalConfig.Close()
		}
	})
}

func (r *deviceCarrierRuntime) stop(ctx context.Context) {
	r.stopAll.Do(func() {
		close(r.stopped)
		r.stopTerminalConfig()
		r.stopTerminalFile(ctx)
		if err := r.http.Shutdown(ctx); err != nil {
			_ = r.http.Close()
		}
		_ = r.listener.Close()
	})
}

func deviceCarrierCAOverlap(a, b []byte) bool {
	keys := make(map[string]bool)
	for _, der := range deviceCarrierCertificateKeys(a) {
		keys[der] = true
	}
	for _, der := range deviceCarrierCertificateKeys(b) {
		if keys[der] {
			return true
		}
	}
	return false
}

func deviceCarrierCertificateKeys(data []byte) []string {
	var result []string
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			return result
		}
		data = rest
		if block.Type == "CERTIFICATE" {
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				result = append(result, string(cert.RawSubjectPublicKeyInfo))
			}
		}
	}
}
