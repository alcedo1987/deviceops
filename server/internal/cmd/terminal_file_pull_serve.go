package cmd

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/QF1987/terminal-agent-go/internal/server"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

type terminalFilePullServeConfig struct {
	enabled, isolated                 bool
	addr, cert, key, ca               string // legacy aliases for the device carrier
	uploadAddr, uploadCert, uploadKey string
}

func (cfg terminalFilePullServeConfig) active() bool { return cfg.enabled || cfg.isolated }

type terminalFilePullRuntime struct {
	carrier  *server.TerminalFilePullCarrier
	upload   *http.Server
	listener net.Listener
	files    *server.TerminalFilePullStorage
	backend  server.TerminalFileCleanupBackend
	cancel   context.CancelFunc
	workers  sync.WaitGroup
	failures chan error
}

// Only C-4 owns the upload listener, its distinct identity, private storage,
// and cleanup worker. The shared device carrier supplies the authenticated CA
// and holds the RPC listener independently.
func (cfg terminalFilePullServeConfig) open(srv *server.Server, st store.Store, carrierAddr, storageDir, legacyDir string,
	rpcCert tls.Certificate, pool *x509.CertPool) (*terminalFilePullRuntime, error) {
	if cfg.enabled && cfg.isolated || !deviceCarrierBind(cfg.uploadAddr, cfg.isolated, cfg.isolated) ||
		!deviceCarrierBind(carrierAddr, cfg.isolated, cfg.isolated) ||
		carrierAddr == cfg.uploadAddr && !strings.HasSuffix(carrierAddr, ":0") {
		return nil, errors.New("terminal file pull requires separate, explicit gRPC and HTTPS listener addresses")
	}
	if cfg.uploadCert == "" || cfg.uploadKey == "" || storageDir == "" {
		return nil, errors.New("terminal file pull requires dedicated HTTPS PEM material and a private storage directory")
	}
	backend, ok := st.(*store.PGStore)
	if !ok {
		return nil, errors.New("terminal file pull requires PostgreSQL authority")
	}
	httpCert, err := loadDeviceCarrierKeyPair(cfg.uploadCert, cfg.uploadKey)
	if err != nil {
		return nil, err
	}
	rpcLeaf, rpcErr := x509.ParseCertificate(rpcCert.Certificate[0])
	httpLeaf, httpErr := x509.ParseCertificate(httpCert.Certificate[0])
	if rpcErr != nil || httpErr != nil || bytes.Equal(rpcLeaf.RawSubjectPublicKeyInfo, httpLeaf.RawSubjectPublicKeyInfo) {
		return nil, errors.New("terminal file pull gRPC and HTTPS require separate certificates and private keys")
	}
	files, err := server.NewTerminalFilePullStorage(storageDir, legacyDir)
	if err != nil {
		return nil, fmt.Errorf("terminal file pull storage: %w", err)
	}
	runtime := &terminalFilePullRuntime{files: files, backend: backend, failures: make(chan error, 1)}
	runtime.upload, err = server.NewTerminalFileUploadTLSServer(httpCert, pool, server.NewTerminalFileUploadHandler(files, backend))
	if err == nil {
		runtime.listener, err = net.Listen("tcp", cfg.uploadAddr)
		if err != nil {
			err = errors.New("cannot listen on the terminal file pull HTTPS address")
		}
	}
	if err == nil {
		runtime.carrier, err = srv.EnableTerminalFilePull(files)
	}
	if err != nil {
		runtime.closeResources()
		return nil, err
	}
	return runtime, nil
}

func (r *terminalFilePullRuntime) start(ctx context.Context) {
	workerCtx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	r.workers.Go(func() { server.RunTerminalFilePullCleanup(workerCtx, r.files, r.backend) })
	r.workers.Go(func() {
		if err := r.upload.ServeTLS(r.listener, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) && workerCtx.Err() == nil {
			r.failures <- errors.New("terminal file pull HTTPS listener stopped unexpectedly")
		}
	})
}

func (r *terminalFilePullRuntime) stop(ctx context.Context) {
	r.carrier.Close()
	if r.cancel != nil {
		r.cancel()
	}
	if err := r.upload.Shutdown(ctx); err != nil {
		_ = r.upload.Close()
	}
	r.workers.Wait()
	r.closeResources()
}

func (r *terminalFilePullRuntime) closeResources() {
	if r.listener != nil {
		_ = r.listener.Close()
	}
	_ = r.files.Close()
}
