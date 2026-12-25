package cmd

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"github.com/QF1987/terminal-agent-go/internal/features"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/server"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/spf13/cobra"
)

var serveJarvisAgent jarvisAgentServeConfig

const jarvisShutdownReserve = 100 * time.Millisecond

type jarvisAgentServeConfig struct {
	enabled                     bool
	addr, cert, key, ca, grants string
}

type jarvisAgentRuntime struct {
	listener net.Listener
	http     *http.Server
	pg       *store.PGStore
	cancel   context.CancelFunc
}

func addJarvisAgentServeFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.BoolVar(&serveJarvisAgent.enabled, "jarvis-agent", false, "启用 Jarvis 只读调查和审批前起草")
	f.StringVar(&serveJarvisAgent.addr, "jarvis-agent-worker-addr", "", "独立 Worker loopback mTLS 监听地址")
	f.StringVar(&serveJarvisAgent.cert, "jarvis-agent-worker-tls-cert", "", "Worker 监听服务端证书")
	f.StringVar(&serveJarvisAgent.key, "jarvis-agent-worker-tls-key", "", "Worker 监听私有服务端密钥")
	f.StringVar(&serveJarvisAgent.ca, "jarvis-agent-worker-client-ca", "", "专用 Worker 客户端 CA")
	f.StringVar(&serveJarvisAgent.grants, "jarvis-agent-worker-grants", "", "专用 Worker 叶证书指纹授权文件")
}

func (cfg jarvisAgentServeConfig) open(ctx context.Context, srv *server.Server, st store.Store, official bool, molePeripheralMask uint8, otherCAs ...string) (*jarvisAgentRuntime, error) {
	if !cfg.enabled {
		return nil, nil
	}
	if !features.Full {
		return nil, errors.New("Jarvis Agent Worker requires a full build")
	}
	pg, ok := st.(*store.PGStore)
	if !ok || !official || !deviceCarrierBind(cfg.addr, true, false) ||
		cfg.cert == "" || cfg.key == "" || cfg.ca == "" || cfg.grants == "" {
		return nil, errors.New("Jarvis Agent requires the official PG Dashboard and a dedicated loopback mTLS worker")
	}
	pair, err := loadDeviceCarrierKeyPair(cfg.cert, cfg.key)
	if err != nil {
		return nil, errors.New("invalid Jarvis Agent Worker server certificate")
	}
	ca, err := os.ReadFile(cfg.ca)
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid Jarvis Agent Worker client CA")
	}
	for _, path := range otherCAs {
		if path == "" {
			continue
		}
		other, err := os.ReadFile(path)
		if err != nil || deviceCarrierCAOverlap(ca, other) {
			return nil, errors.New("Jarvis Agent Worker CA must be independent of device and recovery CAs")
		}
	}
	grants, err := loadJarvisAgentGrants(cfg.grants)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", cfg.addr)
	if err != nil {
		return nil, errors.New("Jarvis Agent Worker loopback listener unavailable")
	}
	workerContext, cancel := context.WithCancel(ctx)
	httpServer := &http.Server{
		Handler: server.NewJarvisAgentWorkerHandler(pg, grants, server.JarvisAgentWorkerOptions{
			MoleSummaryV1: os.Getenv("DEVICEOPS_JARVIS_AGENT_MOLE_SUMMARY_V1") == "1", MolePeripheralMask: molePeripheralMask,
		}),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs: pool, Certificates: []tls.Certificate{pair},
		},
		BaseContext:       func(net.Listener) context.Context { return workerContext },
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       8 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	runtime := &jarvisAgentRuntime{listener: listener, http: httpServer, pg: pg, cancel: cancel}
	if !srv.HasJarvisLLMManager() {
		caller, plannerErr := jarvisquery.OpenAIToolCallerFromEnv()
		if plannerErr != nil {
			log.Print("JARVIS_CONSOLE_PLANNER_CONFIGURATION_UNAVAILABLE")
		}
		srv.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(caller, srv.JarvisRetriever()))
	}
	srv.EnableJarvisAgentChat()
	srv.SetJarvisWorkerEnabled(true)
	go func() {
		if err := httpServer.ServeTLS(listener, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			shutdown, finish := context.WithTimeout(context.Background(), serveShutdownBudget)
			defer finish()
			shutdownJarvisAgent(shutdown, srv, runtime, nil)
			log.Print("JARVIS_AGENT_WORKER_LISTENER_STOPPED")
		}
	}()
	go runtime.reconcile(workerContext)
	return runtime, nil
}

func (r *jarvisAgentRuntime) stop(ctx context.Context) {
	r.cancel()
	if r.http.Shutdown(ctx) != nil {
		_ = r.http.Close()
	}
	_ = r.listener.Close()
}

type jarvisAgentTraceShutdown interface {
	StopJarvisTraceAdmissions()
	DisableJarvisAgentChat()
	CloseJarvisTrace(context.Context)
}

func shutdownJarvisAgent(ctx context.Context, srv jarvisAgentTraceShutdown, runtime *jarvisAgentRuntime, stopAdditional func(context.Context), producers ...*http.Server) {
	srv.StopJarvisTraceAdmissions()
	srv.DisableJarvisAgentChat()
	producerCtx := ctx
	if deadline, ok := ctx.Deadline(); ok && runtime != nil {
		// Leave time to cancel an in-flight export and reap its worker after stopping producers.
		var cancel context.CancelFunc
		producerCtx, cancel = context.WithDeadline(ctx, deadline.Add(-jarvisShutdownReserve))
		defer cancel()
	}
	var stopped sync.WaitGroup
	if runtime != nil {
		stopped.Go(func() { runtime.stop(producerCtx) })
	}
	if stopAdditional != nil {
		stopped.Go(func() { stopAdditional(producerCtx) })
	}
	for _, producer := range producers {
		if producer != nil {
			stopped.Go(func() {
				if producer.Shutdown(producerCtx) != nil {
					_ = producer.Close()
				}
			})
		}
	}
	stopped.Wait()
	srv.CloseJarvisTrace(ctx)
}

func (r *jarvisAgentRuntime) reconcile(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		work, cancel := context.WithTimeout(ctx, 4*time.Second)
		if err := r.pg.BackfillJarvisAgentResumeOutbox(work, 32); err != nil && ctx.Err() == nil {
			log.Print("JARVIS_AGENT_OUTBOX_BACKFILL_DEFERRED")
		}
		if err := r.pg.ProcessJarvisAgentResumeOutbox(work, 32); err != nil && ctx.Err() == nil {
			log.Print("JARVIS_AGENT_OUTBOX_RECONCILE_DEFERRED")
		}
		if err := r.pg.ProjectJarvisAgentGovernance(work, 32); err != nil && ctx.Err() == nil {
			log.Print("JARVIS_AGENT_GOVERNANCE_PROJECTION_DEFERRED")
		}
		if err := r.pg.ExpireJarvisAgentRuns(work, 32); err != nil && ctx.Err() == nil {
			log.Print("JARVIS_AGENT_EXPIRATION_DEFERRED")
		}
		if err := r.pg.ExpireJarvisConsoleTurns(work, 30*time.Second, 32); err != nil && ctx.Err() == nil {
			log.Print("JARVIS_CONSOLE_TURN_EXPIRATION_DEFERRED")
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func loadJarvisAgentGrants(path string) (map[string]server.JarvisAgentWorkerGrant, error) {
	invalid := errors.New("invalid Jarvis Agent Worker grants")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 32768 {
		return nil, invalid
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 32768 {
		return nil, invalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, invalid
	}
	grants := make(map[string]server.JarvisAgentWorkerGrant)
	for d.More() {
		token, err := d.Token()
		fingerprint, ok := token.(string)
		if err != nil || !ok || grants[fingerprint].Worker != "" || len(grants) == 32 {
			return nil, invalid
		}
		var grant server.JarvisAgentWorkerGrant
		if d.Decode(&grant) != nil || !server.ValidJarvisAgentWorkerGrant(fingerprint, grant) {
			return nil, invalid
		}
		grants[fingerprint] = grant
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') || len(grants) == 0 || d.Decode(new(any)) != io.EOF {
		return nil, invalid
	}
	return grants, nil
}
