package cmd

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

func TestServeMetricsKeepsJarvisTracePrivate(t *testing.T) {
	const family = "jarvis_console_trace_export_total"
	for _, tc := range []struct {
		name, host, addr  string
		loopback, private bool
	}{
		{name: "default", addr: ":9091"},
		{name: "IPv4 wildcard", host: "0.0.0.0", addr: "0.0.0.0:9091"},
		{name: "IPv6 wildcard", host: "::", addr: "[::]:9091"},
		{name: "existing loopback", host: "127.0.0.1", addr: "127.0.0.1:9091", private: true},
		{name: "explicit loopback", addr: "127.0.0.1:9091", loopback: true, private: true},
		{name: "public after private", addr: ":9091"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metrics := newServeMetricsServer(tc.host, 9091, tc.loopback)
			if metrics.Addr != tc.addr {
				t.Fatalf("metrics address: got %s, want %s", metrics.Addr, tc.addr)
			}
			req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			res := httptest.NewRecorder()
			metrics.Handler.ServeHTTP(res, req)
			body := res.Body.String()
			if res.Code != http.StatusOK || !strings.Contains(body, "go_goroutines ") {
				t.Fatalf("default metrics scrape failed: %d", res.Code)
			}
			want := 0
			if tc.private {
				want = 11
			}
			if got := strings.Count(body, family+"{"); got != want {
				t.Fatalf("exporter series: got %d, want %d", got, want)
			}
			if !tc.private && strings.Contains(body, family) {
				t.Fatal("exporter family metadata exposed on a public binding")
			}
		})
	}
}

type jarvisTestTraceShutdown struct {
	calls   []string
	onClose func(context.Context)
}

func (s *jarvisTestTraceShutdown) StopJarvisTraceAdmissions() {
	s.calls = append(s.calls, "admissions")
}

func (s *jarvisTestTraceShutdown) DisableJarvisAgentChat() {
	s.calls = append(s.calls, "agent")
}

func (s *jarvisTestTraceShutdown) CloseJarvisTrace(ctx context.Context) {
	s.calls = append(s.calls, "trace")
	s.onClose(ctx)
}

// The worker may own its bound listener before ServeTLS starts tracking it.
type jarvisTestUnservedListener struct {
	net.Listener
	closed chan struct{}
}

func (l *jarvisTestUnservedListener) Close() error {
	close(l.closed)
	return nil
}

func TestJarvisAgentStartupRollbackClosesWorkerBeforeTrace(t *testing.T) {
	for _, tc := range []struct {
		name         string
		parentBudget time.Duration
	}{
		{name: "startup failure", parentBudget: serveShutdownBudget},
		{name: "shutdown budget expired", parentBudget: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shutdown, finish := context.WithTimeout(context.Background(), tc.parentBudget)
			defer finish()
			worker, stopWorker := context.WithCancel(context.Background())
			defer stopWorker()
			listener := &jarvisTestUnservedListener{closed: make(chan struct{})}
			runtime := &jarvisAgentRuntime{listener: listener, http: &http.Server{}, cancel: stopWorker}
			trace := &jarvisTestTraceShutdown{onClose: func(ctx context.Context) {
				if worker.Err() == nil {
					t.Error("trace closed while worker context was still active")
				}
				select {
				case <-listener.closed:
				default:
					t.Error("trace closed while the unserved worker listener was still open")
				}
				if ctx != shutdown || (tc.parentBudget == 0 && ctx.Err() == nil) {
					t.Error("trace did not inherit the server shutdown budget")
				}
			}}
			shutdownJarvisAgent(shutdown, trace, runtime, func(producerCtx context.Context) {
				end, _ := shutdown.Deadline()
				if producerEnd, ok := producerCtx.Deadline(); !ok || !producerEnd.Equal(end.Add(-jarvisShutdownReserve)) {
					t.Error("producer shutdown did not leave a margin for exporter cleanup")
				}
			})
			if !slices.Equal(trace.calls, []string{"admissions", "agent", "trace"}) {
				t.Fatalf("shutdown order: %v", trace.calls)
			}
		})
	}
}

type blockingServeHeartbeat struct {
	v1.UnimplementedDeviceServiceServer
	started chan struct{}
	release chan struct{}
}

func (s *blockingServeHeartbeat) Heartbeat(context.Context, *v1.HeartbeatRequest) (*v1.HeartbeatResponse, error) {
	close(s.started)
	<-s.release
	return &v1.HeartbeatResponse{}, nil
}

func TestServeGRPCShutdownHonorsBudget(t *testing.T) {
	fixture := &blockingServeHeartbeat{started: make(chan struct{}), release: make(chan struct{})}
	defer close(fixture.release)
	listener := bufconn.Listen(64 << 10)
	defer listener.Close()
	srv := grpc.NewServer()
	v1.RegisterDeviceServiceServer(srv, fixture)
	go srv.Serve(listener)
	conn, err := grpc.NewClient("passthrough:///shutdown-test", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	callDone := make(chan error, 1)
	go func() {
		_, err := v1.NewDeviceServiceClient(conn).Heartbeat(ctx, &v1.HeartbeatRequest{})
		callDone <- err
	}()
	select {
	case <-fixture.started:
	case <-ctx.Done():
		t.Fatal("test RPC did not start")
	}
	shutdown, finish := context.WithTimeout(ctx, 30*time.Millisecond)
	defer finish()
	stopped := make(chan struct{})
	go func() {
		stopServeGRPC(shutdown, srv)
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal("graceful shutdown waited for a blocked request beyond the serve budget")
	}
	select {
	case err := <-callDone:
		if err == nil || ctx.Err() != nil {
			t.Fatal("forced shutdown did not interrupt the active RPC before the test deadline")
		}
	case <-ctx.Done():
		t.Fatal("forced shutdown left the active RPC transport open")
	}
}
