//go:build rs4dev && ad5platform

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	broker "github.com/QF1987/device-agent/protectedtransport"
	files "github.com/QF1987/device-agent/protectedtransport/internal/privatefiles"
	fixture "github.com/QF1987/device-agent/protectedtransport/platformtest"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
	auth "github.com/QF1987/deviceops-protected-proto/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) < 3 {
		return errors.New("S2 test-only mode and explicit root required")
	}
	mode, root := os.Args[1], os.Args[2]
	root, e := filepath.Abs(root)
	if e != nil {
		return e
	}
	switch mode {
	case "pipe-probe":
		r, w, e := os.Pipe()
		if e != nil {
			return e
		}
		defer r.Close()
		defer w.Close()
		e = w.SetWriteDeadline(time.Now().Add(time.Second))
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"writeDeadlineError": c.FormatErr(e), "OS": runtime.GOOS, "arch": runtime.GOARCH})
	case "preflight":
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"OS": runtime.GOOS, "arch": runtime.GOARCH, "pid": os.Getpid(), "parent": os.Getppid(), "root": root, "testOnly": true})
	case "prepare":
		if _, e = os.Stat(root); !os.IsNotExist(e) {
			return errors.New("fresh root required")
		}
		if e = os.Mkdir(root, 0700); e != nil {
			return e
		}
		return files.Prepare(filepath.Join(root, "bootstrap.json"))
	case "control":
		if len(os.Args) != 4 {
			return errors.New("explicit bounded control op")
		}
		cfg, e := fixture.Load(filepath.Join(root, "bootstrap.json"))
		if e != nil {
			return e
		}
		req, e := http.NewRequest("POST", "http://"+controlAddress(cfg.RelayBind)+"/"+os.Args[3], nil)
		if e != nil {
			return e
		}
		req.Header.Set("X-S2-Token", cfg.ControlToken)
		cl := http.Client{Timeout: 12 * time.Second}
		resp, e := cl.Do(req)
		if e != nil {
			return e
		}
		defer resp.Body.Close()
		b, e := io.ReadAll(io.LimitReader(resp.Body, 131073))
		if e != nil || len(b) > 131072 {
			return errors.New("control bound")
		}
		if resp.StatusCode != 200 {
			return fmt.Errorf("control HTTP%d: %s", resp.StatusCode, b)
		}
		_, e = os.Stdout.Write(b)
		return e
	case "serve":
		return serve(root)
	case "quarantine":
		cfg, e := fixture.Load(filepath.Join(root, "bootstrap.json"))
		if e != nil {
			return e
		}
		a, e := cfg.Authority()
		if e != nil {
			return e
		}
		ctx, cn := context.WithTimeout(context.Background(), 8*time.Second)
		defer cn()
		w, e := broker.StartWorker(ctx, a, cfg.Worker)
		if e != nil {
			return e
		}
		defer w.Close(ctx)
		cert, _, te := cfg.TLS(true)
		if te != nil {
			return te
		}
		if b, be := broker.NewBroker(a, w, ed25519.PrivateKey(cfg.Evidence), cert.Certificate[0], cfg.Signed.Body.BrokerReceiptPath); !errors.Is(be, c.ErrClosed) || b != nil {
			return errors.New("restart incorrectly issued Broker")
		}
		s, e := w.QueryLocal(ctx)
		if e != nil {
			return e
		}
		if s.Stage != pb.Stage_START_DISABLED || (s.OriginalInbox && len(s.G) != 32) {
			return errors.New("explicit restart quarantine stage/G required")
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"startDisabled": true, "snapshot": s, "OS": runtime.GOOS, "arch": runtime.GOARCH})
	default:
		return errors.New("unknown test mode")
	}
}
func serve(root string) (err error) {
	cfg, e := fixture.Load(filepath.Join(root, "bootstrap.json"))
	if e != nil {
		return e
	}
	if len(cfg.ControlToken) != 64 {
		return errors.New("control token bound")
	}
	a, e := cfg.Authority()
	if e != nil {
		return e
	}
	cert, roots, e := cfg.TLS(true)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(cfg.Worker.DBPath), 0700); e != nil {
		return e
	}
	if e = files.Prepare(cfg.Worker.DBPath); e != nil {
		return e
	}
	ctx, cn := context.WithTimeout(context.Background(), 8*time.Second)
	defer cn()
	var w *broker.OwnedWorker
	if cfg.Provision {
		cap, e := broker.ProvisionLocal(ctx, a, cfg.Worker)
		if e != nil {
			return e
		}
		w, e = broker.StartWorker(ctx, a, cfg.Worker, cap)
		if e != nil {
			return e
		}
	} else {
		w, e = broker.StartWorker(ctx, a, cfg.Worker)
		if e != nil {
			return e
		}
	}
	owner := &cleanupOwner{root: root, worker: w}
	defer owner.finish(&err)
	b, e := broker.NewBroker(a, w, ed25519.PrivateKey(cfg.Evidence), cert.Certificate[0], cfg.Signed.Body.BrokerReceiptPath)
	if e != nil {
		return e
	}
	owner.broker = b
	listener, e := net.Listen("tcp", "127.0.0.1:25443")
	if e != nil {
		return e
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(auth.TLSConfig(cert, roots, true))))
	pb.RegisterProtectedBrokerServer(server, b)
	served := make(chan struct{})
	owner.server = server
	owner.listener = listener
	owner.served = served
	go func() { defer close(served); _ = server.Serve(listener) }()
	relay, e := newRelay(cfg.RelayBind, listener.Addr().String())
	if e != nil {
		return e
	}
	owner.relay = relay
	finish := make(chan struct{})
	var once sync.Once
	var killed atomic.Bool
	owner.killed = &killed
	controlHost, _, ce := net.SplitHostPort(cfg.RelayBind)
	if ce != nil {
		return ce
	}
	control, e := net.Listen("tcp", net.JoinHostPort(controlHost, "25444"))
	if e != nil {
		return e
	}
	owner.control = control
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(out http.ResponseWriter, req *http.Request) {
		if !owner.handlers.enter() {
			http.Error(out, "closing", 503)
			return
		}
		defer owner.handlers.wg.Done()
		if req.Method != "POST" || req.Header.Get("X-S2-Token") != cfg.ControlToken {
			http.Error(out, "denied", 403)
			return
		}
		var value any
		var e error
		cc, cl := context.WithTimeout(context.Background(), 8*time.Second)
		defer cl()
		switch req.URL.Path {
		case "/precheck":
			raw, re := io.ReadAll(io.LimitReader(req.Body, 131073))
			if re != nil || len(raw) > 131072 {
				e = c.ErrBinding
				break
			}
			_, e = a.ValidateWire(raw, true)
		case "/diagnose":
			raw, re := os.ReadFile(filepath.Join(root, "outbox.wire"))
			if re != nil {
				e = re
				break
			}
			f, ve := a.ValidateWire(raw, true)
			lo, hi, ie := a.Interval()
			value = map[string]any{"wireValidationError": c.FormatErr(ve), "intervalError": c.FormatErr(ie), "lo": lo, "hi": hi, "issued": f.Binding.Issued, "until": f.Binding.Until, "staticActual": c.StaticDigest(f.Binding), "staticExpected": c.StaticDigest(a.Profile().Binding)}
		case "/query":
			value, e = w.QueryLocal(cc)
		case "/release-prepare":
			e = w.ReleaseLocal(cc, "prepare")
		case "/release-after":
			e = w.ReleaseLocal(cc, "after")
		case "/release-helper":
			e = w.ReleaseLocal(cc, "helper")
		case "/revoke-execute":
			a.RevokeLocal(true, false, false)
		case "/revoke-read":
			a.RevokeLocal(false, true, false)
		case "/fail-write":
			e = w.FailWriteLocal(cc)
		case "/kill-worker":
			e = w.KillLocal(cc)
			killed.Store(true)
		case "/close":
			defer once.Do(func() { close(finish) })
		default:
			http.Error(out, "unknown fixed op", 400)
			return
		}
		if e != nil {
			http.Error(out, e.Error(), 409)
			return
		}
		if value == nil {
			value = map[string]any{"ok": true}
		}
		_ = json.NewEncoder(out).Encode(value)
	})
	httpServer := http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 3 * time.Second}
	controlDone := make(chan struct{})
	owner.http = &httpServer
	owner.controlDone = controlDone
	go func() { defer close(controlDone); _ = httpServer.Serve(control) }()
	exe, _ := os.Executable()
	raw, _ := os.ReadFile(exe)
	hello := map[string]any{"address": relay.l.Addr().String(), "brokerLoopback": listener.Addr().String(), "workerPID": w.PIDLocal(), "pid": os.Getpid(), "parent": os.Getppid(), "OS": runtime.GOOS, "arch": runtime.GOARCH, "exeSHA256": c.SHA(raw), "profileSHA256": c.SHA(c.Canonical(cfg.Signed.Body)), "testOnly": true}
	hb, _ := json.Marshal(hello)
	if e = os.WriteFile(filepath.Join(root, "hello.json"), hb, 0600); e != nil {
		return e
	}
	fmt.Println(string(hb))
	select {
	case <-finish:
	case <-time.After(9 * time.Minute):
		err = errors.New("S2 independent runtime budget expired")
	}

	return err
}

type relay struct {
	l      net.Listener
	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]bool
	wg     sync.WaitGroup
}

func newRelay(bind, target string) (*relay, error) {
	host, _, e := net.SplitHostPort(bind)
	if e != nil {
		return nil, e
	}
	ip := net.ParseIP(host)
	if ip == nil || (!ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()) {
		return nil, errors.New("explicit private relay IP required")
	}
	l, e := net.Listen("tcp", bind)
	if e != nil {
		return nil, e
	}
	r := &relay{l: l, conns: map[net.Conn]bool{}}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			a, e := l.Accept()
			if e != nil {
				return
			}
			r.mu.Lock()
			if r.closed {
				r.mu.Unlock()
				a.Close()
				return
			}
			r.conns[a] = true
			r.wg.Add(1)
			r.mu.Unlock()
			go func() {
				defer r.wg.Done()
				defer func() { a.Close(); r.mu.Lock(); delete(r.conns, a); r.mu.Unlock() }()
				b, e := net.DialTimeout("tcp", target, 3*time.Second)
				if e != nil {
					return
				}
				r.mu.Lock()
				if r.closed {
					r.mu.Unlock()
					b.Close()
					return
				}
				r.conns[b] = true
				r.mu.Unlock()
				defer func() { b.Close(); r.mu.Lock(); delete(r.conns, b); r.mu.Unlock() }()
				done := make(chan struct{})
				go func() { _, _ = io.Copy(a, b); a.Close(); b.Close(); close(done) }()
				_, _ = io.Copy(b, a)
				a.Close()
				b.Close()
				<-done
			}()
		}
	}()
	return r, nil
}
func (r *relay) Close() {
	r.mu.Lock()
	r.closed = true
	r.l.Close()
	for conn := range r.conns {
		conn.Close()
	}
	r.mu.Unlock()
	r.wg.Wait()
}

func controlAddress(bind string) string {
	h, _, _ := net.SplitHostPort(bind)
	return net.JoinHostPort(h, "25444")
}

// All started resources register before any subsequent fallible operation.
type handlerGroup struct {
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

func (g *handlerGroup) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.wg.Add(1)
	return true
}
func (g *handlerGroup) seal() { g.mu.Lock(); g.closed = true; g.mu.Unlock() }

type cleanupOwner struct {
	root                string
	worker              *broker.OwnedWorker
	broker              *broker.Broker
	listener, control   net.Listener
	server              *grpc.Server
	served, controlDone chan struct{}
	relay               *relay
	http                *http.Server
	handlers            handlerGroup
	killed              *atomic.Bool
}

func (o *cleanupOwner) finish(result *error) {
	ctx, cn := context.WithTimeout(context.Background(), 10*time.Second)
	defer cn()
	proof := map[string]any{"workerRegistered": o.worker != nil, "grpcRegistered": o.server != nil, "relayRegistered": o.relay != nil, "controlRegistered": o.control != nil, "unknownDoesNotPromoteReceipt": true}
	var cleanupError error
	if o.server != nil {
		o.server.Stop()
	}
	if o.listener != nil {
		o.listener.Close()
	}
	if o.relay != nil {
		o.relay.Close()
		proof["relayJoined"] = true
	}
	if o.served != nil {
		select {
		case <-o.served:
			proof["grpcServeReturned"] = true
		case <-ctx.Done():
			cleanupError = errors.New("grpc Serve return UNKNOWN")
		}
	}
	o.handlers.seal()
	if o.http != nil {
		shutdown := o.http.Shutdown(ctx)
		if shutdown != nil {
			o.http.Close()
			proof["httpShutdownError"] = shutdown.Error()
			cleanupError = shutdown
		}
	} else if o.control != nil {
		o.control.Close()
	}
	if o.controlDone != nil {
		select {
		case <-o.controlDone:
			proof["controlServeReturned"] = true
		case <-ctx.Done():
			cleanupError = errors.New("HTTP Serve return UNKNOWN")
		}
	}
	handlersDone := make(chan struct{})
	go func() { o.handlers.wg.Wait(); close(handlersDone) }()
	select {
	case <-handlersDone:
		proof["controlHandlersReturned"] = true
	case <-ctx.Done():
		proof["controlHandlersReturned"] = false
		cleanupError = errors.New("HTTP handlers UNKNOWN")
	}
	if o.broker != nil {
		e := o.broker.Close(ctx)
		proof["brokerCleanupError"] = c.FormatErr(e)
		if e != nil && !(o.killed != nil && o.killed.Load()) {
			cleanupError = e
		}
	}
	if o.worker != nil {
		e := o.worker.Close(ctx)
		proof["workerWaitReturned"] = true
		proof["workerCloseError"] = c.FormatErr(e)
		if e != nil && !(o.killed != nil && o.killed.Load()) {
			cleanupError = e
		}
	}
	proof["cleanupError"] = c.FormatErr(cleanupError)
	proof["operationError"] = c.FormatErr(*result)
	proof["workerKilled"] = o.killed != nil && o.killed.Load()
	if *result == nil {
		*result = cleanupError
	}
	raw, _ := json.Marshal(proof)
	if e := os.WriteFile(filepath.Join(o.root, "exit.json"), raw, 0600); e != nil && *result == nil {
		*result = e
	}
}
