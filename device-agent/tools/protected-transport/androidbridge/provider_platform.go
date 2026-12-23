//go:build rs4dev && ad5platform

package androidbridge

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	broker "github.com/QF1987/device-agent/protectedtransport"
	fixture "github.com/QF1987/device-agent/protectedtransport/platformtest"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"time"
)

// Local S2 test-only loader: exact PM facts still bind the signed profile.
// No Binder data or public release path can choose this provider or its path.
func installedProvider(identity broker.EmbeddedIdentity) (*c.Authority, broker.EmbeddedOptions, error) {
	root, e := platformRoot()
	if e != nil {
		return nil, broker.EmbeddedOptions{}, e
	}
	x, e := fixture.Load(filepath.Join(root, "bootstrap.json"))
	if e != nil {
		return nil, broker.EmbeddedOptions{}, e
	}
	a, e := x.Authority()
	if e != nil {
		return nil, broker.EmbeddedOptions{}, e
	}
	cert, roots, e := x.TLS(true)
	if e != nil {
		return nil, broker.EmbeddedOptions{}, e
	}
	if x.Signed.Body.BrokerDBPath != filepath.Join(root, "store", "witness.sqlite") {
		return nil, broker.EmbeddedOptions{}, errors.New("fixed S2 private store")
	}
	return a, broker.EmbeddedOptions{Identity: identity, Certificate: cert, ClientRoots: roots, EvidenceSigner: x.Evidence, ProvisionFresh: x.Provision}, nil
}

type platformHelper struct {
	a             *c.Authority
	server        *http.Server
	done, stopped chan struct{}
	mu            sync.Mutex
	closed        bool
	active        sync.WaitGroup
	once          sync.Once
}

var platformHelpers = struct {
	sync.Mutex
	err     string
	current *platformHelper
}{}

func recordPlatformTestError(err error) {
	platformHelpers.Lock()
	platformHelpers.err = c.FormatErr(err)
	platformHelpers.Unlock()
}
func platformRoot() (string, error) {
	return filepath.EvalSymlinks("/data/user/0/com.deviceops.protectedbroker/files/ad5-s2-world")
}
func startPlatformTestHelpers(a *c.Authority) error {
	root, e := platformRoot()
	if e != nil {
		return e
	}
	x, e := fixture.Load(filepath.Join(root, "bootstrap.json"))
	if e != nil {
		return e
	}
	if len(x.ControlToken) != 64 {
		return c.ErrBinding
	}
	platformHelpers.Lock()
	defer platformHelpers.Unlock()
	if platformHelpers.current != nil {
		return c.ErrClosed
	}
	l, e := net.Listen("tcp", "127.0.0.1:25444")
	if e != nil {
		return e
	}
	h := &platformHelper{a: a, done: make(chan struct{}), stopped: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			http.Error(w, "closed", 503)
			return
		}
		h.active.Add(1)
		h.mu.Unlock()
		defer h.active.Done()
		if r.Method != "POST" || r.Header.Get("X-S2-Token") != x.ControlToken {
			http.Error(w, "denied", 403)
			return
		}
		if r.URL.Path != "/precheck" {
			ctx, cn := context.WithTimeout(r.Context(), 8*time.Second)
			defer cn()
			var value any
			var ce error
			switch r.URL.Path {
			case "/revoke-execute":
				a.RevokeLocal(true, false, false)
			case "/revoke-read":
				a.RevokeLocal(false, true, false)
			default:
				registry.Lock()
				var core *core
				for _, v := range registry.handles {
					core = v
					break
				}
				registry.Unlock()
				if core == nil {
					ce = c.ErrClosed
				} else {
					core.mu.Lock()
					ep := core.endpoint
					core.mu.Unlock()
					if ep == nil {
						ce = c.ErrClosed
					} else {
						value, ce = ep.PlatformTestControl(ctx, r.URL.Path[1:])
					}
				}
			}
			if ce != nil {
				http.Error(w, ce.Error(), 409)
				return
			}
			if value == nil {
				value = map[string]any{"ok": true}
			}
			json.NewEncoder(w).Encode(value)
			return
		}
		raw, e := io.ReadAll(io.LimitReader(r.Body, 131073))
		if e != nil || len(raw) > 131072 {
			http.Error(w, "bound", 400)
			return
		}
		if _, e = a.ValidateWire(raw, true); e != nil {
			http.Error(w, e.Error(), 409)
			return
		}
		w.WriteHeader(200)
	})
	h.server = &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 2 * time.Second}
	platformHelpers.current = h
	go func() { defer close(h.done); _ = h.server.Serve(l) }()
	return nil
}
func stopPlatformTestHelpers(a *c.Authority) {
	platformHelpers.Lock()
	h := platformHelpers.current
	platformHelpers.Unlock()
	if h == nil || h.a != a {
		return
	}
	h.once.Do(func() {
		h.mu.Lock()
		h.closed = true
		h.mu.Unlock()
		ctx, cn := context.WithTimeout(context.Background(), 5*time.Second)
		e := h.server.Shutdown(ctx)
		cn()
		if e != nil {
			h.server.Close()
		}
		<-h.done
		h.active.Wait()
		close(h.stopped)
	})
	<-h.stopped
	platformHelpers.Lock()
	if platformHelpers.current == h {
		platformHelpers.current = nil
	}
	platformHelpers.Unlock()
}
func PlatformTestInfo() string {
	info := map[string]any{"testOnly": true, "productionProvider": false}
	registry.Lock()
	var x *core
	for _, v := range registry.handles {
		x = v
		break
	}
	registry.Unlock()
	if x != nil {
		x.mu.Lock()
		if x.identity != nil {
			info["identity"] = *x.identity
		}
		if x.endpoint != nil {
			info["address"] = x.endpoint.Address()
		}
		info["closed"] = x.closed
		x.mu.Unlock()
	}
	platformHelpers.Lock()
	info["error"] = platformHelpers.err
	info["controlServing"] = platformHelpers.current != nil
	platformHelpers.Unlock()
	if root, e := platformRoot(); e == nil {
		if info["address"] == nil {
			bundle, be := fixture.Load(filepath.Join(root, "bootstrap.json"))
			if be == nil && !bundle.Provision {
				a, ae := bundle.Authority()
				if ae != nil {
					info["quarantine"] = map[string]any{"error": ae.Error()}
				} else {
					info["quarantine"] = quarantinePlatform(a, bundle)
				}
			}
		}
		info["audit"] = auditPlatform(root)
	}
	b, _ := json.Marshal(info)
	return string(b)
}

func quarantinePlatform(a *c.Authority, x fixture.Bundle) any {
	ctx, cn := context.WithTimeout(context.Background(), 8*time.Second)
	defer cn()
	w, e := broker.StartWorker(ctx, a, x.Worker)
	if e != nil {
		return map[string]any{"error": e.Error()}
	}
	cert, _, e := x.TLS(true)
	if e != nil {
		w.Close(ctx)
		return map[string]any{"error": e.Error()}
	}
	b, be := broker.NewBroker(a, w, ed25519.PrivateKey(x.Evidence), cert.Certificate[0], x.Signed.Body.BrokerReceiptPath)
	s, se := w.QueryLocal(ctx)
	closeErr := w.Close(ctx)
	return map[string]any{"rejected": errors.Is(be, c.ErrClosed) && b == nil, "snapshot": s, "queryError": c.FormatErr(se), "workerCloseError": c.FormatErr(closeErr), "actualWorkerCloseReturned": true, "startDisabled": s != nil && s.Stage == pb.Stage_START_DISABLED}
}
