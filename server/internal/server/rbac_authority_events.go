package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"path"
	"sync"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const authorityEventsPath = "/api/v1/ops/auth/authority-events"

type authorityEventState struct {
	version   int64
	operation int64
	failure   uint64
	changed   chan struct{}
}

// All subscribers watch the same signal and read its latest version. There
// are no per-subscriber queues, so a slow client automatically coalesces.
type authorityEvents struct {
	once  sync.Once
	mu    sync.Mutex
	state authorityEventState
}

func (e *authorityEvents) snapshot() authorityEventState {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state
}

func (e *authorityEvents) publish(version, operation int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state.version == version && e.state.operation == operation {
		return
	}
	if version <= 0 {
		e.state.failure++
	}
	if e.state.changed != nil {
		close(e.state.changed)
	}
	e.state.version, e.state.operation, e.state.changed = version, operation, make(chan struct{})
}

// StartRBACAuthorityEvents ties notification polling to the server instance's
// lifetime. HTTP admission always reads live authority independently.
func (srv *Server) StartRBACAuthorityEvents(ctx context.Context) {
	pg, ok := srv.store.(*store.PGStore)
	if !ok || !srv.unifiedDashboard {
		return
	}
	events := &srv.rbacEvents
	events.once.Do(func() {
		events.mu.Lock()
		events.state.changed = make(chan struct{})
		events.mu.Unlock()
		go events.poll(ctx, pg.OperationAuthorityVersions)
		go sweepOperationReviewExpiry(ctx, pg)
	})
}

func sweepOperationReviewExpiry(ctx context.Context, pg *store.PGStore) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
			// Admission and claim keep failing closed during a cleanup failure.
			if err := pg.SweepOperationExpiry(bounded, 32); err != nil && ctx.Err() == nil {
				log.Printf("operation review expiry cleanup deferred")
			}
			cancel()
		}
	}
}

func (e *authorityEvents) poll(ctx context.Context, readVersion func(context.Context) (int64, int64, error)) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	defer e.publish(0, 0)
	for ctx.Err() == nil {
		readCtx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
		version, operation, err := readVersion(readCtx)
		cancel()
		if err != nil {
			version, operation = 0, 0
		}
		e.publish(version, operation)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func authorityEventsRequest(r *http.Request) bool {
	return path.Clean(r.URL.Path) == authorityEventsPath
}

func (srv *Server) handleAuthorityEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	pg, ok := srv.store.(*store.PGStore)
	if !ok || !srv.unifiedDashboard || r.URL.Path != authorityEventsPath || r.URL.RawPath != "" ||
		r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	digest := accountCookieDigest(r)
	if digest == "" || len(r.Header.Values("X-Device-ID")) != 0 || len(r.Header.Values("X-Device-Token")) != 0 {
		writeRBACManagementError(w, store.ErrAuthTokenNotFound)
		return
	}
	if !sameDashboardFetchSite(r) || len(r.Header.Values("Origin")) > 0 && !sameOriginDashboardWrite(r) {
		writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "权限事件需要同源请求")
		return
	}
	check, cancel := context.WithTimeout(r.Context(), time.Second)
	expires, err := pg.RBACAuthorityEventSession(check, digest)
	cancel()
	if err != nil {
		writeRBACManagementError(w, err)
		return
	}
	state := srv.rbacEvents.snapshot()
	if state.version <= 0 {
		writeRBACManagementError(w, store.ErrRBACPolicyUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("X-Accel-Buffering", "no")
	if r.Method == http.MethodHead {
		return
	}
	ctx, stop := context.WithDeadline(r.Context(), expires)
	defer stop()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	writer := http.NewResponseController(w)
	write := func(line string) bool {
		_ = writer.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, err := fmt.Fprint(w, line)
		if err == nil {
			err = writer.Flush()
		}
		_ = writer.SetWriteDeadline(time.Time{})
		return err == nil
	}
	sent, sentOperation := int64(0), int64(0)
	failure := state.failure
	for ctx.Err() == nil {
		if state.version <= 0 || state.failure != failure {
			return
		}
		if state.version != sent {
			if !write(fmt.Sprintf("event: authority\ndata: {\"authz_version\":\"%d\"}\n\n", state.version)) {
				return
			}
			sent = state.version
		}
		if state.operation != sentOperation {
			if !write(fmt.Sprintf("event: operation\ndata: {\"operation_event_version\":\"%d\"}\n\n", state.operation)) {
				return
			}
			sentOperation = state.operation
		}
		select {
		case <-ctx.Done():
			return
		case <-state.changed:
		case <-heartbeat.C:
			if !write(": heartbeat\n\n") {
				return
			}
		}
		state = srv.rbacEvents.snapshot()
	}
}
