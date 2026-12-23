package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const (
	agentTestThread = "b17a0c0f-d75b-4d52-b3cf-faba9fba3fdd"
	agentTestRun    = "356b8885-fab5-4772-89ce-509f915ec093"
)

func TestJarvisAgentExactRoutesAndCursor(t *testing.T) {
	base := jarvisAgentRoot + "/threads/" + agentTestThread + "/runs/" + agentTestRun
	for _, tc := range []struct{ method, path, action string }{
		{"GET", jarvisAgentRoot + "/threads", "list"},
		{"POST", jarvisAgentRoot + "/threads", "create"},
		{"POST", jarvisAgentRoot + "/threads/" + agentTestThread + "/turns", "turns"},
		{"DELETE", jarvisAgentRoot + "/threads/" + agentTestThread, "delete"},
		{"GET", base, "run"},
		{"GET", base + "/stream", "stream"},
		{"POST", base + "/cancel", "cancel"},
		{"HEAD", base + "/stream", ""},
		{"POST", base + "/stream", ""},
		{"GET", base + "/stream/", ""},
		{"GET", base + "/%73tream", ""},
		{"GET", base + "//stream", ""},
		{"GET", base + "/../stream", ""},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		route, ok := parseJarvisAgentRoute(r)
		if ok != (tc.action != "") || route.action != tc.action {
			t.Fatalf("%s %s: unexpected route %q", tc.method, tc.path, route.action)
		}
	}
	for _, test := range []struct {
		values []string
		after  uint64
		ok     bool
	}{
		{nil, 0, true}, {[]string{agentTestRun + ":8"}, 8, true},
		{[]string{agentTestThread + ":8"}, 0, false}, {[]string{agentTestRun + ":08"}, 0, false},
		{[]string{agentTestRun + ":-1"}, 0, false}, {[]string{agentTestRun + ":9007199254740992"}, 0, false},
		{[]string{agentTestRun + ":8", agentTestRun + ":9"}, 0, false},
	} {
		req := httptest.NewRequest("GET", base+"/stream", nil)
		for _, value := range test.values {
			req.Header.Add("Last-Event-ID", value)
		}
		seq, err := jarvisAgentEventCursor(req, agentTestRun)
		if seq != test.after || (err == nil) != test.ok {
			t.Fatalf("cursor values=%d after=%d err=%v", len(test.values), seq, err)
		}
	}
}

type agentWorkerFake struct {
	jarvisAgentWorkerStore
	pulls       int
	checkpoints []store.JarvisAgentCheckpointInput
}

func (f *agentWorkerFake) PullJarvisAgentWork(_ context.Context, worker string, limit int, ttl time.Duration) ([]store.JarvisAgentWorkerItem, error) {
	if worker != "fixture-worker" || limit != 1 || ttl != jarvisAgentWorkerTTL {
		return nil, store.ErrJarvisAgentInvalid
	}
	f.pulls++
	return nil, nil
}

func (f *agentWorkerFake) CheckpointJarvisAgentWork(_ context.Context, worker string, in store.JarvisAgentCheckpointInput,
	_ store.JarvisAgentInterruptTx) (store.JarvisAgentWorkerProgress, error) {
	if worker != "fixture-worker" || in.Lease.Parent != agentTestThread || in.Lease.Operation != agentTestRun {
		return store.JarvisAgentWorkerProgress{}, store.ErrJarvisAgentInvalid
	}
	f.checkpoints = append(f.checkpoints, in)
	return store.JarvisAgentWorkerProgress{Revision: 2, Fence: in.Lease.Fence, State: "INTERRUPTED"}, nil
}

func TestJarvisAgentWorkerIsolationAndStrictTransport(t *testing.T) {
	now := time.Now()
	leaf := &x509.Certificate{Raw: []byte("synthetic verified worker leaf"), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute)}
	sum := sha256.Sum256(leaf.Raw)
	grant := JarvisAgentWorkerGrant{Worker: "fixture-worker", Tenants: []string{JarvisAgentWorkerQueue}}
	if !ValidJarvisAgentWorkerGrant(hex.EncodeToString(sum[:]), grant) {
		t.Fatal("valid dedicated grant rejected")
	}
	if ValidJarvisAgentWorkerGrant(hex.EncodeToString(sum[:]), JarvisAgentWorkerGrant{Worker: grant.Worker, Tenants: []string{"other"}, Duty: true}) {
		t.Fatal("an old duty grant entered the Agent queue")
	}
	fake := &agentWorkerFake{}
	handler := newJarvisAgentWorkerHandler(fake, map[string]JarvisAgentWorkerGrant{hex.EncodeToString(sum[:]): grant})
	send := func(path, body string, edit func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:8500"
		r.TLS = &tls.ConnectionState{HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{{leaf}}, PeerCertificates: []*x509.Certificate{leaf}}
		r.Header.Set("Content-Type", "application/json")
		if edit != nil {
			edit(r)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	pull := jarvisAgentWorkerRoot + "pull"
	for _, tc := range []struct {
		name, path, body string
		code             int
		edit             func(*http.Request)
	}{
		{"valid", pull, `{"limit":1}`, 200, nil},
		{"old-advance", "/worker/advance", `{"limit":1}`, 404, nil},
		{"duty", "/duty/fixture/stop", "{}", 404, nil},
		{"query", pull + "?token=synthetic", `{"limit":1}`, 404, nil},
		{"escaped", jarvisAgentWorkerRoot + "%70ull", `{"limit":1}`, 404, nil},
		{"wrong-case", pull, `{"Limit":1}`, 400, nil},
		{"duplicate", pull, `{"limit":1,"limit":1}`, 400, nil},
		{"extra", pull, `{"limit":1,"api_key":"synthetic-must-not-leak"}`, 400, nil},
		{"trailing", pull, `{"limit":1}{}`, 400, nil},
		{"too-large", pull, strings.Repeat(" ", 8193), 413, nil},
		{"no-certificate", pull, `{"limit":1}`, 403, func(r *http.Request) { r.TLS = nil }},
		{"non-loopback", pull, `{"limit":1}`, 403, func(r *http.Request) { r.RemoteAddr = "192.0.2.1:8500" }},
		{"mixed-cookie", pull, `{"limit":1}`, 403, func(r *http.Request) { r.Header.Set("Cookie", "synthetic=1") }},
		{"mixed-bearer", pull, `{"limit":1}`, 403, func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := send(tc.path, tc.body, tc.edit)
			if response.Code != tc.code || strings.Contains(response.Body.String(), "synthetic-must-not-leak") ||
				response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("worker verdict %d want %d", response.Code, tc.code)
			}
		})
	}
	if fake.pulls != 1 {
		t.Fatalf("invalid requests entered Worker queue %d times", fake.pulls)
	}

	lease, err := json.Marshal(store.JarvisAgentLease{Tenant: JarvisAgentWorkerQueue, Parent: agentTestThread, Operation: agentTestRun,
		Generation: 1, Fence: 1, Epoch: strings.Repeat("a", 32), EventSHA: strings.Repeat("b", 64)})
	if err != nil {
		t.Fatal(err)
	}
	draft := `,"draft":{"kind":"reboot","reason":"` + jarvisAgentDraftReason + `","evidence_refs":["synthetic-observation"]}`
	input := func(kind string, l []byte, extension string) string {
		return `{"lease":` + string(l) + `,"expected_revision":1,"kind":"` + kind + `","node_state":{"version":1,"node":"awaiting_review"}` + extension + "}"
	}
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"interrupt", input("interrupt", lease, draft), 200},
		{"explicit draft required", input("interrupt", lease, ""), 400},
		{"draft forbidden with ordinary checkpoint", input("checkpoint", lease, draft), 400},
		{"untrusted reason rejected", input("interrupt", lease, strings.Replace(draft, jarvisAgentDraftReason, "sentinel-provider-output", 1)), 400},
		{"legacy spelling rejected", input("interrupt", []byte(strings.Replace(string(lease), "eventSha", "event_sha", 1)), draft), 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := send(jarvisAgentWorkerRoot+"checkpoint", tc.body, nil)
			if resp.Code != tc.status {
				t.Fatalf("checkpoint returned %d, want %d", resp.Code, tc.status)
			}
		})
	}
	if len(fake.checkpoints) != 1 || fake.checkpoints[0].Draft.Kind != "reboot" {
		t.Fatalf("unexpected accepted checkpoint count %d", len(fake.checkpoints))
	}
}

func TestJarvisAgentSSEEventAllowlist(t *testing.T) {
	for _, tc := range []struct {
		kind, payload string
		valid         bool
	}{
		{"run", `{"state":"QUEUED","stage":1,"revision":1}`, true},
		{"run", `{"state":"WAITING_GO","stage":3,"revision":4,"governance_state":"QUEUED","proposal_id":"` + agentTestRun + `"}`, true},
		{"run", `{"state":"WAITING_GO","stage":3,"revision":4,"governance_state":"QUEUED"}`, false},
		{"run", `{"state":"QUEUED","stage":1,"revision":1,"prompt":"synthetic-secret"}`, false},
		{"message", `{"sender":"human","text":"synthetic-prompt","ordinal":1}`, false},
		{"checkpoint", `{"state":"INTERRUPTED","stage":3,"revision":3,"node_state":{"raw_response":"synthetic-secret"}}`, false},
		{"delta", `{"text":"bounded\ntext","ordinal":1,"part":1}`, true},
		{"action", `{"kind":"open_entity","entity_type":"recovery","id":"` + agentTestRun + `","focus":"proposal"}`, true},
		{"action", `{"kind":"open_entity","entity_type":"recovery","id":"` + agentTestRun + `","url":"https://invalid.test"}`, false},
		{"action", `{"kind":"open_entity","entity_type":"recovery","id":"` + agentTestRun + `","focus":"untrusted"}`, false},
		{"terminal", `{"state":"COMPLETED","code":"COMPLETE"}`, true},
	} {
		event := store.JarvisAgentStreamEvent{Type: tc.kind, Payload: json.RawMessage(tc.payload), Seq: 2}
		frame, ok := jarvisAgentSSEFrame(agentTestRun, event)
		if ok != tc.valid || ok && (!strings.Contains(string(frame), "id: "+agentTestRun+":2") ||
			!strings.Contains(string(frame), `"v":1`) || strings.Contains(string(frame), "synthetic-secret")) {
			t.Fatalf("%s unexpected event frame", tc.kind)
		}
	}
}

type agentStreamFake struct {
	jarvisAgentBrowserStore
	actor   store.JarvisAgentActor
	scope   sync.RWMutex
	holding atomic.Bool
	revoked atomic.Bool
}

func (f *agentStreamFake) ResolveJarvisAgentActor(_ context.Context, digest string) (store.JarvisAgentActor, error) {
	if f.actor.SessionSHA != digest {
		return store.JarvisAgentActor{}, store.ErrAuthTokenNotFound
	}
	return f.actor, nil
}

func (f *agentStreamFake) WithScopeAuthority(_ context.Context, write bool, run func()) error {
	if write {
		f.scope.Lock()
		defer f.scope.Unlock()
	} else {
		f.scope.RLock()
		defer f.scope.RUnlock()
	}
	f.holding.Store(true)
	defer f.holding.Store(false)
	run()
	return nil
}

func (f *agentStreamFake) ReadJarvisAgentStream(_ context.Context, _ store.JarvisAgentActor, _, _ string, after uint64,
	_ int) (store.JarvisAgentStreamBatch, error) {
	if f.revoked.Load() {
		return store.JarvisAgentStreamBatch{}, store.ErrJarvisAgentForbidden
	}
	batch := store.JarvisAgentStreamBatch{Run: store.JarvisAgentRun{State: "QUEUED", LastSeq: 1}}
	if after == 0 {
		batch.Events = []store.JarvisAgentStreamEvent{{Seq: 1, Type: "run", Payload: json.RawMessage(`{"state":"QUEUED","stage":1,"revision":1}`)}}
	}
	return batch, nil
}

type agentStreamRecorder struct {
	*httptest.ResponseRecorder
	fake    *agentStreamFake
	started chan struct{}
	allow   chan struct{}
}

func (r *agentStreamRecorder) SetWriteDeadline(time.Time) error { return nil }

func (r *agentStreamRecorder) Write(data []byte) (int, error) {
	if r.fake.holding.Load() {
		panic("Agent stream write held Scope authority")
	}
	if string(data) == ": ready\n\n" {
		close(r.started)
		<-r.allow
	}
	return r.ResponseRecorder.Write(data)
}

func TestJarvisAgentSSEReleasesScopeAndClosesRevokedStream(t *testing.T) {
	db := store.NewMockStore()
	user, token := "synthetic-agent-reader", strings.Repeat("d", 64)
	if err := db.CreateUser(store.User{ID: user, Username: user, Role: "viewer", ScopeMode: store.ScopeGlobal}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateToken(store.AuthToken{UserID: user, TokenHash: hashDashboardAuthToken(token), ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(db, NewConnectionManager(), "")
	srv.EnableJarvisAgentChat()
	fake := &agentStreamFake{actor: store.JarvisAgentActor{UserID: user, SessionSHA: hashDashboardAuthToken(token)}}
	recorder := &agentStreamRecorder{ResponseRecorder: httptest.NewRecorder(), fake: fake, started: make(chan struct{}), allow: make(chan struct{})}
	req := httptest.NewRequest("GET", jarvisAgentRoot+"/threads/"+agentTestThread+"/runs/"+agentTestRun+"/stream", nil)
	req.AddCookie(&http.Cookie{Name: dashboardAuthCookieName, Value: token})
	req.Header.Set("Last-Event-ID", agentTestRun+":1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.streamJarvisAgent(recorder, req, fake, jarvisAgentRoute{action: "stream", thread: agentTestThread, run: agentTestRun})
	}()
	select {
	case <-recorder.started:
	case <-done:
		t.Fatalf("SSE handshake stopped: status %d", recorder.Code)
	case <-time.After(2 * time.Second):
		t.Fatal("SSE handshake did not reach write")
	}
	changed := make(chan struct{})
	go func() {
		defer close(changed)
		_ = fake.WithScopeAuthority(t.Context(), true, func() { fake.revoked.Store(true) })
	}()
	select {
	case <-changed:
		close(recorder.allow)
	case <-time.After(time.Second):
		close(recorder.allow)
		t.Fatal("Scope writer could not proceed during slow SSE write")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("SSE did not close after permission revocation")
	}
	if body := recorder.Body.String(); strings.Contains(body, "event:") || recorder.Code != http.StatusOK {
		t.Fatal("a resumed stream emitted an already seen event")
	}
}

type jarvisAgentSingleConnListener struct {
	conn net.Conn
	done chan struct{}
	take sync.Once
	stop sync.Once
}

func (l *jarvisAgentSingleConnListener) Accept() (net.Conn, error) {
	var conn net.Conn
	l.take.Do(func() { conn = l.conn })
	if conn == nil {
		<-l.done
		return nil, net.ErrClosed
	}
	return conn, nil
}

func (l *jarvisAgentSingleConnListener) Addr() net.Addr { return l.conn.LocalAddr() }
func (l *jarvisAgentSingleConnListener) Close() error {
	l.stop.Do(func() { close(l.done) })
	return nil
}

func serveJarvisAgentTestConn(t *testing.T, serverConn net.Conn, handler http.Handler) {
	t.Helper()
	listener := &jarvisAgentSingleConnListener{conn: serverConn, done: make(chan struct{})}
	server := &http.Server{Handler: handler}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		_ = server.Close()
		<-stopped
	})
}

type jarvisAgentSlowStreamConn struct {
	net.Conn
	started chan struct{}
	write   chan error
}

func (c *jarvisAgentSlowStreamConn) Write(data []byte) (int, error) {
	if !bytes.Contains(data, []byte("event: run\n")) {
		return c.Conn.Write(data)
	}
	close(c.started)
	n, err := c.Conn.Write(data)
	c.write <- err
	return n, err
}

func TestJarvisAgentSSEBackpressureWriteDeadline(t *testing.T) {
	// A real net/http server writes to a zero-buffer connection. The client
	// reads the handshake and stops before the first committed event.
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	_ = clientConn.SetDeadline(time.Now().Add(jarvisAgentSSEWriteTimeout + 3*time.Second))
	conn := &jarvisAgentSlowStreamConn{Conn: serverConn, started: make(chan struct{}), write: make(chan error, 1)}
	token := strings.Repeat("d", 64)
	fake := &agentStreamFake{actor: store.JarvisAgentActor{UserID: "synthetic-agent-reader", SessionSHA: hashDashboardAuthToken(token)}}
	srv := NewServer(store.NewMockStore(), NewConnectionManager(), "")
	srv.EnableJarvisAgentChat()
	route := jarvisAgentRoute{action: "stream", thread: agentTestThread, run: agentTestRun}
	handlerDone := make(chan struct{})
	serveJarvisAgentTestConn(t, conn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		srv.streamJarvisAgent(w, r, fake, route)
	}))
	if _, err := clientConn.Write([]byte("GET /stream HTTP/1.1\r\nHost: local\r\nCookie: " + dashboardAuthCookieName + "=" + token + "\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(clientConn), nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE loop handshake: %v", err)
	}
	select {
	case <-conn.started:
	case <-time.After(time.Second):
		t.Fatal("SSE never reached the outstanding event write")
	}
	changed := make(chan struct{})
	go func() {
		_ = fake.WithScopeAuthority(t.Context(), true, func() { fake.revoked.Store(true) })
		close(changed)
	}()
	select {
	case <-changed:
	case <-time.After(time.Second):
		t.Fatal("blocked SSE event held the Scope lease")
	}
	select {
	case err := <-conn.write:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("blocked SSE event returned %v, want transport write timeout", err)
		}
	case <-time.After(jarvisAgentSSEWriteTimeout + time.Second):
		t.Fatal("blocked SSE event exceeded the write deadline")
	}
	select {
	case <-handlerDone:
	case <-time.After(time.Second):
		t.Fatal("SSE handler retained the stream after write timeout")
	}
}

func TestJarvisAgentBrowserReadDeadline(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	_ = clientConn.SetDeadline(time.Now().Add(2 * time.Second))
	serveJarvisAgentTestConn(t, serverConn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 150*time.Millisecond)
		defer cancel()
		var object struct {
			Title string `json:"title"`
		}
		if err := decodeJarvisAgentBrowser(ctx, w, r, 1024, &object); err != nil {
			writeJarvisAgentError(w, err)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	if _, err := clientConn.Write([]byte("POST / HTTP/1.1\r\nHost: local\r\nContent-Length: 64\r\n\r\n{")); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(clientConn), nil)
	if err != nil || resp.StatusCode != http.StatusRequestTimeout {
		t.Fatalf("unfinished browser JSON did not receive a timely 408: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var object struct {
		Title string `json:"title"`
	}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"title":"fixture"}`))
	if err := decodeJarvisAgentBrowser(ctx, httptest.NewRecorder(), request, 1024, &object); err != nil || object.Title != "fixture" {
		t.Fatalf("in-process recorder compatibility: %v", err)
	}
}
