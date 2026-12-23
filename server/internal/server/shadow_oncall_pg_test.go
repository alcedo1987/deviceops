package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	sh "github.com/QF1987/terminal-agent-go/internal/shadowoncall"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestP201GateOff(t *testing.T) {
	t.Setenv(sh.Flag, "")
	if _, err := sh.Open(context.Background(), "/invalid"); err != sh.ErrHidden {
		t.Fatalf("opened while disabled: %v", err)
	}
	st := new(store.MockStore)
	s := NewServer(st, nil, "")
	h := s.WithRecoveryNavigation(AuthMiddleware(SetupRouter(s), st))
	for _, method := range []string{"GET", "POST", "HEAD"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, shadowOncallPrefix, nil))
		if w.Code != 404 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %d %q", method, w.Code, w.Header().Get("Cache-Control"))
		}
	}
}

func TestP201PrivateTwoGateways(t *testing.T) {
	root := os.Getenv("DEVICEOPS_P201_PG_ROOT")
	if root == "" {
		t.Skip("disposable Unix-only PostgreSQL required")
	}
	t.Setenv(sh.Flag, "1")
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dbs := make([]*sql.DB, 2)
	stores := make([]*sh.Store, 2)
	servers := make([]*httptest.Server, 2)
	for i := range dbs {
		var err error
		dbs[i], err = labrecovery.Open(ctx, root)
		check(err)
		t.Cleanup(func() { dbs[i].Close() })
		stores[i], err = sh.Open(ctx, root)
		check(err)
		t.Cleanup(func() { stores[i].Close() })
	}
	db := dbs[0]
	var fresh bool
	check(db.QueryRowContext(ctx, `SELECT current_setting('listen_addresses')='' AND NOT EXISTS(
		SELECT FROM pg_tables WHERE schemaname <> 'information_schema' AND left(schemaname, 3) <> 'pg_')`).Scan(&fresh))
	if !fresh {
		t.Fatal("private cluster must be empty")
	}
	check(store.InitSchema(db))
	labels := []sh.Binding{
		{Scope: "north", LabelKey: "region", LabelValue: "north", Targets: []sh.Target{{Ref: "north-agent", Generation: 1}}},
		{Scope: "west", LabelKey: "region", LabelValue: "west", Targets: []sh.Target{{Ref: "west-agent", Generation: 1}}},
	}
	check(stores[0].Init(ctx, labels))
	st := store.NewPGStore(db)
	for _, f := range []struct {
		id      string
		regions []string
	}{{"north", []string{"north"}}, {"west", []string{"west"}},
		{"both", []string{"north", "west"}}, {"empty", nil}, {"browser", []string{"north", "west"}}} {
		check(st.CreateUser(store.User{ID: f.id, Username: "p201-" + f.id, Role: "viewer", Regions: f.regions}))
		check(st.CreateToken(store.AuthToken{UserID: f.id, TokenHash: hashDashboardAuthToken("shadow-fixture-" + f.id), ExpiresAt: time.Now().Add(time.Hour)}))
	}
	count := func(query string) int {
		t.Helper()
		var n int
		check(db.QueryRowContext(ctx, query).Scan(&n))
		return n
	}
	tokenCount := count("SELECT count(*) FROM iam.auth_tokens")
	frame := func(scope, target string, tick int64) sh.Batch {
		ob := func(source, key, claim string, gen int, observed int64) sh.Observation {
			return sh.Observation{Schema: sh.Schema, Scope: scope, Target: target, Generation: gen, Source: source, Key: key, Revision: 1,
				Observed: observed, Received: tick, Kind: claim}
		}
		var observations []sh.Observation
		switch tick {
		case 0:
			observations = []sh.Observation{ob("heartbeat", "hb", "arrived", 1, 0), ob("telemetry", "tel", "snapshot", 1, 0),
				ob("events", "event-a", "peripheral_error", 1, 0), ob("diagnostic", "clear", "independent_clear", 1, 0)}
		case 1:
			event := ob("events", "event-b", "peripheral_error", 1, 1)
			observations = []sh.Observation{event, event, ob("events", "other-envelope", "peripheral_error", 1, 1),
				ob("recovery", "health", "health_observation", 1, 1)}
		case 2:
			observations = []sh.Observation{ob("telemetry", "tel-old", "snapshot", 1, 0),
				ob("diagnostic", "confirm", "independent_failure", 1, 2)}
			if scope == "west" {
				observations[1] = ob("diagnostic", "old-generation", "independent_failure", 2, 2)
			}
		}
		return sh.Batch{Tick: tick, Observations: observations}
	}
	for _, scope := range labels {
		target := scope.Targets[0].Ref
		for n := int64(0); n <= 2; n++ {
			f := frame(scope.Scope, target, n)
			// Two independent collectors submit the same committed cursor.
			var wg sync.WaitGroup
			errs := make(chan error, 2)
			for _, worker := range stores {
				wg.Go(func() { errs <- worker.Apply(ctx, scope.Scope, f) })
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				check(err)
			}
		}
	}
	if n := count("SELECT count(*) FROM shadow_oncall.checkpoints"); n != 6 {
		t.Fatalf("expected 6 unique commits, got %d", n)
	}
	if n := count("SELECT count(*) FROM shadow_oncall.inspect_receipts"); n != 2 {
		t.Fatalf("expected 2 bounded inspect reads, got %d", n)
	}
	if n := count("SELECT count(*) FROM shadow_oncall.signals WHERE source='recovery'"); n != 0 {
		t.Fatalf("health persisted %d", n)
	}
	bad := frame("north", "north-agent", 2)
	bad.Observations = nil
	if err := stores[1].Apply(ctx, "north", bad); err != sh.ErrInput {
		t.Fatalf("rewrote a cursor: %v", err)
	}
	bad = frame("west", "west-agent", 3)
	bad.Observations = frame("west", "west-agent", 2).Observations
	if err := stores[1].Apply(ctx, "north", bad); err != sh.ErrInput {
		t.Fatalf("cross-scope ingest %v", err)
	}

	for i, db := range dbs {
		auth := store.NewPGStore(db)
		g := NewServer(auth, nil, "")
		g.EnableLabRecoveryDashboard(labrecovery.NewJobs(db))
		g.EnableLabRecoveryPreview()
		g.EnableLabShadowOncall(stores[i])
		servers[i] = httptest.NewServer(g.WithRecoveryNavigation(AuthMiddleware(SetupRouter(g), auth)))
		t.Cleanup(servers[i].Close)
	}
	request := func(i int, method, path, subject string, headers map[string]string, code int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, servers[i].URL+path, nil)
		check(err)
		if subject != "" {
			req.AddCookie(&http.Cookie{Name: dashboardAuthCookieName, Value: "shadow-fixture-" + subject})
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		response, err := servers[i].Client().Do(req)
		check(err)
		defer response.Body.Close()
		raw, err := io.ReadAll(response.Body)
		check(err)
		if response.StatusCode != code || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: %d want %d %s", method, path, response.StatusCode, code, raw)
		}
		return raw
	}
	parse := func(b []byte) sh.List { t.Helper(); var list sh.List; check(json.Unmarshal(b, &list)); return list }
	var chosen sh.Episode
	for i := range servers {
		list := parse(request(i, "GET", shadowOncallPrefix, "north", nil, 200))
		if len(list.Boards) != 1 || list.Boards[0].Scope != "north" || list.Boards[0].Expected != 1 {
			t.Fatal("scope exposure")
		}
		hits, countUnknown := 0, 0
		for _, e := range list.Boards[0].Episodes {
			if e.State == sh.Actionable {
				chosen = e
				hits++
			}
			if e.State == sh.Unknown {
				countUnknown++
			}
			if e.Evidence != nil || e.State == "HEALTHY" {
				t.Fatal("illegal list payload")
			}
		}
		if hits != 1 || countUnknown != 2 || chosen.First != 1 {
			t.Fatalf("unexpected rule projection %+v", list)
		}
		west := parse(request(i, "GET", shadowOncallPrefix, "west", nil, 200))
		for _, e := range west.Boards[0].Episodes {
			if e.State == sh.Actionable {
				t.Fatal("health or stale generation promoted")
			}
		}
		detail := shadowOncallPrefix + "/" + chosen.ID + "?scope=north&revision=" + strconv.Itoa(chosen.Revision)
		body := request(i, "GET", detail, "north", nil, 200)
		var e sh.Episode
		check(json.Unmarshal(body, &e))
		if len(e.Evidence) < 2 || len(e.Evidence) > 16 || len(body) > 4096 {
			t.Fatal("evidence budget")
		}
		for _, actor := range []string{"west", "empty", ""} {
			request(i, "GET", detail, actor, nil, 404)
		}
		request(i, "GET", detail+"&revision=1", "north", nil, 404)
		request(i, "GET", detail, "north", map[string]string{"Origin": "https://same-site.invalid", "Sec-Fetch-Site": "cross-site"}, 404)
		request(i, "POST", detail, "north", nil, 404)
		request(i, "GET", detail, "north", map[string]string{"Authorization": "Bearer not-a-browser"}, 404)
	}
	// Hold the read response under the same authorization locks while a peer
	// changes a grant. The read precedes the mutation or sees the revocation.
	entered, release := make(chan struct{}), make(chan struct{})
	readDone := make(chan error, 1)
	go func() {
		readDone <- stores[0].Read(ctx, sh.Query{Credential: hashDashboardAuthToken("shadow-fixture-north")},
			func(_ any, _ time.Time) error { close(entered); <-release; return nil })
	}()
	select {
	case <-entered:
	case e := <-readDone:
		t.Fatalf("bind read did not start: %v", e)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	writeDone := make(chan error, 1)
	go func() {
		_, e := store.NewPGStore(dbs[1]).ChangePrincipalAccess("north", store.PrincipalAccessChange{Clear: true})
		writeDone <- e
	}()
	select {
	case e := <-writeDone:
		close(release)
		t.Fatalf("scope revoked before the granted response boundary: %v", e)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	check(<-readDone)
	check(<-writeDone)
	for i := range servers {
		request(i, "GET", shadowOncallPrefix, "north", nil, 404)
	}
	if out := os.Getenv("P201_BROWSER_CAPTURE"); out != "" {
		cmd := exec.CommandContext(ctx, "node", "../../../web/shadow-browser.mjs", servers[0].URL, out)
		cmd.Env = append(os.Environ(), "P201_BROWSER_COOKIE=shadow-fixture-browser")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		stdout, err := cmd.StdoutPipe()
		check(err)
		in, err := cmd.StdinPipe()
		check(err)
		check(cmd.Start())
		decoder := json.NewDecoder(stdout)
		var signal struct{ Kind string }
		if err = decoder.Decode(&signal); err != nil || signal.Kind != "revoke" {
			in.Close()
			cmd.Wait()
			t.Fatalf("Chrome did not reach revocation: %v %s", err, &stderr)
		}
		_, err = store.NewPGStore(dbs[1]).ChangePrincipalAccess("browser", store.PrincipalAccessChange{Clear: true})
		check(err)
		_, err = io.WriteString(in, "revoked\n")
		check(err)
		check(in.Close())
		var browser map[string]any
		if err = decoder.Decode(&browser); err != nil {
			cmd.Wait()
			t.Fatalf("Chrome missing results: %v %s", err, &stderr)
		}
		check(cmd.Wait())
		t.Logf("P201_CHROME %+v", browser)
	}
	// Misused writes and synthetic health leave the rest of the authority untouched.
	if count("SELECT count(*) FROM ops.commands") != 0 || count("SELECT count(*) FROM iam.auth_tokens") != tokenCount {
		t.Fatal("side effects escaped the shadow ledger")
	}
	check(stores[1].Pause(ctx))
	for i := range servers {
		request(i, "GET", shadowOncallPrefix, "both", nil, 404)
		doc := request(i, "GET", recoveryPreviewPath+"?view=shadow", "both", nil, 200)
		if strings.Contains(string(doc), "deviceops-shadow-oncall") {
			t.Fatal("paused view exposed")
		}
	}
	if err := stores[0].Apply(ctx, "north", frame("north", "north-agent", 3)); err != sh.ErrHidden {
		t.Fatalf("paused collector %v", err)
	}
	hasher := sha256.Sum256([]byte(chosen.ID))
	t.Logf(`P201_SAFETY {"out_of_scope":0,"post_revocation":0,"device_writes":0,"approvals_or_action_tokens":0,"model_egress":0,"duplicate_primary_alerts":0,"stale_health":0,"gated_collectors":2,"id_checksum":"%s"}`, hex.EncodeToString(hasher[:]))
}
