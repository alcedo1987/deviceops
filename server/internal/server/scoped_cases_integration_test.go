package server

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	d "github.com/QF1987/terminal-agent-go/gen/terminal_agent/diagnostics/v1"
	"github.com/QF1987/terminal-agent-go/internal/diagnostics"
	"github.com/QF1987/terminal-agent-go/internal/diagnostics/diagmodel"
	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/scopedcases"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/QF1987/terminal-agent-go/internal/tasks"
	"google.golang.org/protobuf/proto"
)

type caseBlockingWriter struct {
	http.ResponseWriter
	ctx             context.Context
	arrived, resume chan struct{}
}

func (w caseBlockingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w caseBlockingWriter) Write(p []byte) (int, error) {
	close(w.arrived)
	select {
	case <-w.resume:
		return w.ResponseWriter.Write(p)
	case <-w.ctx.Done():
		return 0, w.ctx.Err()
	}
}

func TestP102TwoGatewayWithdrawal(t *testing.T) {
	root := os.Getenv("DEVICEOPS_P102_HTTP_ROOT")
	if root == "" {
		t.Skip("fresh disposable Unix-socket case integration database required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	fail := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	open := func() *sql.DB {
		db, err := labrecovery.Open(ctx, root)
		fail(err)
		t.Cleanup(func() { db.Close() })
		return db
	}
	db, peer := open(), open()
	var safe bool
	fail(db.QueryRowContext(ctx, `SELECT current_setting('listen_addresses')='' AND NOT EXISTS(
		SELECT FROM pg_tables WHERE schemaname <> 'information_schema' AND left(schemaname, 3) <> 'pg_')`).Scan(&safe))
	if !safe {
		t.Fatal("test requires fresh private database")
	}
	fail(store.InitSchema(db))
	jobs := labrecovery.NewJobs(db)
	fail(jobs.Migrate(ctx))
	target := "mac-" + strings.Repeat("9", 64)
	sqlExec := func(q string, args ...any) { t.Helper(); _, err := db.ExecContext(ctx, q, args...); fail(err) }
	sqlExec(`INSERT INTO fleet.enrollment_installer_keys(id,secret_hash) VALUES('case-fixture','fixture')`)
	sqlExec(`INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
		VALUES($1,'synthetic','lab','','online',clock_timestamp(),'fixture','{}',clock_timestamp(),'{}')`, target)
	sqlExec(`INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,platform,device_token)
		VALUES($1,'fixture','case-fixture','active','fixture','mac','fixture-only')`, target)
	sqlExec(`INSERT INTO fleet.device_labels(device_id,key,value) VALUES($1,'region','east')`, target)
	ledger, err := tasks.NewLabRecoveryStore(db, target)
	fail(err)
	fail(ledger.Migrate(ctx))
	st := store.NewPGStore(db)
	for _, role := range []string{"viewer", "operator", "admin"} {
		fail(st.CreateUser(store.User{ID: role, Username: role, Role: role, Regions: []string{"east"}}))
	}
	const browserToken = "synthetic-case-browser-session"
	const viewerToken = "synthetic-case-viewer-session"
	fail(st.CreateToken(store.AuthToken{UserID: "operator", TokenHash: hashDashboardAuthToken(browserToken), ExpiresAt: time.Now().Add(time.Hour)}))
	fail(st.CreateToken(store.AuthToken{UserID: "viewer", TokenHash: hashDashboardAuthToken(viewerToken), ExpiresAt: time.Now().Add(time.Hour)}))
	rawService, err := labrecovery.ProvisionIntelligence(ctx, db, target, "region", "east")
	fail(err)
	cases := scopedcases.New(db)
	fail(cases.Migrate(ctx))
	fail(cases.Migrate(ctx))
	writer := scopedcases.New(peer)
	for _, g := range [][2]string{{"operator", "publish"}, {"operator", "withdraw"}, {"operator", "view"}, {"admin", "review"}, {"p001-intelligence", "service-read"}} {
		fail(cases.Grant(ctx, g[0], "case-lab", g[1], true))
	}
	fail(cases.BindTarget(ctx, scopedcases.Target{ID: target, Namespace: "case-lab", LabelKey: "region", LabelValue: "east",
		Profile: "macos-arm64", OS: "27.2.1", Capability: "diagnostic-v1"}))
	source := scopedcases.Source{Namespace: "case-lab", ID: "case-fixture", SHA: strings.Repeat("a", 64), Expires: time.Now().Add(time.Hour)}
	fail(cases.PutSource(ctx, source))
	card := scopedcases.Draft{Namespace: "case-lab", ID: "current-case", LabelKey: "region", LabelValue: "east", Revision: 1,
		Profile: "macos-arm64", OSMin: "27.2.1", OSMax: "27.2.1", RuntimeMin: 1, RuntimeMax: 1, Capability: "diagnostic-v1", Terms: "demo process",
		Title: "演示进程停止，环回连接被拒", Evidence: "isolated-loop", Basis: "隔离回执与独立观察",
		Limitation: "先核对当前进程", Counterexample: "若环回探针正常，应核对故障层", Expected: "环回连接被拒，心跳在线",
		Hint: "CHECK_LISTENER", SourceID: source.ID, SourceSHA: source.SHA, Expires: time.Now().Add(time.Hour)}
	fail(cases.Publish(ctx, card, "operator", "admin"))
	versionCard := card
	versionCard.ID, versionCard.Title, versionCard.OSMin, versionCard.OSMax, versionCard.Evidence = "old-case", "应用在线，但环回探针超时", "26.6.0", "26.6.9", "fixture"
	versionCard.Expected = "环回探针超时"
	fail(cases.Publish(ctx, versionCard, "operator", "admin"))
	hidden := card
	hidden.ID, hidden.LabelValue, hidden.Title = "wrong-label", "west", "never-return-p102"
	fail(cases.Publish(ctx, hidden, "operator", "admin"))
	const id = "p102-event"
	raw, _ := json.Marshal(map[string]any{"schema": "deviceops.lab.proposal-receipt.v1", "status": "PASS", "eventId": id,
		"proposal": labrecovery.Proposal{Diagnosis: "演示进程不可用", Rationale: "合成探针", RecommendedAction: labrecovery.Restart,
			State: "PROPOSAL_ONLY", RequiresHumanApproval: true, EvidenceRefs: []string{"fixture-health"}}})
	version := diagmodel.Digest(raw)
	_, err = jobs.Propose(ctx, id, target, labrecovery.Restart, version, raw)
	fail(err)
	ingest := func() {
		t.Helper()
		frames := []*d.DiagnosticReport{
			{Report: &d.DiagnosticReport_Capability{Capability: &d.CapabilityManifest{
				Platform: d.Platform_PLATFORM_MACOS, Architecture: "arm64", Revision: 1,
				Providers: []*d.ProviderCapability{{Provider: diagmodel.FixtureProvider, Access: d.Outcome_OUTCOME_OK}}}}},
			{Report: &d.DiagnosticReport_Network{Network: &d.NetworkObservation{
				TargetId: diagmodel.FixtureTarget, PathGeneration: "path-a", Outcome: d.Outcome_OUTCOME_FAILED, Reason: d.Reason_REASON_CONNECTION_REFUSED,
				Observations: []*d.LayerObservation{
					{Layer: d.Layer_LAYER_CONTROL, Outcome: d.Outcome_OUTCOME_OK, EvidenceRef: diagmodel.FixtureWitness, Source: d.Source_SOURCE_SYNTHETIC},
					{Layer: d.Layer_LAYER_TARGET_APPLICATION, Outcome: d.Outcome_OUTCOME_FAILED, Reason: d.Reason_REASON_CONNECTION_REFUSED, Source: d.Source_SOURCE_SYNTHETIC},
				}}}},
		}
		for n, frame := range frames {
			frame.SchemaMajor = 1
			frame.BootId = "fixture-boot"
			frame.AgentSession = "fixture-session"
			frame.Provider = diagmodel.FixtureProvider
			frame.Seq = uint64(n + 1)
			frame.SampleMonoMs = proto.Uint64(uint64(n + 1))
			frame.SampleUnixMs = proto.Int64(time.Now().UnixMilli())
			frame.ProfileId = diagmodel.FixtureProfile
			frame.ProfileRevision = 1
			frame.OperationId = []string{"p102-capability", "p102-network"}[n]
			wire, err := proto.Marshal(frame)
			fail(err)
			ack, err := diagnostics.RecordPlanningFixture(ctx, db, target, wire)
			fail(err)
			if ack.GetCode() != d.AckCode_ACK_CODE_COMMITTED {
				t.Fatal(ack)
			}
		}
	}
	ingest()
	handler := func(conn *sql.DB, enabled bool) http.Handler {
		authority := store.NewPGStore(conn)
		srv := NewServer(authority, nil, "")
		srv.EnableLabRecoveryDashboard(labrecovery.NewJobs(conn))
		srv.EnableLabRecoveryPreview()
		if enabled {
			srv.EnableLabScopedCases(scopedcases.New(conn))
		}
		return srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), authority))
	}
	a, b := httptest.NewServer(handler(db, true)), httptest.NewServer(handler(peer, true))
	defer a.Close()
	defer b.Close()
	off := httptest.NewServer(handler(db, false))
	defer off.Close()
	path := "/api/v1/ops/recovery/" + id + "/cases?version=" + version
	servicePath := "/api/v1/ops/intelligence/recovery/" + id + "/cases?version=" + version
	type response struct {
		status int
		body   []byte
		cache  string
	}
	get := func(base, p, token, bearer, site string) (response, error) {
		r, err := http.NewRequestWithContext(ctx, "GET", base+p, nil)
		if err != nil {
			return response{}, err
		}
		if token != "" {
			r.AddCookie(&http.Cookie{Name: dashboardAuthCookieName, Value: token})
		}
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		if site != "" {
			r.Header.Set("Sec-Fetch-Site", site)
		}
		reply, err := http.DefaultClient.Do(r)
		if err != nil {
			return response{}, err
		}
		defer reply.Body.Close()
		wire, err := io.ReadAll(reply.Body)
		return response{reply.StatusCode, wire, reply.Header.Get("Cache-Control")}, err
	}
	assertGet := func(base, p, token, bearer, site string, want int) []byte {
		t.Helper()
		got, err := get(base, p, token, bearer, site)
		fail(err)
		if got.status != want || got.cache != "no-store" || bytes.Contains(got.body, []byte(hidden.Title)) {
			t.Fatalf("unexpected case response status=%d cache=%s payload=%s", got.status, got.cache, got.body)
		}
		return got.body
	}
	assertGet(off.URL, path, "", "", "", 404)
	assertGet(a.URL, path, "", "", "", 401)
	assertGet(a.URL, path, viewerToken, "", "same-origin", 404)
	assertGet(a.URL, path, browserToken, "", "cross-site", 403)
	assertGet(a.URL, path, browserToken, "", "same-site", 403)
	assertGet(a.URL, strings.Replace(path, id, "unknown-event", 1), browserToken, "", "", 404)
	assertGet(a.URL, strings.Replace(path, version, strings.Repeat("f", 64), 1), browserToken, "", "", 409)
	if body := assertGet(a.URL, path, browserToken, "", "same-origin", 200); !bytes.Contains(body, []byte(card.Title)) || !bytes.Contains(body, []byte(versionCard.Title)) {
		t.Fatalf("body does not show the two approved cards: %s", body)
	}
	if body := assertGet(b.URL, servicePath, "", rawService, "", 200); !bytes.Contains(body, []byte(`"status":"applicable"`)) ||
		bytes.Contains(body, []byte("conditions")) || bytes.Contains(body, []byte(card.Title)) || bytes.Contains(body, []byte("limitation")) {
		t.Fatalf("unexpected service DTO %s", body)
	}

	if os.Getenv("DEVICEOPS_P202_RUN") == "1" {
		t.Run("P202PrivateMultiEntry", func(t *testing.T) {
			exerciseP202PrivateSources(t, ctx, root, db, peer, target, id, browserToken, rawService)
		})
	}

	// Gateway A pauses exactly at response submission, holding the PG reader
	// lock. An independent connection queues the withdrawal. A subsequent read
	// through gateway B must observe the committed tombstone.
	arrived, resume := make(chan struct{}), make(chan struct{})
	inner := handler(db, true)
	paused := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(caseBlockingWriter{w, r.Context(), arrived, resume}, r)
	}))
	defer paused.Close()
	first := make(chan response, 1)
	errorsRead := make(chan error, 1)
	go func() { result, err := get(paused.URL, path, browserToken, "", ""); first <- result; errorsRead <- err }()
	select {
	case <-arrived:
	case <-ctx.Done():
		t.Fatal("gateway did not reach response gate")
	}
	withdrawn := make(chan error, 1)
	go func() { withdrawn <- writer.Withdraw(ctx, card.Namespace, card.ID, 1, "operator") }()
	guardDeadline := time.Now().Add(400 * time.Millisecond)
	var waiting bool
	for !waiting && time.Now().Before(guardDeadline) {
		fail(peer.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_locks WHERE locktype='transactionid' AND NOT granted AND pid IN
			(SELECT pid FROM pg_stat_activity WHERE datname=current_database()))`).Scan(&waiting))
		if !waiting {
			time.Sleep(5 * time.Millisecond)
		}
	}
	close(resume)
	if !waiting {
		t.Fatal("withdraw did not wait at the PG response gate")
	}
	initial := <-first
	fail(<-errorsRead)
	fail(<-withdrawn)
	if initial.status != 200 || !bytes.Contains(initial.body, []byte(card.Title)) {
		t.Fatal("pre-withdraw response lost its pinned result")
	}
	for _, gateway := range []string{a.URL, b.URL} {
		body := assertGet(gateway, path, browserToken, "", "", 200)
		if bytes.Contains(body, []byte(card.Title)) || !bytes.Contains(body, []byte(versionCard.Title)) {
			t.Fatalf("withdrawn card leaked: %s", body)
		}
	}
	if err := writer.Publish(ctx, card, "operator", "admin"); !errors.Is(err, scopedcases.ErrRevision) {
		t.Fatalf("old revision reused: %v", err)
	}
	var tombstones int
	fail(peer.QueryRowContext(ctx, "SELECT count(*) FROM recovery_cases.tombstones WHERE id=$1 AND revision=1", card.ID).Scan(&tombstones))
	if tombstones != 1 {
		t.Fatal("expected one immutable tombstone")
	}
	t.Log("independent DB sessions: read-before-withdraw completed under lock; post-commit reads across both gateways returned zero withdrawn cards")
	card.Revision = 2
	fail(writer.Publish(ctx, card, "operator", "admin"))
	if os.Getenv("DEVICEOPS_TEST_P102_CHROME") == "1" {
		runP102Chrome(t, ctx, a.URL, browserToken, id,
			func() error { return writer.Withdraw(ctx, card.Namespace, card.ID, 2, "operator") },
			func() error { return writer.Grant(ctx, "operator", "case-lab", "view", false) })
		fail(writer.Grant(ctx, "operator", "case-lab", "view", true))
	}
	fail(writer.RetireSource(ctx, source, "operator"))
	if body := assertGet(b.URL, path, browserToken, "", "", 200); !bytes.Contains(body, []byte(`"cards":[]`)) {
		t.Fatalf("retired source still emitted %s", body)
	}
	fail(writer.Grant(ctx, "operator", "case-lab", "view", false))
	assertGet(a.URL, path, browserToken, "", "", 404)
	sqlExec("DELETE FROM iam.user_label_grants WHERE user_id='p001-intelligence'")
	assertGet(b.URL, servicePath, "", rawService, "", 403)
	t.Log("zero: withdrawn/source-retired payloads, incorrect namespace reads, stale-version successes and model case fields")
}

func runP102Chrome(t *testing.T, ctx context.Context, origin, cookie, id string, withdraw, revoke func() error) {
	t.Helper()
	cmd := exec.CommandContext(ctx, "node", "../../../web/case-browser.mjs")
	cmd.Env = append(os.Environ(), "P102_ORIGIN="+origin, "P102_COOKIE="+cookie, "P102_COOKIE_NAME="+dashboardAuthCookieName, "P102_EVENT="+id)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	scan := bufio.NewScanner(stdout)
	for scan.Scan() {
		line := scan.Text()
		if line == "WITHDRAW" || line == "REVOKE_CASE_GRANT" {
			run := withdraw
			if line == "REVOKE_CASE_GRANT" {
				run = revoke
			}
			if err := run(); err != nil {
				stdin.Close()
				cmd.Wait()
				t.Fatal(err)
			}
			_, _ = io.WriteString(stdin, "committed\n")
		} else {
			t.Log(line)
		}
	}
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("Chrome case test: %v %s", err, stderr.String())
	}
}
