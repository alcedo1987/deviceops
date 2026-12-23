//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestJarvisAgentRealGraphGoRestart(t *testing.T) {
	workerPath := os.Getenv("W2D_REAL_WORKER_ENTRY")
	if workerPath == "" {
		t.Skip("set W2D_REAL_WORKER_ENTRY to the offline locked worker build")
	}
	if !filepath.IsAbs(workerPath) || filepath.Base(workerPath) != "jarvis-agent-worker.js" {
		t.Fatal("require a local compiled worker entry")
	}
	db := pgtest.Open(t)
	pg := store.NewPGStore(db)
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", strings.Repeat("41", 32))
	dir := t.TempDir()
	t.Setenv("FILE_STORAGE_DIR", dir)
	const password = "Synthetic-W2d-Graph-Only"
	fixture := seedPhase1Browser(t, db, pg, password, dir)
	srv := NewServer(pg, NewConnectionManager(), w1aPGOrigin)
	srv.EnableUnifiedDashboard()
	srv.EnableJarvisAgentChat()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	receipts, deviceDone := phase1BrowserRecoveryDevice(ctx, srv, t, fixture.DeviceID)
	handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	operator := w1aPGLogin(t, handler, fixture.Users["operator"], password)
	admin := w1aPGLogin(t, handler, fixture.Users["admin"], password)
	const sentinel = "SYNTHETIC_W2D_SECRET_CANARY_7ff6848"
	checkClean := func(raw []byte) {
		t.Helper()
		if bytes.Contains(raw, []byte(sentinel)) {
			t.Fatal("fixture secret reached a persistent or visible surface")
		}
	}
	hit := func(method, path string, body any, code int, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		raw := ""
		if body != nil {
			raw = string(jarvisTestJSON(t, body))
		}
		w := w1aPGExpect(t, handler, w1aPGRequest(method, path, raw, cookie), code)
		checkClean(w.Body.Bytes())
		return w
	}
	serverCert, pool, caPath := jarvisFixtureTLS(t)
	const worker = "w2d-graph"
	client, certPath, keyPath := jarvisFixtureClient(t, serverCert, worker)
	fingerprint := sha256.Sum256(client.Certificate[0])
	workerServer := httptest.NewUnstartedServer(NewJarvisAgentWorkerHandler(pg, map[string]JarvisAgentWorkerGrant{
		hex.EncodeToString(fingerprint[:]): {Worker: worker, Tenants: []string{"jarvis-console-agent-v1"}},
	}))
	workerServer.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert}, ClientCAs: pool,
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
	}
	workerServer.StartTLS()
	defer workerServer.Close()
	pki := t.TempDir()
	if err := os.Chmod(pki, 0700); err != nil {
		t.Fatal(err)
	}
	for name, source := range map[string]string{"worker-ca.pem": caPath, worker + ".pem": certPath, worker + ".key": keyPath} {
		data, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pki, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	runWorker := func(env ...string) {
		t.Helper()
		command := exec.CommandContext(ctx, "node", workerPath, "--once")
		command.Env = append([]string{"PATH=" + os.Getenv("PATH"), "JARVIS_AGENT_ENABLE_EXTERNAL=1",
			"JARVIS_AGENT_WORKER_ID=" + worker, "JARVIS_AGENT_WORKER_ORIGIN=" + workerServer.URL, "JARVIS_AGENT_WORKER_TLS_DIR=" + pki,
			"LLM_API_KEY=" + sentinel, "LLM_BASE_URL=https://" + sentinel + ".invalid", "LANGSMITH_API_KEY=" + sentinel, "LANGSMITH_TRACING=true"}, env...)
		raw, err := command.CombinedOutput()
		checkClean(raw)
		if err != nil {
			t.Fatalf("isolated graph process exited unsuccessfully: %v, output %q", err, raw)
		}
	}
	const threads = jarvisBusinessRoot + "/agent/threads"
	var thread struct {
		ID       string `json:"id"`
		Revision uint64 `json:"revision"`
	}
	jarvisTestRead(t, hit(http.MethodPost, threads, map[string]any{"request_id": uuid.NewString(), "title": "Synthetic reboot draft"}, 201, operator), &thread)
	if !jarvisUUID(thread.ID) || thread.Revision == 0 {
		t.Fatal("invalid thread response")
	}
	var run struct {
		ID string `json:"run_id"`
	}
	jarvisTestRead(t, hit(http.MethodPost, threads+"/"+thread.ID+"/turns", map[string]any{
		"request_id": uuid.NewString(), "expected_revision": thread.Revision, "text": "Investigate the synthetic target and draft a recovery proposal for manual review.",
		"device_id": fixture.DeviceID, "intent": "draft_recovery",
	}, 202, operator), &run)
	if !jarvisUUID(run.ID) {
		t.Fatal("invalid run response")
	}
	runWorker("CI=1", "JARVIS_AGENT_PROVIDER=deepseek")
	assert := func(message, query string, args ...any) {
		t.Helper()
		w1aPGAssert(t, db, message, query, args...)
	}
	assert("durable interrupted graph and completed investigate lease", `SELECT
		(SELECT state='INTERRUPTED' AND stage=3 FROM jarvis.runs WHERE id=$1)
		AND (SELECT count(*)=1 FROM jarvis.work WHERE run_id=$1 AND generation=1 AND completed_at IS NOT NULL)
		AND (SELECT count(*)=1 FROM jarvis.governance_links WHERE run_id=$1 AND recovery_id IS NOT NULL)`, run.ID)
	var jobID string
	if err := db.QueryRowContext(ctx, `SELECT recovery_id FROM jarvis.governance_links WHERE run_id=$1`, run.ID).Scan(&jobID); err != nil {
		t.Fatal(err)
	}
	recovery := jarvisBusinessRoot + "/recovery/" + jobID
	original := hit(http.MethodGet, recovery+"/proposal", nil, 200, operator).Body.Bytes()
	sum := sha256.Sum256(original)
	approval := map[string]string{"proposal_sha256": hex.EncodeToString(sum[:])}
	// Agent ownership and a scoped device role permit investigation and
	// recovery reads. Native governance mutations need the protected role.
	hit(http.MethodPost, recovery+"/approve", approval, http.StatusForbidden, operator)
	hit(http.MethodPost, recovery+"/dispatch", approval, http.StatusForbidden, operator)
	hit(http.MethodPost, recovery+"/approve", approval, http.StatusOK, admin)
	hit(http.MethodPost, recovery+"/dispatch", approval, http.StatusAccepted, admin)
	for receipts.Load() != 1 && ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case err := <-deviceDone:
			t.Fatalf("synthetic recovery device failed: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
	}
	if receipts.Load() != 1 {
		t.Fatal("existing mTLS Reboot carrier delivered no command")
	}
	var attempt store.JarvisReboot
	jarvisTestRead(t, hit(http.MethodGet, recovery+"/execution", nil, 200, operator), &attempt)
	if attempt.State != "SCHEDULED" || attempt.ReservedAt == nil {
		t.Fatal("device receipt prematurely closed verification")
	}
	assert("device receipt cannot create Agent resume", `SELECT NOT EXISTS(
		SELECT 1 FROM jarvis.resume_outbox WHERE job_id=$1)`, jobID)
	public, observer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	hit(http.MethodPost, jarvisBusinessRoot+"/catalog/signers", store.JarvisSigner{
		Track: store.JarvisRecoveryObserverTrack, KeyID: "fixture-health", Purpose: "observer", PublicKey: public,
		ValidFrom: time.Now().Add(-time.Minute), ValidUntil: time.Now().Add(time.Hour),
	}, 201, admin)
	raw := jarvisTestJSON(t, jarvisFixtureHealth(attempt))
	proof := jarvisSigningBody{Original: raw, Signature: ed25519.Sign(observer, append([]byte(store.JarvisRecoveryHealthDomain), raw...))}
	hit(http.MethodPost, recovery+"/health", proof, http.StatusForbidden, operator)
	jarvisTestRead(t, hit(http.MethodPost, recovery+"/health", proof, http.StatusOK, admin), &attempt)
	if attempt.State != "VERIFIED" {
		t.Fatal("independent signed observation failed")
	}
	if done, err := pg.ConsumeJarvisAgentResume(ctx, jobID); !done || err != nil {
		t.Fatalf("verified outbox did not materialize resume: %v", err)
	}
	runWorker("DEVLAB_PROFILE=w2d-offline", "JARVIS_AGENT_PROVIDER=openai-compatible")
	assert("fresh worker completed exactly one verified review", `SELECT
		(SELECT state='COMPLETED' AND stage=5 FROM jarvis.runs WHERE id=$1)
		AND (SELECT count(*)=2 FROM jarvis.work WHERE run_id=$1 AND completed_at IS NOT NULL)
		AND (SELECT count(*)=1 FROM jarvis.work WHERE run_id=$1 AND generation=2 AND fence=1)
		AND NOT EXISTS(SELECT 1 FROM ops.commands WHERE device_id=$2)`, run.ID, fixture.DeviceID)
	path := threads + "/" + thread.ID + "/runs/" + run.ID
	status := hit(http.MethodGet, path, nil, 200, operator)
	if !bytes.Contains(status.Body.Bytes(), []byte("COMPLETED")) {
		t.Fatal("browser readback lost the completed state")
	}
	web := httptest.NewServer(handler)
	defer web.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, web.URL+path+"/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(operator)
	stream, err := web.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	events, err := io.ReadAll(io.LimitReader(stream.Body, 256<<10))
	checkClean(events)
	if err != nil || stream.StatusCode != 200 || !strings.HasPrefix(stream.Header.Get("Content-Type"), "text/event-stream") ||
		!bytes.Contains(events, []byte("event: terminal")) {
		t.Fatal("SSE did not replay the persisted terminal event")
	}
	for _, table := range []string{
		"jarvis.threads", "jarvis.thread_targets", "jarvis.runs", "jarvis.messages",
		"jarvis.checkpoints", "jarvis.governance_links", "jarvis.stream_events",
		"jarvis.resume_outbox", "jarvis.work", "jarvis.incidents", "jarvis.recovery_jobs",
		"jarvis.recovery_dispatches", "jarvis.canary_plans", "jarvis.shadow_events",
	} {
		assert("sentinel absent from "+table, `SELECT NOT EXISTS(
			SELECT 1 FROM `+table+` p
			WHERE strpos(to_jsonb(p)::text,$1)>0 OR strpos(to_jsonb(p)::text,encode(convert_to($1,'UTF8'),'hex'))>0
		)`, sentinel)
	}
	for _, name := range []string{"../webui/dist/recovery_preview/index.html", "../webui/dist/recovery_preview/app.js", "../webui/dist/recovery_preview/app.css"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		checkClean(data)
	}
	t.Log("W2D_REAL_GO_TS_WORKER_RESTART_PASS: human approval, device mTLS receipt, independent VERIFIED, and persistent graph resume")
}
