//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

const jarvisChromeSentinel = "W2E_SYNTHETIC_PRIVATE_CANARY_60828E02"
const jarvisChromeRawLog = "W2E_SYNTHETIC_RAW_LOG_996D303F"
const jarvisChromeHiddenTitle = "W2E 合成跨组织私有会话"
const jarvisChromePlainMarkup = `<strong id="w2e-inert-markup">合成标记</strong>`
const jarvisChromeReleaseMarkup = `<strong id="step2-inert-task">合成发布名称</strong>`

func TestPhase2Wave2JarvisAgentBrowser(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_JARVIS_AGENT_BROWSER") != "1" {
		t.Skip("opt in with DEVICEOPS_TEST_JARVIS_AGENT_BROWSER=1")
	}
	workerEntry := os.Getenv("W2D_REAL_WORKER_ENTRY")
	if !filepath.IsAbs(workerEntry) || filepath.Base(workerEntry) != "jarvis-agent-worker.js" {
		t.Fatal("set W2D_REAL_WORKER_ENTRY to the offline compiled worker")
	}
	db := pgtest.Open(t)
	app, reader := jarvisBuddyTestPools(t, db)
	w1aPGAssert(t, app, "nonprivileged Unix-only PostgreSQL 18.3", `SELECT
		current_setting('server_version_num')='180003' AND inet_server_addr() IS NULL
		AND current_setting('listen_addresses')='' AND NOT(rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
		FROM pg_roles WHERE rolname=current_user`)
	const password = "Synthetic-W2e-Chrome-Only"
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", strings.Repeat("41", 32))
	t.Setenv("FILE_STORAGE_DIR", t.TempDir())
	pg := store.NewPGStore(app)
	base := seedPhase1Browser(t, db, pg, password, os.Getenv("FILE_STORAGE_DIR"))
	grantJarvisFixtureRole(t, db, base.Users["admin"], "", "", "operation.reboot.draft.create")
	w1aPGExec(t, db, `UPDATE fleet.device_enrollments SET approved_at=clock_timestamp(), approved_by=$2
		WHERE device_id=$1 AND status='active'`, base.DeviceID, base.Users["admin"])
	batch3 := os.Getenv("DEVICEOPS_TEST_JARVIS_BATCH3") == "1"
	batch2 := batch3 || os.Getenv("DEVICEOPS_TEST_JARVIS_BATCH2") == "1"
	var releaseRole string
	step2Inputs := map[string]string{}
	datasetCaller := jarvisConsoleChromeTool
	if batch3 {
		if err := db.QueryRowContext(t.Context(), `SELECT DISTINCT b.role_id FROM iam.rbac_bindings b
			JOIN iam.rbac_role_actions a ON a.role_id=b.role_id WHERE b.user_id=$1 AND a.action='release.read'`,
			base.Users["operator"]).Scan(&releaseRole); err != nil {
			t.Fatalf("find the synthetic scoped release grant: %v", err)
		}
		step2 := base
		step2.TaskID = "23000000-0000-4000-8000-000000000001"
		seedJarvisFixtureFault(t, db, step2)
		w1aPGExec(t, db, `WITH task AS (
			INSERT INTO delivery.release_tasks (task_id, name, file_id, file_type, install_args)
			VALUES ($1, $2, $3, 'windows_app', '--synthetic') RETURNING task_id
		), batch AS (
			INSERT INTO delivery.release_batches (task_id, batch_id, batch_number)
			SELECT task_id, '24000000-0000-4000-8000-000000000001', 1 FROM task RETURNING batch_id
		)
		INSERT INTO delivery.release_batch_devices (batch_id, device_id, file_id, status)
		SELECT batch_id, $4, $3, 'installed' FROM batch`, step2.TaskID, jarvisChromeReleaseMarkup, step2.FileID, step2.DeviceID)
		queries := jarvisFixtureDatasetQueries(step2)
		for _, query := range queries {
			step2Inputs[query.dataset] = query.input
		}
		datasetCaller = func(ctx context.Context, messages []jarvisquery.ToolMessage, tools []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
			for _, query := range queries {
				if messages[len(messages)-1].Content == query.input {
					return query.reply(), nil
				}
			}
			return jarvisConsoleChromeTool(ctx, messages, tools)
		}
	}
	var extraRole, extraNode string
	if batch2 {
		emptyBranch := store.LabelValue{Key: base.OrganizationKey, Value: "fixture-unused"}
		node, _, err := pg.RegisterOrganizationPathWithLeafValue(t.Context(), base.ProjectID, []store.LabelValue{emptyBranch})
		if err != nil {
			t.Fatal(err)
		}
		extraNode = node.ID
		extraRole = grantJarvisFixtureRole(t, db, base.Users["operator"], base.ProjectID, extraNode, "device.read")
	}
	history := seedJarvisChromeHistory(t, db, base)
	seedJarvisChromeLedgers(t, db, base)
	w1aPGExec(t, db, `INSERT INTO telemetry.fault_logs(id,device_id,timestamp,type,severity,message,resolved)
		VALUES ('w2e-private-alert',$1,NOW(),'software','high',$2,false)`, base.DeviceID, jarvisChromeRawLog)
	w1aPGExec(t, db, `UPDATE fleet.devices SET config=jsonb_build_object('private_config',$2::text) WHERE id=$1`,
		base.DeviceID, jarvisChromeSentinel)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	srv := NewServer(pg, NewConnectionManager(), "")
	srv.EnableUnifiedDashboard()
	srv.StartRBACAuthorityEvents(ctx)
	srv.EnableJarvisAgentChat()
	srv.EnableJarvisBuddy(reader)
	if batch2 {
		if batch3 {
			retriever, err := jarvisquery.NewHybridRetriever(t.Context(), jarvisquery.EmbedderFunc(jarvisStudioStubEmbedding),
				jarvisquery.AuthorizedCatalog(jarvisquery.Scope{Global: true}, true, true))
			if err != nil {
				t.Fatal(err)
			}
			srv.EnableJarvisRetriever(retriever)
		}
		srv.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(jarvisquery.ToolCallerFunc(datasetCaller), srv.JarvisRetriever()))
	}
	receipts, deviceDone := phase1BrowserRecoveryDevice(ctx, srv, t, base.DeviceID)
	handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	var drop atomic.Bool
	var dropped, streamLeaks atomic.Int32
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, jarvisAgentRoot+"/threads/") && strings.HasSuffix(r.URL.Path, "/stream") {
			w = &jarvisChromeStreamDrop{ResponseWriter: w, armed: &drop, dropped: &dropped, leaks: &streamLeaks}
		}
		handler.ServeHTTP(w, r)
	}))
	defer web.Close()
	off := NewServer(pg, NewConnectionManager(), "")
	off.EnableUnifiedDashboard()
	offOrigin := w1dBrowserOrigin(t, off, pg)
	worker := startJarvisChromeWorker(t, pg, workerEntry)
	fixtureKey := uuid.NewString()
	observerPublic, observerPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.PutJarvisSigner(ctx, store.JarvisSigner{Track: store.JarvisRecoveryObserverTrack,
		KeyID: "w2e-independent-observer", Purpose: "observer", PublicKey: observerPublic,
		ValidFrom: time.Now().Add(-time.Minute), ValidUntil: time.Now().Add(time.Hour)}, base.Users["admin"]); err != nil {
		t.Fatal(err)
	}
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-W2E-Fixture") != fixtureKey {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		var response any = map[string]bool{"ok": true}
		var err error
		switch r.URL.Path {
		case "/arm-disconnect":
			drop.Store(true)
		case "/buddy-hide-windows", "/buddy-restore-windows":
			platform := "windows"
			if r.URL.Path == "/buddy-hide-windows" {
				platform = "linux"
			}
			_, err = db.ExecContext(r.Context(), `UPDATE fleet.devices SET platform=$1, last_heartbeat=NOW()
				WHERE id IN ($2,$3)`, platform, base.DeviceID, base.OtherDeviceID)
		case "/batch3-remote-enable", "/batch3-remote-disable":
			if !batch3 {
				http.NotFound(w, r)
				return
			}
			err = jarvisRemoteChromeFixtures(r.Context(), db, pg, base, r.URL.Path == "/batch3-remote-enable")
		case "/step2-release-revoke", "/step2-release-restore":
			if !batch3 {
				http.NotFound(w, r)
				return
			}
			err = setJarvisChromeGrant(r.Context(), pg, db, releaseRole, r.URL.Path == "/step2-release-restore")
		case "/query-shrink", "/query-restore":
			if !batch2 {
				http.NotFound(w, r)
				return
			}
			err = setJarvisChromeExtraBinding(r.Context(), pg, db, base.Users["operator"], extraRole, base.ProjectID, extraNode,
				r.URL.Path == "/query-restore")
		case "/investigate", "/resume":
			err = worker(r.Context())
		case "/verified":
			jobID := r.URL.Query().Get("job")
			if !jarvisUUID(jobID) {
				http.Error(w, "INVALID_FIXTURE_JOB", http.StatusBadRequest)
				return
			}
			err = verifyJarvisChromeHealth(r.Context(), pg, observerPrivate, jobID)
		case "/ledgers":
			response, err = jarvisChromeLedgerHashes(r.Context(), db)
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			t.Errorf("isolated browser fixture %s failed: %v", r.URL.Path, err)
			http.Error(w, "FIXTURE_ACTION_FAILED", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer control.Close()

	manifest, err := json.Marshal(map[string]any{
		"origin": web.URL, "offOrigin": offOrigin, "controlOrigin": control.URL, "users": base.Users,
		"deviceID": base.DeviceID, "otherDeviceID": base.OtherDeviceID, "labelKey": base.LabelKey,
		"pendingDeviceID": base.PendingDeviceID, "buddyReady": true, "batch2Ready": batch2, "batch3Ready": batch3,
		"batch3AndroidID": jarvisBatch3AndroidID, "batch3AndroidName": jarvisBatch3AndroidName,
		"history": history, "hiddenTitle": jarvisChromeHiddenTitle, "markup": jarvisChromePlainMarkup,
		"sentinel": jarvisChromeSentinel, "logSentinel": jarvisChromeRawLog,
		"step2Inputs": step2Inputs, "step2ReleaseMarkup": jarvisChromeReleaseMarkup, "step2FaultID": jarvisFixtureFaultID,
	})
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, "node", "../../../web/e2e/jarvis-agent.spec.mjs")
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "CHROME_PATH", "LANG", "LC_ALL", "DISPLAY"} {
		if value, ok := os.LookupEnv(key); ok {
			command.Env = append(command.Env, key+"="+value)
		}
	}
	command.Env = append(command.Env, "DEVICEOPS_JARVIS_CHROME_FIXTURE="+string(manifest),
		"DEVICEOPS_JARVIS_CHROME_PASSWORD="+password, "DEVICEOPS_JARVIS_CHROME_CONTROL="+fixtureKey)
	output, browserErr := command.CombinedOutput()
	cancel()
	for _, secret := range []string{password, fixtureKey, jarvisChromeSentinel, jarvisChromeRawLog} {
		output = bytes.ReplaceAll(output, []byte(secret), []byte("[redacted]"))
	}
	t.Logf("%s", output)
	if err := <-deviceDone; err != nil {
		t.Fatalf("synthetic mTLS terminal failed: %v", err)
	}
	if browserErr != nil {
		t.Fatal(browserErr)
	}
	if dropped.Load() != 1 || receipts.Load() != 1 {
		t.Fatalf("expected one real SSE disconnect and one authenticated synthetic device receipt, got %d/%d", dropped.Load(), receipts.Load())
	}
	if streamLeaks.Load() != 0 {
		t.Fatal("private sentinel appeared in raw SSE output")
	}
	if batch2 {
		w1aPGAssert(t, db, "Android shorthand used the model with only the platform filter", `
			SELECT count(*)=1 FROM jarvis.turns WHERE user_input='Android有多少台?' AND status='completed'
				AND meta->>'planner_source'='model' AND meta->>'fallback_reason'='none'
				AND normalized_query->'filters'='[{"field":"platform","op":"eq","value":"android"}]'::jsonb`)
		w1aPGAssert(t, db, "browser replied to a persisted intent clarification without a second model call", `
			SELECT count(*)=1 FROM jarvis.turns reply JOIN jarvis.turns parent
				ON parent.thread_id=reply.thread_id AND parent.ordinal=reply.parent_ordinal
			WHERE parent.meta->'display'->>'clarify_kind'='intent' AND parent.user_input='Android'
				AND reply.status='completed' AND reply.meta->>'planner_source'='clarify_choice'
				AND reply.normalized_query->'filters'='[{"field":"platform","op":"eq","value":"android"}]'::jsonb`)
	}
	w1aPGAssert(t, db, "browser left a soft-deleted conversation with named approval, a verified dispatch and two completed generations", `SELECT count(*)=1
		FROM jarvis.governance_links l JOIN jarvis.runs r ON r.id=l.run_id
		JOIN jarvis.threads t ON t.id=r.thread_id JOIN jarvis.recovery_jobs j ON j.id=l.recovery_id
		JOIN jarvis.recovery_dispatches d ON d.job_id=j.id WHERE t.deleted_at IS NOT NULL AND r.stage=5 AND r.state='COMPLETED'
		  AND j.approved_by=$1 AND d.state='VERIFIED'
		  AND 2=(SELECT count(*) FROM jarvis.work w WHERE w.run_id=r.id AND w.completed_at IS NOT NULL)`, base.Users["admin"])
	w1aPGAssert(t, db, "native recovery has one completed unified request and one successful bound device permit", `SELECT
		(SELECT count(*) FROM ops.operation_requests WHERE verb='reboot.recovery' AND source='native' AND initiator_user_id=$1)=1
		AND (SELECT count(*) FROM ops.operation_requests o JOIN ops.operation_domain_bindings b ON b.request_id=o.id
			JOIN jarvis.recovery_dispatches d ON d.command_id=b.recovery_command_id
			JOIN ops.operation_permits p ON p.request_id=o.id AND p.verb=o.verb
			WHERE o.verb='reboot.recovery' AND o.source='native' AND o.initiator_user_id=$1 AND o.state='completed'
			  AND p.device_id=$2 AND p.state='succeeded' AND d.state='VERIFIED')=1`, base.Users["admin"], base.DeviceID)
	for _, table := range []string{"jarvis.threads", "jarvis.messages", "jarvis.checkpoints",
		"jarvis.stream_events", "jarvis.recovery_jobs", "jarvis.incidents", "jarvis.recovery_dispatches"} {
		w1aPGAssert(t, db, "private sentinel excluded from "+table, `SELECT NOT EXISTS(SELECT 1 FROM `+table+` p
			WHERE strpos(to_jsonb(p)::text,$1)>0 OR strpos(to_jsonb(p)::text,encode(convert_to($1,'UTF8'),'hex'))>0 OR strpos(to_jsonb(p)::text,$2)>0)`, jarvisChromeSentinel, jarvisChromeRawLog)
	}
	for _, name := range []string{"../webui/dist/recovery_preview/index.html", "../webui/dist/recovery_preview/app.js", "../webui/dist/recovery_preview/app.css"} {
		raw, err := os.ReadFile(name)
		if err != nil || bytes.Contains(raw, []byte(jarvisChromeSentinel)) {
			t.Fatal("privacy sentinel or read error in embedded static artifact")
		}
	}
}

type jarvisChromeStreamDrop struct {
	http.ResponseWriter
	armed   *atomic.Bool
	dropped *atomic.Int32
	leaks   *atomic.Int32
}

// The Chrome fixture drives real tool validation and PostgreSQL execution
// without constructing an HTTP provider client.
func jarvisConsoleChromeTool(_ context.Context, messages []jarvisquery.ToolMessage, _ []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
	input := strings.TrimRight(messages[len(messages)-1].Content, "？?。")
	proposal := struct {
		Action       string `json:"action"`
		Platform     string `json:"platform,omitempty"`
		Status       string `json:"status,omitempty"`
		Organization string `json:"organization_name,omitempty"`
		Inherit      bool   `json:"inherit_previous,omitempty"`
	}{Action: jarvisquery.Aggregate}
	switch input {
	case "现在有多少台设备在线", "东区有多少设备在线":
		proposal.Status = "online"
		if strings.HasPrefix(input, "东区") {
			proposal.Organization = "东区"
		}
	case "Android有多少台":
		proposal.Platform = "android"
	case "那 Windows 呢", "那 Linux 呢":
		proposal.Inherit = true
		proposal.Platform = "windows"
		if strings.Contains(input, "Linux") {
			proposal.Platform = "linux"
		}
	default:
		return jarvisquery.ToolReply{}, fmt.Errorf("fixture uses fallback for this input")
	}
	raw, err := json.Marshal(proposal)
	return jarvisquery.ToolReply{Call: jarvisquery.ToolCall{ID: "synthetic-console-plan", Type: "function",
		Function: jarvisquery.ToolFunction{Name: "query_devices_current", Arguments: string(raw)}},
		Usage: jarvisquery.TokenUsage{PromptTokens: 8, CompletionTokens: 4, TotalTokens: 12}}, err
}

func (w *jarvisChromeStreamDrop) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *jarvisChromeStreamDrop) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(jarvisChromeSentinel)) || bytes.Contains(p, []byte(jarvisChromeRawLog)) {
		w.leaks.Add(1)
	}
	n, err := w.ResponseWriter.Write(p)
	if err != nil || !bytes.Contains(p, []byte("\nevent: step\n")) || !w.armed.CompareAndSwap(true, false) {
		return n, err
	}
	if err := http.NewResponseController(w.ResponseWriter).Flush(); err != nil {
		return n, err
	}
	w.dropped.Add(1)
	return n, context.Canceled
}

func startJarvisChromeWorker(t *testing.T, pg *store.PGStore, entry string) func(context.Context) error {
	t.Helper()
	serverCert, pool, caPath := jarvisFixtureTLS(t)
	const workerID = "w2e-chrome-stub"
	client, certPath, keyPath := jarvisFixtureClient(t, serverCert, workerID)
	fingerprint := sha256.Sum256(client.Certificate[0])
	srv := httptest.NewUnstartedServer(NewJarvisAgentWorkerHandler(pg, map[string]JarvisAgentWorkerGrant{
		hex.EncodeToString(fingerprint[:]): {Worker: workerID, Tenants: []string{store.JarvisAgentWorkTenant}},
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientCAs: pool,
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pki := t.TempDir()
	if err := os.Chmod(pki, 0700); err != nil {
		t.Fatal(err)
	}
	for name, source := range map[string]string{"worker-ca.pem": caPath, workerID + ".pem": certPath, workerID + ".key": keyPath} {
		data, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pki, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return func(parent context.Context) error {
		ctx, cancel := context.WithTimeout(parent, 25*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, "node", entry, "--once")
		command.Env = []string{"PATH=" + os.Getenv("PATH"), "CI=1", "JARVIS_AGENT_PROVIDER=stub",
			"JARVIS_AGENT_WORKER_ID=" + workerID, "JARVIS_AGENT_WORKER_ORIGIN=" + srv.URL, "JARVIS_AGENT_WORKER_TLS_DIR=" + pki,
			"LLM_API_KEY=" + jarvisChromeSentinel, "LLM_BASE_URL=https://" + jarvisChromeSentinel + ".invalid"}
		output, err := command.CombinedOutput()
		if bytes.Contains(output, []byte(jarvisChromeSentinel)) {
			return fmt.Errorf("private sentinel found in offline Worker output")
		}
		if err != nil {
			return fmt.Errorf("offline Worker exit: %w", err)
		}
		return nil
	}
}

func verifyJarvisChromeHealth(ctx context.Context, pg *store.PGStore, independentKey ed25519.PrivateKey, jobID string) error {
	attempt, err := pg.GetJarvisReboot(ctx, jobID)
	if err != nil || attempt.State != "SCHEDULED" || attempt.ReservedAt == nil {
		return fmt.Errorf("independent observer expected an authenticated scheduled receipt")
	}
	health := jarvisFixtureHealth(attempt)
	health.KeyID = "w2e-independent-observer"
	raw, err := json.Marshal(health)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(independentKey, append([]byte(store.JarvisRecoveryHealthDomain), raw...))
	verified, err := pg.VerifyJarvisRebootHealth(ctx, jobID, raw, sig, "w2e-independent-observer")
	if err != nil || verified.State != "VERIFIED" {
		return fmt.Errorf("independent verification failed: %v", err)
	}
	consumed, err := pg.ConsumeJarvisAgentResume(ctx, jobID)
	if err != nil || !consumed {
		return fmt.Errorf("verified outbox did not materialize resume: %v", err)
	}
	return nil
}

func jarvisChromeLedgerHashes(ctx context.Context, db *sql.DB) ([]string, error) {
	var hashes [5]string
	err := db.QueryRowContext(ctx, `SELECT
		(SELECT encode(sha256(convert_to(jsonb_agg(to_jsonb(x) ORDER BY id)::text,'UTF8')),'hex') FROM jarvis.incidents x),
		(SELECT encode(sha256(convert_to(jsonb_agg(to_jsonb(x) ORDER BY id)::text,'UTF8')),'hex') FROM jarvis.recovery_jobs x),
		(SELECT encode(sha256(convert_to(jsonb_agg(to_jsonb(x) ORDER BY id)::text,'UTF8')),'hex') FROM jarvis.canary_plans x),
		(SELECT encode(sha256(convert_to(jsonb_agg(to_jsonb(x) ORDER BY id)::text,'UTF8')),'hex') FROM jarvis.shadow_events x),
		(SELECT encode(sha256(convert_to(jsonb_agg(to_jsonb(x) ORDER BY job_id)::text,'UTF8')),'hex') FROM jarvis.recovery_dispatches x)`).
		Scan(&hashes[0], &hashes[1], &hashes[2], &hashes[3], &hashes[4])
	return hashes[:], err
}

type jarvisChromeHistory struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	HiddenID string `json:"hiddenID,omitempty"`
}

func setJarvisChromeExtraBinding(ctx context.Context, pg *store.PGStore, fixture *sql.DB, subject, role, project, node string, restore bool) error {
	query := `DELETE FROM iam.rbac_bindings WHERE user_id=$1 AND role_id=$2 AND project_id=$3 AND node_id=$4`
	if restore {
		query = `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id)
			VALUES($1,$2,'device_node',$3,$4) ON CONFLICT DO NOTHING`
	}
	return updateJarvisChromeAuthority(ctx, pg, fixture, query, subject, role, project, node)
}

func setJarvisChromeGrant(ctx context.Context, pg *store.PGStore, fixture *sql.DB, role string, restore bool) error {
	query := `DELETE FROM iam.rbac_role_actions WHERE role_id=$1 AND action='release.read'`
	if restore {
		query = `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,'release.read') ON CONFLICT DO NOTHING`
	}
	return updateJarvisChromeAuthority(ctx, pg, fixture, query, role)
}

func updateJarvisChromeAuthority(ctx context.Context, pg *store.PGStore, fixture *sql.DB, query string, args ...any) error {
	var mutationErr error
	leaseErr := pg.WithScopeAuthorityContext(ctx, true, func(held context.Context) {
		tx, err := fixture.BeginTx(held, nil)
		if err != nil {
			mutationErr = err
			return
		}
		defer tx.Rollback()
		result, err := tx.ExecContext(held, query, args...)
		if err != nil {
			mutationErr = err
			return
		}
		n, err := result.RowsAffected()
		if err == nil && n != 0 {
			_, err = tx.ExecContext(held, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
		}
		if err == nil {
			err = tx.Commit()
		}
		mutationErr = err
	})
	return errors.Join(leaseErr, mutationErr)
}

func seedJarvisChromeHistory(t *testing.T, db *sql.DB, base phase1BrowserFixture) map[string]jarvisChromeHistory {
	t.Helper()
	result := make(map[string]jarvisChromeHistory)
	for _, role := range []string{"admin", "operator", "viewer"} {
		user := base.Users[role]
		thread := jarvisChromeHistory{ID: uuid.NewString(), Title: "W2E " + role + " 可见长会话"}
		seed := func(id, title, deviceID string, index int, archived bool) {
			w1aPGExec(t, db, `INSERT INTO jarvis.threads(id,owner_user_id,owner_created_at,create_request_id,create_request_sha,
				title,updated_at,archived_at)
				SELECT $1,id,created_at,$2,sha256(convert_to($3,'UTF8')),$3,clock_timestamp()-$4*interval '1 minute',
					CASE WHEN $5 THEN clock_timestamp() END FROM iam.users WHERE id=$6`, id, uuid.NewString(), title, index, archived, user)
			w1aPGExec(t, db, `INSERT INTO jarvis.thread_targets(thread_id,device_id) VALUES ($1,$2)`, id, deviceID)
		}
		seed(thread.ID, thread.Title, base.DeviceID, 0, false)
		for i := 1; i <= 23; i++ {
			seed(uuid.NewString(), fmt.Sprintf("W2E %s 历史 %02d", role, i), base.DeviceID, i, false)
		}
		seed(uuid.NewString(), "W2E "+role+" 已归档历史", base.DeviceID, 24, true)
		if role != "admin" {
			thread.HiddenID = uuid.NewString()
			seed(thread.HiddenID, jarvisChromeHiddenTitle, base.OtherDeviceID, 0, false)
		}
		run := uuid.NewString()
		w1aPGExec(t, db, `INSERT INTO jarvis.runs(id,thread_id,request_id,request_sha,intent,target_device_id,
			initiating_session_sha,initiating_session_expires_at,stage,state,last_seq,deadline)
			VALUES($1,$2,$3,sha256('fixture-request'::bytea),'read_only',$4,sha256('past-fixture-session'::bytea),
				NOW()-interval '1 day',5,'COMPLETED',1,NOW()-interval '1 day')`, run, thread.ID, uuid.NewString(), base.DeviceID)
		w1aPGExec(t, db, `INSERT INTO jarvis.stream_events(run_id,seq,event_type,payload)
			VALUES ($1,1,'terminal','{"state":"COMPLETED","code":"NO_RECOMMENDATION"}')`, run)
		long := strings.Repeat("W2EgeometryLONGtoken", 97)
		w1aPGExec(t, db, `INSERT INTO jarvis.messages(thread_id,run_id,ordinal,sender,body,created_at)
			SELECT $1,$2,n,CASE WHEN n%2=1 THEN 'human' ELSE 'assistant' END,
				CASE WHEN n=21 THEN $3 ELSE 'W2E 长消息 '||n||'  '||$4 END,
				clock_timestamp()+n*interval '1 millisecond' FROM generate_series(1,22) n`, thread.ID, run, jarvisChromePlainMarkup, long)
		result[role] = thread
	}
	return result
}

func seedJarvisChromeLedgers(t *testing.T, db *sql.DB, base phase1BrowserFixture) {
	t.Helper()
	const track = "w2e-archival-hash-fixture"
	actor := base.Users["admin"]
	w1aPGExec(t, db, `INSERT INTO jarvis.catalog_tracks(track) VALUES($1)`, track)
	w1aPGExec(t, db, `INSERT INTO jarvis.catalog_signers(track,key_id,public_key,purpose,valid_from,valid_until,created_by)
		VALUES($1,'w2e-synthetic-publisher',decode(repeat('1a',32),'hex'),'publisher',
			NOW()-interval '1 hour',NOW()+interval '1 hour',$2)`, track, actor)
	w1aPGExec(t, db, `INSERT INTO jarvis.catalog_entries(track,sequence,key_id,file_id,artifact_sha,manifest,manifest_sha,signature,
			valid_until,registered_by)
		SELECT $1,n,'w2e-synthetic-publisher',$2,$3,convert_to('synthetic manifest '||n,'UTF8'),
			encode(sha256(convert_to('synthetic manifest '||n,'UTF8')),'hex'),decode(repeat('2b',64),'hex'),NOW()+interval '1 hour',$4
			FROM generate_series(1,2) AS n`, track, base.FileID, base.FileSHA, actor)
	w1aPGExec(t, db, `INSERT INTO jarvis.canary_plans(id,task_id,batch_id,track,sequence,rollback_sequence,manifest_sha,
			rollback_manifest_sha,target_ids,min_success_percent,observation_seconds,state,created_by,reviewed_by,reviewed_at)
		SELECT $1,$2,$3,$4,2,1,a.manifest_sha,b.manifest_sha,ARRAY[$5::text],100,60,'REJECTED',$6,$6,NOW()
			FROM jarvis.catalog_entries a,jarvis.catalog_entries b
			WHERE a.track=$4 AND b.track=a.track AND a.sequence=2 AND b.sequence=1`,
		uuid.NewString(), base.TaskID, base.BatchID, track, base.DeviceID, actor)
	rule := uuid.NewString()
	w1aPGExec(t, db, `INSERT INTO jarvis.shadow_rules(id,name,predicate,window_seconds,created_by)
		VALUES($1,'synthetic archive-identity fixture','DEVICE_ERROR',60,$2)`, rule, actor)
	w1aPGExec(t, db, `INSERT INTO jarvis.shadow_events(id,rule_id,device_id,state,evidence,updated_by)
		VALUES($1,$2,$3,'RESOLVED','{"source":"synthetic"}',$4)`, uuid.NewString(), rule, base.DeviceID, actor)
}
