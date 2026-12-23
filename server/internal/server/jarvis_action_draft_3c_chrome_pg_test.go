//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc/metadata"
)

func TestJarvisActionDraft3CChromePostgres(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_JARVIS_AGENT_BROWSER") != "1" || os.Getenv("DEVICEOPS_TEST_JARVIS_BATCH3") != "1" {
		t.Skip("opt in to isolated Batch 3 Chrome")
	}
	db, app, pg, carrier := carrierDraftFixturePG(t)
	app.SetMaxOpenConns(6)
	w1aPGAssert(t, app, "isolated socket-only PostgreSQL 18.3 as app role", `SELECT
		current_user='deviceops_app' AND current_setting('server_version_num')='180003'
		AND inet_server_addr() IS NULL AND current_setting('listen_addresses')=''`)
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	const operator = "synthetic-3c-pilot"
	const device = "942ea6e1-0836-4e71-8adf-c2e92ccb1a8a"
	const unready = "942ea6e1-0836-4e71-8adf-c2e92ccb1a8b"
	const deviceName = "3C 合成桌面终端"
	const threadAName, threadBName, archivedName = "3C 主会话", "3C 另一会话", "3C 已归档会话"
	password := "Synthetic-Chrome-3C-" + uuid.NewString()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(err)
	must(pg.CreateUser(store.User{ID: operator, Username: operator, Role: "viewer",
		ScopeMode: store.ScopeRestricted, PasswordHash: string(hash)}))
	var generation time.Time
	must(db.QueryRowContext(t.Context(), `SELECT created_at FROM iam.users WHERE id=$1`, operator).Scan(&generation))
	carrierDraftFixtureDevice(t, db, device)
	carrierDraftFixtureDevice(t, db, unready)
	w1aPGExec(t, db, `UPDATE fleet.devices SET name=$2 WHERE id=$1`, device, deviceName)
	threadA, threadB, archived := uuid.NewString(), uuid.NewString(), uuid.NewString()
	for _, thread := range []struct{ id, name string }{{threadA, threadAName}, {threadB, threadBName}, {archived, archivedName}} {
		w1aPGExec(t, db, `INSERT INTO jarvis.threads(id,owner_user_id,owner_created_at,create_request_id,
			create_request_sha,title,archived_at)
			VALUES ($1,$2,$3,$1,sha256(convert_to($4,'UTF8')),$4,CASE WHEN $5 THEN clock_timestamp() END)`,
			thread.id, operator, generation, thread.name, thread.id == archived)
	}

	var planCalls atomic.Int32
	planner := jarvisquery.NewDraftPlanner(jarvisquery.ToolCallerFunc(func(_ context.Context, messages []jarvisquery.ToolMessage, _ []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
		planCalls.Add(1)
		var input struct {
			Handle string `json:"candidate_handle"`
		}
		if err := json.Unmarshal([]byte(messages[len(messages)-1].Content), &input); err != nil {
			return jarvisquery.ToolReply{}, err
		}
		return jarvisquery.ToolReply{Call: jarvisquery.ToolCall{
			ID: "synthetic-3c-draft-plan", Type: "function", Function: jarvisquery.ToolFunction{
				Name: jarvisquery.DraftProposeAction, Arguments: fmt.Sprintf(`{"action":"controlled_reboot","candidate_handle":%q}`, input.Handle),
			},
		}}, nil
	}))
	var previewKey [32]byte
	_, err = rand.Read(previewKey[:])
	must(err)
	node := store.OrganizationNodeID("carrier-project", []store.LabelValue{{Key: "region", Value: "east"}})
	grantJarvisFixtureRole(t, db, operator, "carrier-project", node, "device.read", "device.reboot",
		"agent.thread.read", "agent.thread.write", "agent.run.cancel", "agent.tool.read", "governance.read",
		"operation.reboot.draft.create")
	draftRole := uuid.NewString()
	w1aPGExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,'Synthetic browser Draft operator')`, draftRole)
	for _, action := range []string{store.RBACActionDraftCreate, store.RBACActionDraftRead, store.RBACActionDraftConfirm, store.RBACActionDraftCancel} {
		w1aPGExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,$2)`, draftRole, action)
	}
	srv := NewServer(pg, NewConnectionManager(), "")
	srv.EnableUnifiedDashboard()
	srv.StartRBACAuthorityEvents(t.Context())
	srv.EnableJarvisAgentChat()
	must(srv.EnableJarvisActionDraftPreview(planner, previewKey))
	handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	w1aPGExec(t, db, carrierGateStatement, false)
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	must(err)
	must(pg.PutJarvisSigner(t.Context(), store.JarvisSigner{Track: store.JarvisRecoveryObserverTrack,
		KeyID: "fixture-health", Purpose: "observer", PublicKey: publicKey,
		ValidFrom: time.Now().Add(-time.Minute), ValidUntil: time.Now().Add(time.Hour)}, carrierDraftActorID))

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	conn := carrierFixtureMTLSClient(t, carrier, device)
	deviceCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("x-device-id", device, "x-device-token", carrierFixtureToken,
		jarvisRebootStreamHeader, jarvisRebootStreamVersion))
	// Maintain a synthetic online lease while the browser inspects the queue.
	// The actual mTLS carrier takes over that lease only when the fixture claims.
	generationID := uuid.NewString()
	leased, err := pg.OpenJarvisRebootStream(ctx, device, carrierFixtureToken, generationID)
	must(err)
	if !leased {
		t.Fatal("synthetic carrier lease is unavailable")
	}
	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if renewed, err := pg.RenewJarvisRebootStream(ctx, device, carrierFixtureToken, generationID); !renewed || err != nil {
					return
				}
			}
		}
	}()

	var tamperPreview atomic.Bool
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Preserve authentic preview headers while corrupting the next
		// original in transit. The JSON stays valid but hashes differently.
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, jarvisAgentRoot+"/threads/") &&
			strings.HasSuffix(r.URL.Path, "/preview") && tamperPreview.Swap(false) {
			result := httptest.NewRecorder()
			handler.ServeHTTP(result, r)
			for name, values := range result.Header() {
				w.Header()[name] = values
			}
			w.Header().Del("Content-Length")
			w.WriteHeader(result.Code)
			if result.Code == http.StatusOK {
				result.Body.WriteByte('\n')
			}
			_, _ = w.Write(result.Body.Bytes())
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer web.Close()

	controlKey := uuid.NewString()
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-3C-Fixture") != controlKey {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		requestCtx := r.Context()
		var response any = map[string]bool{"ok": true}
		var err error
		switch r.URL.Path {
		case "/open-pilot":
			err = setJarvisChromeExtraBinding(requestCtx, pg, db, operator, draftRole, "carrier-project", node, true)
		case "/withdraw-pilot":
			err = setJarvisChromeExtraBinding(requestCtx, pg, db, operator, draftRole, "carrier-project", node, false)
		case "/enable-handoff":
			_, err = db.ExecContext(requestCtx, carrierGateStatement, true)
		case "/tamper-next-preview":
			tamperPreview.Store(true)
		case "/ledgers":
			response, err = draft3CChromeLedger(requestCtx, db, planCalls.Load())
		case "/claim":
			stream, streamErr := v1.NewCommandServiceClient(conn).CommandStream(deviceCtx, &v1.CommandStreamRequest{DeviceId: device})
			if streamErr != nil {
				err = streamErr
				break
			}
			err = draft3CChromeClaim(requestCtx, db, pg, stream, v1.NewDeviceServiceClient(conn), deviceCtx, device)
		case "/verify":
			err = draft3CChromeVerify(requestCtx, db, pg, privateKey)
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			t.Errorf("isolated 3C browser fixture: %s: %v", r.URL.Path, err)
			http.Error(w, "FIXTURE_ACTION_FAILED", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer control.Close()

	manifest, err := json.Marshal(map[string]string{
		"origin": web.URL, "controlOrigin": control.URL, "operator": operator, "device": device, "deviceName": deviceName,
		"unready": unready, "threadA": threadA, "threadB": threadB, "archived": archived,
		"threadAName": threadAName, "threadBName": threadBName,
	})
	must(err)
	command := exec.CommandContext(ctx, "node", "../../../web/e2e/jarvis-action-draft-3c.spec.mjs")
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "CHROME_PATH", "LANG", "LC_ALL", "DISPLAY"} {
		if value, ok := os.LookupEnv(key); ok {
			command.Env = append(command.Env, key+"="+value)
		}
	}
	command.Env = append(command.Env, "DEVICEOPS_DRAFT_3C_CHROME_FIXTURE="+string(manifest),
		"DEVICEOPS_DRAFT_3C_CHROME_PASSWORD="+password, "DEVICEOPS_DRAFT_3C_CHROME_CONTROL="+controlKey)
	output, browserErr := command.CombinedOutput()
	cancel()
	for _, secret := range []string{password, controlKey} {
		output = bytes.ReplaceAll(output, []byte(secret), []byte("[redacted]"))
	}
	t.Logf("%s", output)
	if browserErr != nil {
		t.Fatal(browserErr)
	}
	w1aPGAssert(t, db, "one authority-linked dispatch and verified append-only settlement, no legacy command",
		`SELECT count(*)=1 AND bool_and(d.state='SETTLED' AND q.state='VERIFIED'
			AND q.expires_at=r.dispatch_expires_at AND r.dispatch_expires_at=r.queued_at+interval '120 seconds'
			AND q.health_at IS NOT NULL AND q.reserved_at IS NOT NULL
			AND (SELECT count(*) FROM jarvis.action_draft_events e
			     WHERE e.draft_id=d.id AND e.recovery_job_id=r.recovery_job_id AND e.command_id=r.command_id
			       AND e.reconciled_at IS NOT NULL AND e.to_state IN ('UNKNOWN_NEEDS_RECONCILE','SETTLED'))=2)
			AND NOT EXISTS (SELECT FROM ops.commands)
			FROM jarvis.action_drafts d JOIN jarvis.action_draft_receipts r ON r.draft_id=d.id
			JOIN jarvis.recovery_dispatches q ON q.job_id=r.recovery_job_id AND q.command_id=r.command_id`)
}

func draft3CChromeLedger(ctx context.Context, db *sql.DB, plans int32) (map[string]int, error) {
	var jobs, dispatches, receipts, legacy int
	err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM jarvis.recovery_jobs),
		(SELECT count(*) FROM jarvis.recovery_dispatches),(SELECT count(*) FROM jarvis.action_draft_receipts),
		(SELECT count(*) FROM ops.commands)`).Scan(&jobs, &dispatches, &receipts, &legacy)
	return map[string]int{"jobs": jobs, "dispatches": dispatches, "receipts": receipts, "legacy": legacy, "planner": int(plans)}, err
}

type draft3CChromeStream interface {
	Recv() (*v1.Command, error)
}

func draft3CChromeClaim(ctx context.Context, db *sql.DB, pg *store.PGStore, stream draft3CChromeStream,
	deviceClient v1.DeviceServiceClient, deviceCtx context.Context, device string) error {
	var commandID string
	if err := db.QueryRowContext(ctx, `SELECT command_id FROM jarvis.action_draft_receipts`).Scan(&commandID); err != nil {
		return err
	}
	command, err := stream.Recv()
	if err != nil {
		return err
	}
	if command.GetCommandId() != commandID || command.GetDeviceId() != device ||
		command.GetCommandType() != "reboot" || command.GetPayloadJson() != store.JarvisRebootPayload {
		return fmt.Errorf("unexpected synthetic mTLS command envelope")
	}
	ack, err := deviceClient.ReportCommandResult(deviceCtx,
		&v1.CommandResult{DeviceId: device, CommandId: commandID, Status: "scheduled"})
	if err != nil || !ack.GetAccepted() {
		return fmt.Errorf("scheduled receipt was rejected: %v", err)
	}
	count, err := pg.ReconcileJarvisActionDrafts(ctx, 8)
	if err != nil || count != 1 {
		return fmt.Errorf("reconcile after scheduled receipt: count=%d, err=%v", count, err)
	}
	return nil
}

func draft3CChromeVerify(ctx context.Context, db *sql.DB, pg *store.PGStore, key ed25519.PrivateKey) error {
	var jobID string
	if err := db.QueryRowContext(ctx, `SELECT recovery_job_id FROM jarvis.action_draft_receipts`).Scan(&jobID); err != nil {
		return err
	}
	attempt, err := pg.GetJarvisReboot(ctx, jobID)
	if err != nil || attempt.State != "SCHEDULED" || attempt.ReservedAt == nil {
		return fmt.Errorf("signed health requires an authenticated scheduled receipt: %v", err)
	}
	health := jarvisFixtureHealth(attempt)
	original, err := json.Marshal(health)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(key, append([]byte(store.JarvisRecoveryHealthDomain), original...))
	verified, err := pg.VerifyJarvisRebootHealth(ctx, jobID, original, sig, carrierDraftActorID)
	if err != nil || verified.State != "VERIFIED" {
		return fmt.Errorf("signed observer verification failed: %v", err)
	}
	count, err := pg.ReconcileJarvisActionDrafts(ctx, 8)
	if err != nil || count != 1 {
		return fmt.Errorf("reconcile after signed health: count=%d, err=%v", count, err)
	}
	return nil
}
