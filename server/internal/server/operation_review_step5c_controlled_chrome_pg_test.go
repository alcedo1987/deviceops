//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

func TestOperationReviewStep5CControlledChromePG(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_CONSOLE_SHELL_BROWSER") != "1" {
		t.Skip("opt in to isolated Slice 5C Chrome")
	}
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	var proofKey, previewKey [32]byte
	for _, key := range [][]byte{proofKey[:], previewKey[:]} {
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("DEVICEOPS_OPERATION_PREVIEW_KEY", hex.EncodeToString(proofKey[:]))
	db, app, pg, _ := carrierDraftFixturePG(t)
	// The carrier fixture seeds its own synthetic admin password and defaults
	// to one connection for single-transaction carrier tests.
	password := os.Getenv("ADMIN_BOOTSTRAP_PASSWORD")
	app.SetMaxOpenConns(8)
	carrierDraftFixtureGate(t, db)
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	const maker, checker = "5c-draft-maker", "5c-draft-checker"
	for _, id := range []string{maker, checker} {
		if err := pg.CreateUser(store.User{ID: id, Username: id, PasswordHash: string(hash), Role: "viewer"}); err != nil {
			t.Fatal(err)
		}
	}
	grantJarvisFixtureRole(t, db, maker, "", "", "device.read", "device.reboot", "operation.reboot.draft.create",
		"agent.thread.read", "agent.thread.write", store.RBACActionDraftRead, store.RBACActionDraftCreate, store.RBACActionDraftConfirm)
	grantJarvisFixtureRole(t, db, checker, "", "", "device.read", "operation.reboot.review.decide", store.RBACActionDraftApprove)
	planner := jarvisquery.NewDraftPlanner(jarvisquery.ToolCallerFunc(func(_ context.Context, messages []jarvisquery.ToolMessage, _ []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
		var input struct {
			Handle string `json:"candidate_handle"`
		}
		if err := json.Unmarshal([]byte(messages[len(messages)-1].Content), &input); err != nil {
			return jarvisquery.ToolReply{}, err
		}
		return jarvisquery.ToolReply{Call: jarvisquery.ToolCall{
			ID: "synthetic-5c-draft-plan", Type: "function", Function: jarvisquery.ToolFunction{
				Name: jarvisquery.DraftProposeAction, Arguments: fmt.Sprintf(`{"action":"controlled_reboot","candidate_handle":%q}`, input.Handle),
			},
		}}, nil
	}))
	servers := []*httptest.Server{}
	for range 2 {
		s := NewServer(pg, NewConnectionManager(), "")
		s.EnableUnifiedDashboard()
		s.EnableJarvisAgentChat()
		s.StartRBACAuthorityEvents(t.Context())
		if err := s.EnableJarvisActionDraftPreview(planner, previewKey); err != nil {
			t.Fatal(err)
		}
		h := s.WithRecoveryNavigation(AuthMiddleware(SetupRouter(s), pg))
		server := httptest.NewServer(h)
		t.Cleanup(server.Close)
		servers = append(servers, server)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cases := []map[string]string{}
	for _, mode := range []string{"dual_review", "self_confirm"} {
		deviceID, threadID, leaseID := uuid.NewString(), uuid.NewString(), uuid.NewString()
		carrierDraftFixtureDevice(t, db, deviceID)
		w1aPGExec(t, db, `INSERT INTO jarvis.threads(id,owner_user_id,owner_created_at,create_request_id,create_request_sha,title)
			SELECT $1,id,created_at,$1,sha256('fixture'::bytea),$3 FROM iam.users WHERE id=$2`, threadID, maker, "Synthetic "+mode)
		if leased, err := pg.OpenJarvisRebootStream(ctx, deviceID, carrierFixtureToken, leaseID); err != nil || !leased {
			t.Fatalf("synthetic recovery lease %v %v", leased, err)
		}
		go func() {
			tick := time.NewTicker(3 * time.Second)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					if ok, err := pg.RenewJarvisRebootStream(ctx, deviceID, carrierFixtureToken, leaseID); err != nil || !ok {
						return
					}
				}
			}
		}()
		cases = append(cases, map[string]string{"mode": mode, "device": deviceID, "thread": threadID})
	}
	raw, err := json.Marshal(map[string]any{"makerOrigin": servers[0].URL, "reviewerOrigin": servers[1].URL, "cases": cases})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "node", "../../../web/e2e/operation-review-step5c-controlled.spec.mjs")
	for _, name := range []string{"PATH", "HOME", "TMPDIR", "CHROME_PATH", "LANG", "LC_ALL"} {
		if value, ok := os.LookupEnv(name); ok {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	cmd.Env = append(cmd.Env, "DEVICEOPS_STEP5C_CONTROLLED_FIXTURE="+string(raw), "DEVICEOPS_STEP5C_CHROME_PASSWORD="+password)
	logs, err := cmd.CombinedOutput()
	t.Logf("%s", bytes.ReplaceAll(logs, []byte(password), []byte("[redacted]")))
	if err != nil {
		t.Fatal(err)
	}
	var counts string
	if err := db.QueryRowContext(t.Context(), `SELECT jsonb_build_object(
		'work', (SELECT count(*) FROM ops.operation_requests WHERE verb='reboot.controlled' AND source='agent_draft' AND state='queued'),
		'self', (SELECT count(*) FROM ops.operation_decisions WHERE decision='approve' AND effective_mode='self_confirm'),
		'dual', (SELECT count(*) FROM ops.operation_decisions WHERE decision='approve' AND effective_mode='dual_review'),
		'recovery_queue', (SELECT count(*) FROM jarvis.recovery_dispatches WHERE state='QUEUED' AND reserved_at IS NULL),
		'r2_dispatched', (SELECT count(*) FROM jarvis.action_drafts WHERE risk='R2' AND state='DISPATCHED'),
		'permits', (SELECT count(*) FROM ops.operation_permits WHERE state='queued'),
		'ordinary_queue', (SELECT count(*) FROM ops.commands))::text`).Scan(&counts); err != nil {
		t.Fatal(err)
	}
	t.Logf("controlled synthetic PG ledger %s", counts)
	w1aPGAssert(t, db, "controlled operations share the R1/R2 work-order authority and do not use native queue",
		`SELECT (SELECT count(*) FROM ops.operation_requests WHERE verb='reboot.controlled' AND source='agent_draft' AND state='queued')=2
		AND (SELECT count(*) FROM ops.operation_decisions WHERE decision='approve' AND effective_mode='dual_review' AND decider_user_id='5c-draft-checker')=1
		AND (SELECT count(*) FROM ops.operation_decisions WHERE decision='approve' AND effective_mode='self_confirm' AND decider_user_id='5c-draft-maker')=1
		AND (SELECT count(*) FROM jarvis.recovery_dispatches WHERE state='QUEUED' AND reserved_at IS NULL)=2
		AND (SELECT count(*) FROM jarvis.action_drafts WHERE risk='R2' AND state='DISPATCHED')=1
		AND (SELECT count(*) FROM ops.operation_permits WHERE state='queued')=2
		AND NOT EXISTS(SELECT 1 FROM ops.commands)`)
	t.Log("OPERATION_REVIEW_STEP5C_CONTROLLED_PG_PASS review=1 confirm=1 recovery_queue=2 ordinary_queue=0")
}
