//go:build integration

package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

func TestOperationReviewStep5CChromePG(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_CONSOLE_SHELL_BROWSER") != "1" {
		t.Skip("opt in to isolated Step 5C Chrome")
	}
	f := newOperationHTMLFixture(t)
	t.Setenv("FILE_HTTP_HOST", "")
	t.Setenv("FILE_STORAGE_DIR", t.TempDir())
	hiddenNode, set := step5cPolicyFixture(t, f)
	grantJarvisFixtureRole(t, f.db, "5b-hidden", "", "", store.RBACActionOperationReviewPolicyManage)
	password, err := bcrypt.GenerateFromPassword([]byte(f.password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for _, account := range []string{"5c-policy-device", "5c-policy-node", "5c-policy-full"} {
		if err := f.pg.CreateUser(store.User{ID: account, Username: account, PasswordHash: string(password), Role: "viewer"}); err != nil {
			t.Fatal(err)
		}
		actions := []string{store.RBACActionOperationReviewPolicyManage}
		if account != "5c-policy-node" {
			actions = append(actions, "device.read")
		}
		if account != "5c-policy-device" {
			actions = append(actions, "device.organization.read")
		}
		grantJarvisFixtureRole(t, f.db, account, "", "", actions...)
	}
	admin := w1aPGLogin(t, f.handlers[0], "admin", f.password)
	policy := step5cReadPolicy(t, f.handlers[0], admin)
	policy.Sets = []store.OperationProtectionSet{set}
	policy.Rules = append(policy.Rules, store.OperationPolicyRule{
		ID: uuid.NewString(), Kind: store.OperationReboot, Mode: store.OperationDualReview, Threshold: 1,
		Scope: store.OperationDeviceNode, NodeID: hiddenNode,
	}, store.OperationPolicyRule{
		ID: uuid.NewString(), Kind: store.OperationReboot, Mode: store.OperationDualReview, Threshold: 1,
		Scope: store.OperationProtectedSet, ProtectionSetID: set.ID,
	})
	step5cPublishPolicy(t, f.handlers[0], admin, policy)

	streams := &step5cChromeStreams{disconnect: make(chan struct{})}
	control := step5cChromeControl(f, streams)
	newInstance := func(h http.Handler) *httptest.Server {
		mux := http.NewServeMux()
		mux.HandleFunc(dashboardOpsCookiePath+"/__step5c_fixture/{action}", control)
		mux.Handle("/", h)
		mux.Handle(authorityEventsPath, streams.wrap(h))
		server := httptest.NewServer(mux)
		t.Cleanup(server.Close)
		return server
	}
	maker := newInstance(f.handlers[0])
	reviewer := newInstance(f.handlers[1])
	manifest, err := json.Marshal(map[string]string{
		"makerOrigin": maker.URL, "reviewerOrigin": reviewer.URL, "device": f.device,
		"hiddenDevice": step5cOtherDevice, "hiddenNode": hiddenNode, "hiddenSet": set.Name,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 140*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../../web/e2e/operation-review-step5c.spec.mjs")
	for _, name := range []string{"PATH", "HOME", "TMPDIR", "CHROME_PATH", "LANG", "LC_ALL"} {
		if v, ok := os.LookupEnv(name); ok {
			cmd.Env = append(cmd.Env, name+"="+v)
		}
	}
	cmd.Env = append(cmd.Env, "DEVICEOPS_STEP5C_FIXTURE="+string(manifest), "DEVICEOPS_STEP5C_CHROME_PASSWORD="+f.password)
	out, err := cmd.CombinedOutput()
	t.Logf("%s", bytes.ReplaceAll(out, []byte(f.password), []byte("[redacted]")))
	if err != nil {
		t.Fatal(err)
	}
	w1aPGAssert(t, f.db, "reboot modes produce exactly three command/permit pairs", `SELECT
		(SELECT count(*) FROM ops.operation_requests WHERE source='native' AND verb='reboot.device' AND effective_mode='direct')=1
		AND (SELECT count(*) FROM ops.operation_requests WHERE source='native' AND verb='reboot.device' AND effective_mode='self_confirm'
			AND state='queued')=1
		AND (SELECT count(*) FROM ops.operation_requests WHERE source='native' AND verb='reboot.device' AND effective_mode='dual_review'
			AND state IN ('queued','in_progress'))=1
		AND (SELECT count(*) FROM ops.operation_decisions d JOIN ops.operation_requests r ON d.request_id=r.id
			WHERE r.verb='reboot.device' AND d.decider_user_id='5b-checker' AND d.initiator_user_id='5b-maker')=1
		AND (SELECT count(*) FROM ops.operation_permits p JOIN ops.operation_requests r ON p.request_id=r.id
			WHERE r.verb='reboot.device' AND r.state='in_progress' AND p.state='claimed')=1
		AND (SELECT count(*) FROM ops.operation_permits p JOIN ops.operation_requests r ON p.request_id=r.id
			WHERE r.verb='reboot.device')=3
		AND (SELECT count(*) FROM ops.operation_domain_bindings b JOIN ops.operation_requests r ON b.request_id=r.id
			WHERE r.verb='reboot.device' AND b.command_id IS NOT NULL)=3
		AND NOT EXISTS(SELECT FROM ops.operation_permits p JOIN ops.operation_requests r ON r.id=p.request_id
			WHERE r.state IN ('withdrawn','expired','invalidated','rejected'))
		AND (SELECT count(*) FROM ops.operation_requests WHERE state='withdrawn')=2
		AND (SELECT count(*) FROM ops.operation_requests WHERE state='expired')=1
		AND (SELECT count(*) FROM ops.operation_requests WHERE state='invalidated')=2
		AND (SELECT count(*) FROM ops.operation_requests)=10`)
	t.Log("OPERATION_REVIEW_STEP5C_PG_NATIVE_REBOOT_EFFECTS exact_command_pairs=3 claimed_once=1 withdrawn=2 expired=1 invalidated=2")
}

// Only the synthetic loopback mux serves these controls. The browser uses
// the production policy, session, approvals and native-action handlers.
func step5cChromeControl(f operationHTMLFixture, streams *step5cChromeStreams) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost || r.Header.Get("Sec-Fetch-Site") != "same-origin" || !sameOriginDashboardWrite(r) {
			http.Error(w, "fixture origin required", 403)
			return
		}
		ctx := r.Context()
		id := r.URL.Query().Get("id")
		var err error
		switch action := r.PathValue("action"); action {
		case "settle":
			if !validTerminalFileUUID(id) {
				http.Error(w, "invalid synthetic request", 400)
				return
			}
			_, err = f.db.ExecContext(ctx, `UPDATE ops.commands SET status='failed' WHERE command_id=(
				SELECT command_id FROM ops.operation_domain_bindings WHERE request_id=$1 AND command_id IS NOT NULL)`, id)
		case "claim":
			err = step5cChromeClaim(ctx, f, id)
		case "read-only", "writable":
			err = step5cEmergency(ctx, f.pg, accountCookieDigest(r), action == "read-only")
		case "move":
			err = f.pg.UpsertDeviceLabel(ctx, store.DeviceLabel{
				DeviceID: f.device, Key: step5cOrgKey, Value: "restricted", Source: store.LabelSourceManual,
			})
		case "short-session":
			err = f.db.QueryRowContext(ctx, `UPDATE iam.auth_tokens SET expires_at=clock_timestamp()+interval '12 seconds'
				WHERE token_hash=$1 AND user_id='5b-maker' RETURNING session_id::text`, accountCookieDigest(r)).Scan(new(string))
		case "sweep":
			err = f.pg.SweepOperationExpiry(ctx, 32)
		case "disconnect-stream":
			streams.set(false)
		case "reconnect-stream":
			streams.set(true)
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

type step5cChromeStreams struct {
	mu         sync.Mutex
	disconnect chan struct{}
	blocked    bool
}

func (s *step5cChromeStreams) set(online bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if online && s.blocked {
		s.blocked = false
		s.disconnect = make(chan struct{})
	}
	if !online && !s.blocked {
		s.blocked = true
		close(s.disconnect)
	}
}

func (s *step5cChromeStreams) wrap(next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		blocked, disconnect := s.blocked, s.disconnect
		s.mu.Unlock()
		if blocked {
			w.Header().Set("Cache-Control", "no-store")
			writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "synthetic fixture authority outage")
			return
		}
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		go func() {
			select {
			case <-disconnect:
				cancel()
			case <-ctx.Done():
			}
		}()
		next.ServeHTTP(w, r.WithContext(ctx))
	}
}

func step5cEmergency(ctx context.Context, pg *store.PGStore, hash string, enabled bool) error {
	user, err := pg.ReadRBACManagementSession(ctx, hash)
	if err != nil || user != store.RBACProtectedUserID {
		return fmt.Errorf("fixture requires the synthetic admin session: %v", err)
	}
	digest, err := hex.DecodeString(hash)
	if err != nil || len(digest) != 32 {
		return fmt.Errorf("invalid disposable session digest")
	}
	version, _, err := pg.OperationAuthorityVersions(ctx)
	if err != nil {
		return err
	}
	req := store.RBACMutationRequest{
		ActorUserID:          user,
		SessionDigest:        [32]byte(digest),
		ExpectedAuthzVersion: version,
		RequestID:            uuid.NewString(),
	}
	_, err = pg.SetRBACEmergencyReadOnly(ctx, req, enabled)
	return err
}

func step5cChromeClaim(ctx context.Context, f operationHTMLFixture, request string) error {
	var command string
	if err := f.db.QueryRowContext(ctx, `SELECT command_id::text FROM ops.operation_domain_bindings
		WHERE request_id=$1 AND command_id IS NOT NULL`, request).Scan(&command); err != nil {
		return err
	}
	type result struct {
		delivered bool
		err       error
	}
	var ready sync.WaitGroup
	ready.Add(2)
	start, results := make(chan struct{}), make(chan result, 2)
	for range 2 {
		go func() {
			ready.Done()
			<-start
			out, err := f.pg.InspectCommandDelivery(ctx, f.device, f.token, command, true, evaluateAuthorizedCommand)
			results <- result{out != nil, err}
		}()
	}
	ready.Wait()
	close(start)
	a, b := <-results, <-results
	if a.err != nil || b.err != nil || a.delivered == b.delivered {
		return fmt.Errorf("expected exactly one synthetic claim, got %+v / %+v", a, b)
	}
	return nil
}
