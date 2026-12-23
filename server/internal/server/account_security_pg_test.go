//go:build integration

package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/lib/pq"
	"golang.org/x/crypto/bcrypt"
)

const (
	w1aPGDBName        = "deviceops_w1a_account_security_test"
	w1aPGSessions      = "/api/v1/ops/auth/sessions"
	w1aPGPassword      = "/api/v1/ops/auth/password"
	w1aPGOrigin        = "https://dashboard.test"
	w1aPGBaseline      = "a257fe4426848951c5e7e1fa2866d8b5c58c002a"
	w1aPGOldPassword   = "synthetic-old-w1a"
	w1aPGNewPassword   = "synthetic-new-w1a"
	w1aPGOtherPassword = "synthetic-alt-w1a"
)

func TestPhase2Wave1AccountSecurityPG(t *testing.T) {

	t.Run("empty-schema-and-repeat", func(t *testing.T) {
		db := pgtest.Open(t)
		w1aPGInit(t, db)
		first := w1aPGFingerprint(t, db)
		w1aPGInit(t, db)
		if first != w1aPGFingerprint(t, db) {
			t.Fatal("second InitSchema changed W1a schema or constraints")
		}
		w1aPGAssert(t, db, "required constraints missing", `
			SELECT COUNT(*) = 3 FROM pg_constraint WHERE conrelid='iam.auth_tokens'::regclass
				AND conname IN ('auth_tokens_version_fence', 'auth_tokens_session_shape_ck', 'auth_tokens_revocation_fence_ck')`)
		w1aPGAddUser(t, db, "w1a-shape", store.ScopeGlobal)
		w1aPGExec(t, db, `INSERT INTO iam.auth_tokens(token_hash, user_id, expires_at, credential_version, session_id, session_kind, client_ip_prefix)
			VALUES ('fixture-shape', 'w1a-shape', NOW()+interval '1 hour', 1, gen_random_uuid(), 'browser', '192.0.2.0/24')`)
		w1aPGCheckViolation(t, db, "auth_tokens_session_shape_ck", `UPDATE iam.auth_tokens SET session_id=NULL`)
		w1aPGCheckViolation(t, db, "auth_tokens_revocation_fence_ck", `UPDATE iam.auth_tokens SET revoked_at=NOW()`)
		for _, invalid := range []string{"192.0.2.15/24", "192.0.2.0/25", "2001:db8:25::1/48", "2001:db8:25::/56"} {
			w1aPGCheckViolation(t, db, "", `UPDATE iam.auth_tokens SET client_ip_prefix=$1::inet`, invalid)
		}
		w1aPGExec(t, db, `UPDATE iam.auth_tokens SET client_ip_prefix='2001:db8:25::/48'`)
	})

	t.Run("legacy-expiry-fence", func(t *testing.T) {
		db := pgtest.Open(t)
		hash, err := bcrypt.GenerateFromPassword([]byte(w1aPGOldPassword), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		beforeHash := string(hash)
		w1aPGExec(t, db, `INSERT INTO iam.users(id,username,password_hash,role,scope_mode)
			VALUES ('w1a-history','w1a-history',$1,'viewer','global')`, beforeHash)
		w1aPGExec(t, db, `
			INSERT INTO iam.users(id, username, password_hash, role, scope_mode, principal_kind, service_target)
			VALUES ('w1a-service', 'w1a-service', 'synthetic-no-service-password', 'viewer', 'restricted', 'service', 'fixture');
			INSERT INTO iam.auth_tokens(token_hash, user_id, created_at, expires_at, credential_version, share_scope) VALUES
			  ('legacy-live', 'w1a-history', NOW()-interval '5 minutes', NOW()+interval '1 hour', 1, NULL),
			  ('legacy-expired', 'w1a-history', NOW()-interval '1 hour', NOW()-interval '5 minutes', 1, NULL),
			  ('legacy-share', 'w1a-history', NOW(), NOW()+interval '1 hour', 1, '{"path":"/dashboard/","global":true}'),
			  ('legacy-service', 'w1a-service', NOW(), NOW()+interval '1 hour', 1, NULL);
			UPDATE iam.auth_tokens SET session_id=gen_random_uuid(),session_kind='legacy_human' WHERE token_hash='legacy-live'`)
		w1aPGCheckViolation(t, db, "auth_tokens_version_fence",
			`INSERT INTO iam.auth_tokens(token_hash, user_id, expires_at) VALUES ('bad-version','w1a-history',NOW()+interval '1 hour')`)
		legacySnapshot := func() string {
			var result string
			err := db.QueryRowContext(t.Context(), `SELECT jsonb_agg(to_jsonb(t) ORDER BY token_hash)::text
				FROM (SELECT token_hash,user_id,created_at,expires_at,credential_version,share_scope FROM iam.auth_tokens) t`).Scan(&result)
			if err != nil {
				t.Fatal(err)
			}
			return result
		}
		before := legacySnapshot()
		w1aPGInit(t, db)
		var legacyID string
		if err := db.QueryRowContext(t.Context(), `SELECT session_id FROM iam.auth_tokens WHERE token_hash='legacy-live'`).Scan(&legacyID); err != nil || legacyID == "" {
			t.Fatalf("fixture legacy session was not given a UUID: %v", err)
		}
		first := w1aPGFingerprint(t, db)
		w1aPGInit(t, db)
		if first != w1aPGFingerprint(t, db) || before != legacySnapshot() {
			t.Fatal("migration changed old credentials/expiry or replay changed the schema")
		}
		w1aPGAssert(t, db, "versioned replay changed ID or swept expiry/share/service rows", `
			SELECT (SELECT session_id=$1::uuid AND session_kind='legacy_human'
					AND client_summary IS NULL AND client_ip_prefix IS NULL AND last_seen_at IS NULL
					FROM iam.auth_tokens WHERE token_hash='legacy-live')
				AND (SELECT COUNT(*)=1 FROM iam.auth_tokens WHERE session_id IS NOT NULL)
				AND (SELECT password_hash=$2 FROM iam.users WHERE id='w1a-history')`, legacyID, beforeHash)
		// Password changes must also fence live, unclassified credentials.
		w1aPGExec(t, db, `INSERT INTO iam.auth_tokens(token_hash, user_id, expires_at, credential_version)
			VALUES ('old-writer-late','w1a-history',NOW()+interval '1 hour',1)`)
		h := w1aPGHandler(db)
		current := w1aPGLogin(t, h, "w1a-history", w1aPGOldPassword)
		other := w1aPGLogin(t, h, "w1a-history", w1aPGOldPassword)
		rotated := w1aPGCheckCookies(t, w1aPGExpect(t, h, w1aPGChangeRequest(current, w1aPGOldPassword, w1aPGNewPassword), 200))
		if current.Value == rotated.Value {
			t.Fatal("password change reused the old browser credential")
		}
		w1aPGExpect(t, h, w1aPGRequest("GET", w1aPGSessions, "", current), 401)
		w1aPGExpect(t, h, w1aPGRequest("GET", w1aPGSessions, "", other), 401)
		w1aPGExpect(t, h, w1aPGRequest("GET", w1aPGSessions, "", rotated), 200)

		// Consumers that only check expiry still cannot accept a revoked login.
		w1aPGAssert(t, db, "a257fe44 token predicate revived an old human session", `
			SELECT COUNT(*)=0 FROM iam.auth_tokens t JOIN iam.users u ON u.id=t.user_id
			WHERE t.token_hash IN ('legacy-live','old-writer-late',$1,$2)
			    AND t.credential_version=1 AND t.expires_at>NOW()`, hashDashboardAuthToken(current.Value), hashDashboardAuthToken(other.Value))
		w1aPGAssert(t, db, "soft revocation did not truncate expiry or incorrectly touched non-human/share rows", `
			SELECT (SELECT COUNT(*)=3 FROM iam.auth_tokens WHERE token_hash IN ('legacy-live',$1,$2)
					AND revoked_at IS NOT NULL AND expires_at<=revoked_at)
			AND (SELECT COUNT(*)=2 FROM iam.auth_tokens WHERE token_hash IN ('legacy-share','legacy-service')
					AND revoked_at IS NULL AND expires_at>NOW())
			AND (SELECT NOT EXISTS (SELECT FROM iam.account_security_rate_limits WHERE user_id='w1a-history'))`,
			hashDashboardAuthToken(current.Value), hashDashboardAuthToken(other.Value))
	})

	t.Run("in-flight-old-browser-and-cli-logins-and-concurrent-authorized-read", func(t *testing.T) {
		db := pgtest.Open(t)
		// Separate pools/providers emulate two server instances, not two
		// requests serialized through one PostgreSQL connection.
		db2 := pgtest.Peer(t, db)
		w1aPGInit(t, db)
		w1aPGAddUser(t, db, "w1a-race", store.ScopeGlobal)
		w1aPGAddUser(t, db, "w1a-read", store.ScopeGlobal)
		h1, h2 := w1aPGHandler(db), w1aPGHandler(db2)
		current := w1aPGLogin(t, h1, "w1a-race", w1aPGOldPassword)
		reader := w1aPGLogin(t, h2, "w1a-read", w1aPGOldPassword)
		gate := w1aPGGate(t, func(call int32) bool { return call <= 3 })
		oldLogin := gate.send(h2, w1aPGLoginRequest("w1a-race", w1aPGOldPassword))
		resumeOldLogin := gate.arrived(t)
		oldCLI := gate.send(h2, w1aPGRequest("POST", "/api/v1/auth/login",
			fmt.Sprintf(`{"username":"w1a-race","password":%q}`, w1aPGOldPassword), nil))
		resumeOldCLI := gate.arrived(t)
		change := gate.send(h1, w1aPGChangeRequest(current, w1aPGOldPassword, w1aPGNewPassword))
		resumeChange := gate.arrived(t)
		// Bcrypt is deliberately parked in all three requests. An authorized
		// GET from the other live gateway must finish before any resumes.
		read := w1aPGAwait(t, gate.send(h2, w1aPGRequest("GET", w1aPGSessions, "", reader)),
			"authorized GET blocked while password bcrypt was parked")
		if read.Code != http.StatusOK {
			t.Fatalf("concurrent authorized GET: got %d, want 200", read.Code)
		}
		w1aPGScopeAvailable(t, db2, "password bcrypt")
		resumeChange()
		w1aPGCheckCookies(t, w1aPGResponse(t, w1aPGAwait(t, change, "password change did not commit"), 200))
		resumeOldLogin()
		stale := w1aPGAwait(t, oldLogin, "stale login did not return")
		if stale.Code != 401 || len(stale.Result().Cookies()) != 0 {
			t.Fatalf("verified-then-stale login must not issue cookies: status %d", stale.Code)
		}
		resumeOldCLI()
		cliStale := w1aPGAwait(t, oldCLI, "stale CLI login did not return")
		if cliStale.Code != 401 || strings.Contains(cliStale.Body.String(), `"token":`) {
			t.Fatalf("verified-then-stale CLI login must not issue a bearer token: status %d", cliStale.Code)
		}
		w1aPGLogin(t, h2, "w1a-race", w1aPGNewPassword)
	})

	t.Run("blocked-password-body-does-not-block-scope", func(t *testing.T) {
		db := pgtest.Open(t)
		db2 := pgtest.Peer(t, db)
		w1aPGInit(t, db)
		w1aPGAddUser(t, db, "w1a-slow", store.ScopeGlobal)
		h1, h2 := w1aPGHandler(db), w1aPGHandler(db2)
		current := w1aPGLogin(t, h1, "w1a-slow", w1aPGOldPassword)
		req := w1aPGChangeRequest(current, w1aPGOldPassword, w1aPGNewPassword)
		body := &w1aPGSlowBody{ReadCloser: req.Body, entered: make(chan struct{}), resume: make(chan struct{})}
		req.Body = body
		g := w1aPGRequestGroup{}
		t.Cleanup(func() {
			body.release()
			g.requests.Wait()
		})
		change := g.send(h1, req)
		select {
		case <-body.entered:
		case <-time.After(4 * time.Second):
			t.Fatal("password handler did not enter body parsing")
		}
		w1aPGResponse(t, w1aPGAwait(t, g.send(h2, w1aPGRequest("GET", w1aPGSessions, "", current)),
			"authorized GET blocked while password body was parked"), 200)
		w1aPGScopeAvailable(t, db2, "password body parsing")
		w1aPGAssert(t, db2, "password bucket reserved before body parsing finished",
			`SELECT NOT EXISTS(SELECT FROM iam.account_security_rate_limits WHERE user_id='w1a-slow')`)
		body.release()
		w1aPGCheckCookies(t, w1aPGResponse(t, w1aPGAwait(t, change, "password handler did not finish"), 200))
	})

	t.Run("concurrent-password-changes-one-commit", func(t *testing.T) {
		db := pgtest.Open(t)
		db2 := pgtest.Peer(t, db)
		w1aPGInit(t, db)
		w1aPGAddUser(t, db, "w1a-double", store.ScopeGlobal)
		h1, h2 := w1aPGHandler(db), w1aPGHandler(db2)
		c1 := w1aPGLogin(t, h1, "w1a-double", w1aPGOldPassword)
		c2 := w1aPGLogin(t, h2, "w1a-double", w1aPGOldPassword)
		gate := w1aPGGate(t, func(call int32) bool { return call <= 2 })
		first := gate.send(h1, w1aPGChangeRequest(c1, w1aPGOldPassword, w1aPGNewPassword))
		resumeFirst := gate.arrived(t)
		second := gate.send(h2, w1aPGChangeRequest(c2, w1aPGOldPassword, w1aPGOtherPassword))
		resumeSecond := gate.arrived(t)
		resumeFirst()
		rotated := w1aPGCheckCookies(t, w1aPGResponse(t, w1aPGAwait(t, first, "first change did not commit"), 200))
		resumeSecond()
		loser := w1aPGAwait(t, second, "second change did not return")
		if loser.Code != 401 || len(loser.Result().Cookies()) != 0 {
			t.Fatalf("second change used a revoked current cookie or rotated it: status %d", loser.Code)
		}
		w1aPGExpect(t, h2, w1aPGRequest("GET", w1aPGSessions, "", rotated), 200)
		w1aPGExpect(t, h2, w1aPGRequest("GET", w1aPGSessions, "", c2), 401)
		w1aPGAssert(t, db, "wanted one successful change audit and exactly one active login", `
			SELECT (SELECT COUNT(*)=1 FROM iam.account_security_audit_events WHERE action='password_changed')
				AND (SELECT COUNT(*)=1 FROM iam.auth_tokens WHERE user_id='w1a-double' AND revoked_at IS NULL AND expires_at>NOW())`)
		w1aPGResponse(t, w1aPGServe(h2, w1aPGLoginRequest("w1a-double", w1aPGOtherPassword)), 401)
	})

	t.Run("audit-failure-rolls-back-change-and-ledger-is-append-only", func(t *testing.T) {
		db := pgtest.Open(t)
		w1aPGInit(t, db)
		originalHash := w1aPGAddUser(t, db, "w1a-audit", store.ScopeGlobal)
		h := w1aPGHandler(db)
		current := w1aPGLogin(t, h, "w1a-audit", w1aPGOldPassword)
		other := w1aPGLogin(t, h, "w1a-audit", w1aPGOldPassword)
		w1aPGExec(t, db, `
			CREATE FUNCTION iam.w1a_force_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'synthetic audit insertion failure'; END; $$;
			CREATE TRIGGER w1a_force_audit_failure BEFORE INSERT ON iam.account_security_audit_events
			FOR EACH ROW EXECUTE FUNCTION iam.w1a_force_audit_failure()`)
		failed := w1aPGExpect(t, h, w1aPGChangeRequest(current, w1aPGOldPassword, w1aPGNewPassword), 503)
		if len(failed.Result().Cookies()) != 0 {
			t.Fatal("rolled-back change set authentication cookies")
		}
		w1aPGAssert(t, db, "audit failure changed credentials, sessions, limit bucket or ledger", `
			SELECT (SELECT password_hash=$1 FROM iam.users WHERE id='w1a-audit')
				AND (SELECT COUNT(*)=2 FROM iam.auth_tokens WHERE user_id='w1a-audit' AND revoked_at IS NULL AND expires_at>NOW())
				AND (SELECT attempts=1 FROM iam.account_security_rate_limits WHERE user_id='w1a-audit')
				AND NOT EXISTS (SELECT FROM iam.account_security_audit_events)`, originalHash)
		w1aPGExpect(t, h, w1aPGRequest("GET", w1aPGSessions, "", current), 200)
		w1aPGExpect(t, h, w1aPGRequest("GET", w1aPGSessions, "", other), 200)
		w1aPGExec(t, db, `DROP TRIGGER w1a_force_audit_failure ON iam.account_security_audit_events`)
		w1aPGCheckCookies(t, w1aPGExpect(t, h, w1aPGChangeRequest(current, w1aPGOldPassword, w1aPGNewPassword), 200))
		for _, forbidden := range []string{
			"UPDATE iam.account_security_audit_events SET occurred_at=occurred_at",
			"DELETE FROM iam.account_security_audit_events",
			"TRUNCATE iam.account_security_audit_events",
		} {
			if _, err := db.ExecContext(t.Context(), forbidden); err == nil {
				t.Fatalf("audit ledger allowed %s", forbidden)
			}
		}
		w1aPGExec(t, db, `DELETE FROM iam.users WHERE id='w1a-audit'`)
		w1aPGAssert(t, db, "deleting the user removed or tainted the security ledger", `
			SELECT COUNT(*)=1 FROM iam.account_security_audit_events
			WHERE action='password_changed' AND actor_user_id='w1a-audit'
			AND position($1 in to_jsonb(account_security_audit_events)::text)=0
			AND position($2 in to_jsonb(account_security_audit_events)::text)=0
			AND position($3 in to_jsonb(account_security_audit_events)::text)=0
			AND position($4 in to_jsonb(account_security_audit_events)::text)=0`,
			w1aPGOldPassword, w1aPGNewPassword, originalHash, hashDashboardAuthToken(current.Value))
	})

	t.Run("profile-only-owner-revocation-and-last-seen-throttle", func(t *testing.T) {
		db := pgtest.Open(t)
		db2 := pgtest.Peer(t, db)
		w1aPGInit(t, db)
		w1aPGAddUser(t, db, "w1a-profile", store.ScopeRestricted)
		w1aPGAddUser(t, db, "w1a-unrelated", store.ScopeGlobal)
		h1, h2 := w1aPGHandler(db), w1aPGHandler(db2)
		current := w1aPGLogin(t, h1, "w1a-profile", w1aPGOldPassword)
		other := w1aPGLogin(t, h2, "w1a-profile", w1aPGOldPassword)
		unrelated := w1aPGLogin(t, h2, "w1a-unrelated", w1aPGOldPassword)
		var id, otherID, unrelatedID string
		loadID := func(cookie *http.Cookie, id *string) {
			t.Helper()
			if err := db.QueryRowContext(t.Context(), `SELECT session_id FROM iam.auth_tokens WHERE token_hash=$1`,
				hashDashboardAuthToken(cookie.Value)).Scan(id); err != nil {
				t.Fatal(err)
			}
		}
		loadID(current, &id)
		loadID(other, &otherID)
		loadID(unrelated, &unrelatedID)
		w1aPGExpect(t, h1, w1aPGRequest("GET", dashboardDevicesPath, "", current), 403)
		w1aPGExpect(t, h1, w1aPGRequest("GET", recoveryPreviewPath+"?view=profile", "", current), 200)
		tokenHash := hashDashboardAuthToken(current.Value)
		w1aPGExec(t, db, `UPDATE iam.auth_tokens SET last_seen_at=NOW()-interval '6 minutes' WHERE token_hash=$1`, tokenHash)
		w := w1aPGExpect(t, h1, w1aPGRequest("GET", w1aPGSessions, "", current), 200)
		var sessions struct {
			CurrentID string `json:"current_session_id"`
			Items     []struct {
				ID      string `json:"session_id"`
				Current bool   `json:"current"`
			} `json:"sessions"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &sessions); err != nil {
			t.Fatal("invalid session list JSON")
		}
		if sessions.CurrentID != id || len(sessions.Items) != 2 ||
			sessions.Items[0].ID != id || !sessions.Items[0].Current ||
			sessions.Items[1].ID != otherID || sessions.Items[1].Current {
			t.Fatal("profile-only session list did not contain exactly the owner's correctly marked sessions")
		}
		for _, secret := range []string{current.Value, tokenHash, "token_hash", "password_hash", unrelatedID} {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatal("session list leaked another owner or a secret")
			}
		}
		var touched time.Time
		err := db.QueryRowContext(t.Context(), `SELECT last_seen_at FROM iam.auth_tokens WHERE token_hash=$1 AND last_seen_at>NOW()-interval '1 minute'`,
			tokenHash).Scan(&touched)
		if err != nil {
			t.Fatalf("old browser session touch did not refresh last_seen_at: %v", err)
		}
		w1aPGExpect(t, h2, w1aPGRequest("GET", w1aPGSessions, "", current), 200)
		w1aPGAssert(t, db2, "last seen update bypassed the five-minute throttle", `
			SELECT last_seen_at=$2 FROM iam.auth_tokens WHERE token_hash=$1`, tokenHash, touched)
		w1aPGExpect(t, h1, w1aPGRequest("DELETE", w1aPGSessions+"/"+id, "", current), 409)
		w1aPGExpect(t, h1, w1aPGRequest("DELETE", w1aPGSessions+"/"+unrelatedID, "", current), 404)
		w1aPGExpect(t, h1, w1aPGRequest("DELETE", w1aPGSessions+"/"+otherID, "", current), 204)
		w1aPGExpect(t, h2, w1aPGRequest("DELETE", w1aPGSessions+"/"+otherID, "", current), 404)
		w1aPGExpect(t, h2, w1aPGRequest("GET", w1aPGSessions, "", other), 401)
		w1aPGExpect(t, h2, w1aPGRequest("GET", w1aPGSessions, "", unrelated), 200)
		w1aPGAssert(t, db, "only the successful remote revocation should be audited", `
			SELECT COUNT(*)=1 FROM iam.account_security_audit_events
			WHERE action='session_revoked' AND actor_user_id='w1a-profile' AND target_session_id=$1::uuid`, otherID)
	})

	t.Run("shared-limiter-across-gateways-and-sessions", func(t *testing.T) {
		db := pgtest.Open(t)
		db2 := pgtest.Peer(t, db)
		w1aPGInit(t, db)
		w1aPGAddUser(t, db, "w1a-limited", store.ScopeGlobal)
		w1aPGAddUser(t, db, "w1a-unlimited", store.ScopeGlobal)
		handlers := []http.Handler{w1aPGHandler(db), w1aPGHandler(db2)}
		cookies := []*http.Cookie{w1aPGLogin(t, handlers[0], "w1a-limited", w1aPGOldPassword), w1aPGLogin(t, handlers[1], "w1a-limited", w1aPGOldPassword)}
		for i := range 5 {
			r := w1aPGExpect(t, handlers[i%2], w1aPGChangeRequest(cookies[i%2], "synthetic-wrong-w1a", w1aPGNewPassword), 422)
			if len(r.Result().Cookies()) != 0 {
				t.Fatal("rejected password attempt sent authentication cookies")
			}
		}
		r := w1aPGExpect(t, handlers[1], w1aPGChangeRequest(cookies[1], w1aPGOldPassword, w1aPGNewPassword), 429)
		retry, err := strconv.Atoi(r.Header().Get("Retry-After"))
		if err != nil || retry < 1 || retry > 15*60 {
			t.Fatal("rate limit did not return a bounded delta Retry-After")
		}
		w1aPGAssert(t, db, "expected one shared bucket with five audited attempts", `
			SELECT (SELECT attempts=5 FROM iam.account_security_rate_limits WHERE user_id='w1a-limited')
				AND (SELECT COUNT(*)=5 FROM iam.account_security_audit_events WHERE actor_user_id='w1a-limited' AND action='password_rejected')`)
		independent := w1aPGLogin(t, handlers[1], "w1a-unlimited", w1aPGOldPassword)
		w1aPGCheckCookies(t, w1aPGExpect(t, handlers[0], w1aPGChangeRequest(independent, w1aPGOldPassword, w1aPGNewPassword), 200))
	})
}

var w1aPGIdentifier = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// Never open arbitrary DSNs for this suite. Even an explicitly configured
// fixture must be a non-privileged, dedicated empty DB on a private Unix socket
// of a temporary PG18 instance that is not listening on TCP.
func w1aPGFixture(t *testing.T) (*sql.DB, string) {
	t.Helper()
	raw := os.Getenv("DEVICEOPS_W1A_ACCOUNT_SECURITY_TEST_DSN")
	if raw == "" {
		t.Skip("set DEVICEOPS_W1A_ACCOUNT_SECURITY_TEST_DSN to a dedicated empty isolated PostgreSQL 18 fixture")
	}
	settings := make(map[string]string)
	for _, part := range strings.Fields(raw) {
		key, value, ok := strings.Cut(part, "=")
		if !ok || value == "" || settings[key] != "" {
			t.Fatal("invalid isolated W1a fixture connection parameter")
		}
		switch key {
		case "host", "port", "dbname", "user", "sslmode":
			settings[key] = value
		default:
			t.Fatal("unexpected isolated W1a fixture connection parameter")
		}
	}
	port, err := strconv.ParseUint(settings["port"], 10, 16)
	user := settings["user"]
	if settings["dbname"] != w1aPGDBName || err != nil || port == 0 ||
		!w1aPGIdentifier.MatchString(user) || settings["sslmode"] != "disable" {
		t.Fatal("require dedicated W1a fixture DB, explicit unprivileged user and port, and sslmode=disable")
	}
	socket := settings["host"]
	if !filepath.IsAbs(socket) || strings.ContainsAny(socket, ",\\'\"") {
		t.Fatal("W1a fixture requires a single absolute Unix socket directory")
	}
	fi, err := os.Lstat(socket)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatal("W1a fixture socket directory must have mode 0700")
	}
	socket, err = filepath.EvalSymlinks(socket)
	if err != nil || !w1aPGTempChild(socket) || strings.ContainsAny(socket, ",\\'\" \t\n\r") {
		t.Fatal("W1a fixture socket directory must resolve inside a temporary directory")
	}
	dsn := fmt.Sprintf("host=%s port=%d dbname=%s user=%s sslmode=disable connect_timeout=3 lock_timeout=5000 statement_timeout=15000",
		socket, port, w1aPGDBName, user)
	db := w1aPGOpen(t, dsn, "public")
	w1aPGAssert(t, db, "require an empty isolated PG18 database and an unprivileged fixture role", `
		SELECT current_database()=$1 AND current_user=$2
			AND inet_client_addr() IS NULL AND inet_server_addr() IS NULL
			AND current_setting('listen_addresses') = ''
			AND current_setting('server_version_num')::int / 10000 = 18
			AND EXISTS (SELECT FROM pg_roles WHERE rolname=current_user
				AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
			AND NOT EXISTS (SELECT FROM pg_namespace
				WHERE nspname NOT IN ('public', 'information_schema') AND nspname !~ '^pg_')
			AND NOT EXISTS (SELECT FROM pg_class WHERE relnamespace='public'::regnamespace)
			AND NOT EXISTS (SELECT FROM pg_proc WHERE pronamespace='public'::regnamespace)
			AND NOT EXISTS (SELECT FROM pg_type WHERE typnamespace='public'::regnamespace)`, w1aPGDBName, user)
	return db, dsn
}

func w1aPGTempChild(path string) bool {
	for _, root := range []string{"/tmp", "/private/tmp", os.TempDir()} {
		resolved, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(resolved, path)
		if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

func w1aPGOpen(t *testing.T, dsn, schema string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", dsn+" search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(8)
	w1aPGAssert(t, db, "invalid W1a fixture search path", `SELECT current_schema()=$1`, schema)
	return db
}

func w1aPGNamespace(t *testing.T, root *sql.DB, dsn, schema string) *sql.DB {
	t.Helper()
	name := pq.QuoteIdentifier(schema)
	w1aPGExec(t, root, "CREATE SCHEMA "+name)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if _, err := root.ExecContext(ctx, "DROP SCHEMA "+name+" CASCADE"); err != nil {
			t.Errorf("clean owned W1a fixture schema %s: %v", name, err)
		}
	})
	return w1aPGOpen(t, dsn, schema)
}

func w1aPGInit(t *testing.T, db *sql.DB) {
	t.Helper()
	if err := store.InitSchema(db); err != nil {
		t.Fatalf("initialize isolated W1a schema: %v", err)
	}
}

// w1aPGLegacyInit is used only by the isolated historical replay suites.
func w1aPGLegacyInit(t *testing.T, db *sql.DB) {
	t.Helper()
	var ddl strings.Builder
	for _, name := range []string{
		"core.sql", "jarvis_schema.sql", "account_security_schema.sql",
		"terminal_policy_schema.sql", "terminal_file_pull_schema.sql", "setup_schema.sql",
		"terminal_config_schema.sql", "jarvis_agent_schema.sql", "rbac_schema.sql",
		"mole_schema.sql", "terminal_ota_schema.sql", "terminal_ota_fixture_schema.sql",
	} {
		raw, err := os.ReadFile(filepath.Join("..", "store", "testdata", "pre_batch0", name))
		if err != nil {
			t.Fatal(err)
		}
		ddl.Write(raw)
	}
	w1aPGExec(t, db, ddl.String())
}

func w1aPGFingerprint(t *testing.T, db *sql.DB) string {
	t.Helper()
	return w1aPGFingerprintIn(t, db, "iam")
}

func w1aPGFingerprintIn(t *testing.T, db *sql.DB, schema string) string {
	t.Helper()
	var fingerprint string
	err := db.QueryRowContext(t.Context(), `
		SELECT jsonb_agg(to_jsonb(x) ORDER BY item, detail)::text FROM (
			SELECT 'column:'||table_name||':'||column_name AS item,
			       data_type||':'||is_nullable||':'||COALESCE(column_default,'') AS detail
			FROM information_schema.columns
			WHERE table_schema=$1
				AND table_name IN ('auth_tokens','account_security_rate_limits','account_security_audit_events')
			UNION ALL
			SELECT 'constraint:'||conname, pg_get_constraintdef(oid)
			FROM pg_constraint WHERE connamespace=to_regnamespace($1)
				AND conrelid IN (to_regclass(format('%I.auth_tokens',$1)), to_regclass(format('%I.account_security_rate_limits',$1)), to_regclass(format('%I.account_security_audit_events',$1)))
			UNION ALL
			SELECT 'index:'||indexname, indexdef FROM pg_indexes WHERE schemaname=$1
				AND tablename IN ('auth_tokens','account_security_rate_limits','account_security_audit_events')
			UNION ALL
			SELECT 'trigger:'||tgname, pg_get_triggerdef(oid) FROM pg_trigger
			WHERE tgrelid=to_regclass(format('%I.account_security_audit_events',$1)) AND NOT tgisinternal
		) x`, schema).Scan(&fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	return fingerprint
}

func w1aPGExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func w1aPGAssert(t *testing.T, db *sql.DB, message, query string, args ...any) {
	t.Helper()
	var ok bool
	if err := db.QueryRowContext(t.Context(), query, args...).Scan(&ok); err != nil || !ok {
		t.Fatalf("%s: got %v, %v", message, ok, err)
	}
}

func w1aPGCheckViolation(t *testing.T, db *sql.DB, name, query string, args ...any) {
	t.Helper()
	_, err := db.ExecContext(t.Context(), query, args...)
	var pgErr *pq.Error
	if !errors.As(err, &pgErr) || string(pgErr.Code) != "23514" || (name != "" && pgErr.Constraint != name) {
		t.Fatalf("expected check violation %q, got %v", name, err)
	}
}

func w1aPGAddUser(t *testing.T, db *sql.DB, user, scope string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(w1aPGOldPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.NewPGStore(db).CreateUser(store.User{
		ID: user, Username: user, Role: "viewer", ScopeMode: scope, PasswordHash: string(h),
	}); err != nil {
		t.Fatal(err)
	}
	return string(h)
}

func w1aPGHandler(db *sql.DB) http.Handler {
	st := store.NewPGStore(db)
	srv := NewServer(st, nil, w1aPGOrigin)
	srv.EnableUnifiedDashboard()
	return srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), st))
}

func w1aPGRequest(method, path, body string, c *http.Cookie) *http.Request {
	r := httptest.NewRequest(method, w1aPGOrigin+path, strings.NewReader(body))
	r.Header.Set("Origin", w1aPGOrigin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	// Use documentation-only address space, never the machine's real address.
	r.RemoteAddr = "192.0.2.97:40000"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if c != nil {
		r.AddCookie(c)
	}
	return r
}

func w1aPGChangeRequest(cookie *http.Cookie, oldPassword, newPassword string) *http.Request {
	body := fmt.Sprintf(`{"current_password":%q,"new_password":%q,"confirm_password":%q}`, oldPassword, newPassword, newPassword)
	return w1aPGRequest(http.MethodPost, w1aPGPassword, body, cookie)
}

func w1aPGLoginRequest(user, password string) *http.Request {
	form := url.Values{"username": {user}, "password": {password}, "redirect": {recoveryPreviewPath + "?view=profile"}}
	r := w1aPGRequest(http.MethodPost, "/login", form.Encode(), nil)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func w1aPGLogin(t *testing.T, h http.Handler, user, password string) *http.Cookie {
	t.Helper()
	w := w1aPGExpect(t, h, w1aPGLoginRequest(user, password), http.StatusFound)
	return w1aPGCheckCookies(t, w)
}

func w1aPGCheckCookies(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	found := make(map[string]*http.Cookie)
	for _, c := range w.Result().Cookies() {
		if c.Name != dashboardAuthCookieName {
			continue
		}
		if found[c.Path] != nil {
			t.Fatal("duplicate path in a dashboard cookie issuance")
		}
		if c.Value == "" || !c.HttpOnly || !c.Secure || c.SameSite != dashboardAuthCookieSameSite || c.MaxAge <= 0 {
			t.Fatal("new dashboard cookie is missing security attributes or lifetime")
		}
		found[c.Path] = c
	}
	op, dash := found[dashboardOpsCookiePath], found["/dashboard"]
	if len(found) != 2 || op == nil || dash == nil || op.Value != dash.Value {
		t.Fatal("expected a new equal Dashboard credential on exactly two paths")
	}
	return op
}

func w1aPGServe(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func w1aPGResponse(t *testing.T, w *httptest.ResponseRecorder, status int) *httptest.ResponseRecorder {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status %d, want %d", w.Code, status)
	}
	return w
}

func w1aPGExpect(t *testing.T, h http.Handler, r *http.Request, status int) *httptest.ResponseRecorder {
	t.Helper()
	w := w1aPGServe(h, r)
	if w.Code != status || (strings.HasPrefix(r.URL.Path, w1aPGSessions) || r.URL.Path == w1aPGPassword) && w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s %s: status %d, want %d, cache control %q", r.Method, r.URL.Path, w.Code, status, w.Header().Get("Cache-Control"))
	}
	return w
}

type w1aPGRequestGroup struct{ requests sync.WaitGroup }

type w1aPGCompareGate struct {
	w1aPGRequestGroup
	arrivals chan chan struct{}
	closeAll chan struct{}
}

func w1aPGGate(t *testing.T, capture func(int32) bool) *w1aPGCompareGate {
	t.Helper()
	g := &w1aPGCompareGate{arrivals: make(chan chan struct{}, 2), closeAll: make(chan struct{})}
	var calls atomic.Int32
	original := bcryptCompare
	bcryptCompare = func(hash, password []byte) error {
		park := capture(calls.Add(1))
		result := original(hash, password)
		if !park {
			return result
		}
		// Withhold a real bcrypt result. The caller must not be holding
		// an authorization lock anywhere in this operation.
		resume := make(chan struct{})
		g.arrivals <- resume
		select {
		case <-resume:
		case <-g.closeAll:
		}
		return result
	}
	t.Cleanup(func() {
		close(g.closeAll)
		g.requests.Wait()
		bcryptCompare = original
	})
	return g
}

func (g *w1aPGRequestGroup) send(h http.Handler, r *http.Request) <-chan *httptest.ResponseRecorder {
	result := make(chan *httptest.ResponseRecorder, 1)
	g.requests.Add(1)
	go func() {
		defer g.requests.Done()
		result <- w1aPGServe(h, r)
	}()
	return result
}

func (g *w1aPGCompareGate) arrived(t *testing.T) func() {
	t.Helper()
	select {
	case resume := <-g.arrivals:
		return func() { close(resume) }
	case <-time.After(4 * time.Second):
		t.Fatal("authentication request did not enter the expected bcrypt comparison")
		return nil
	}
}

func w1aPGAwait(t *testing.T, result <-chan *httptest.ResponseRecorder, message string) *httptest.ResponseRecorder {
	t.Helper()
	select {
	case w := <-result:
		return w
	case <-time.After(4 * time.Second):
		t.Fatal(message)
		return nil
	}
}

type w1aPGSlowBody struct {
	io.ReadCloser
	entered, resume        chan struct{}
	enterOnce, releaseOnce sync.Once
}

func (b *w1aPGSlowBody) Read(p []byte) (int, error) {
	b.enterOnce.Do(func() { close(b.entered) })
	<-b.resume
	return b.ReadCloser.Read(p)
}

func (b *w1aPGSlowBody) release() { b.releaseOnce.Do(func() { close(b.resume) }) }

func w1aPGScopeAvailable(t *testing.T, db *sql.DB, when string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	err := store.NewPGStore(db).WithScopeAuthority(ctx, true, func() {})
	if err != nil {
		t.Fatalf("exclusive scope unavailable while %s was parked: %v", when, err)
	}
}
