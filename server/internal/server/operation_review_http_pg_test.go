//go:build integration

package server

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

type operationHTMLFixture struct {
	db                      *sql.DB
	pg                      *store.PGStore
	handlers                []http.Handler
	token, device, password string
}

func newOperationHTMLFixture(t *testing.T) operationHTMLFixture {
	t.Helper()
	db := pgtest.Open(t)
	app, _ := jarvisBuddyTestPools(t, db)
	pg := store.NewPGStore(app)
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEVICEOPS_OPERATION_PREVIEW_KEY", hex.EncodeToString(key[:]))
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	password := "Synthetic-Step5B-Browser"
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", password)
	if err := store.SeedData(db); err != nil {
		t.Fatal(err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"5b-maker", "5b-checker", "5b-hidden"} {
		if err := pg.CreateUser(store.User{ID: name, Username: name, PasswordHash: string(hash), Role: "viewer"}); err != nil {
			t.Fatal(err)
		}
	}
	grant := func(user string, actions ...string) {
		role := uuid.NewString()
		w1aPGExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES ($1,$1::uuid::text)`, role)
		for _, act := range actions {
			w1aPGExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,$2)`, role, act)
		}
		w1aPGExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector) VALUES ($1,$2,'global')`, user, role)
	}
	grant("5b-maker", "device.read", "device.reboot", "operation.reboot.draft.create")
	grant("5b-maker", "operation.reboot.review.decide")
	grant("5b-checker", "device.read", "operation.reboot.review.decide")
	device := "5b-browser-device"
	token := uuid.NewString()
	w1aPGExec(t, db, `INSERT INTO fleet.enrollment_installer_keys(id,secret_hash) VALUES('5b-browser-key','synthetic')`)
	w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,platform,address,status,last_heartbeat,firmware,config,installed_at,stats,capabilities,capabilities_received_at)
 VALUES($1,$1,'windows','windows','','online',clock_timestamp(),'fixture','{}',clock_timestamp(),'{}','{"supportedFeatures":["capability_manifest_v1","command_reboot"]}',clock_timestamp())`, device)
	w1aPGExec(t, db, `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,approved_at,device_token)
 VALUES($1,$1,'5b-browser-key','active','5btest',clock_timestamp(),$2)`, device, token)
	f := operationHTMLFixture{db: db, pg: pg, device: device, token: token, password: password}
	for range 2 {
		s := NewServer(pg, NewConnectionManager(), w1aPGOrigin)
		s.EnableUnifiedDashboard()
		s.StartRBACAuthorityEvents(t.Context())
		f.handlers = append(f.handlers, s.WithRecoveryNavigation(AuthMiddleware(SetupRouter(s), pg)))
	}
	return f
}

func TestOperationReviewEntryMatrixPG(t *testing.T) {
	f := newOperationHTMLFixture(t)
	a, b := f.handlers[0], f.handlers[1]
	maker := w1aPGLogin(t, a, "5b-maker", f.password)
	checker := w1aPGLogin(t, a, "5b-checker", f.password)
	hidden := w1aPGLogin(t, a, "5b-hidden", f.password)
	admin := w1aPGLogin(t, a, "admin", f.password)
	t.Run("same-origin-only", func(t *testing.T) {
		body := fmt.Sprintf(`{"kind":"reboot","verb":"reboot.device","device_ids":[%q],"input":{}}`, f.device)
		for _, tc := range []struct {
			name   string
			alter  func(*http.Request)
			status int
		}{
			{"without cookie", func(r *http.Request) { r.Header.Del("Cookie") }, 401},
			{"authorization mixed", func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic") }, 401},
			{"share mixed", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: dashboardCookieName, Value: "fixture"}) }, 401},
			{"device mixed", func(r *http.Request) { r.Header.Set("X-Device-Token", "synthetic") }, 401},
			{"different site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, 403},
			{"two fetch values", func(r *http.Request) { r.Header.Add("Sec-Fetch-Site", "same-origin") }, 403},
			{"two origins", func(r *http.Request) { r.Header.Add("Origin", w1aPGOrigin) }, 403},
			{"missing origin", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := w1aPGRequest(http.MethodPost, operationRequestPath+"/preview", body, maker)
				tc.alter(r)
				out := w1aPGExpect(t, a, r, tc.status)
				if out.Header().Get("Cache-Control") != "no-store" {
					t.Fatal("response must not be cacheable")
				}
			})
		}
		// Reboot drafted by an Agent must use controlled_reboot and its
		// narrower Draft/Recovery carrier, never the native command path.
		invalidAgentReboot := fmt.Sprintf(`{"kind":"reboot","verb":"reboot.device","source":"agent_draft",
			"thread_id":%q,"source_ordinal":1,"device_ids":[%q],"input":{"force":true}}`, uuid.NewString(), f.device)
		w1aPGExpect(t, a, w1aPGRequest(http.MethodPost, operationRequestPath+"/preview", invalidAgentReboot, maker), 400)
		for _, body := range []string{`{"kind":"reboot","kind":"reboot"}`, `{"VERB":"reboot.device"}`, `{"token":"synthetic"}`,
			`{"kind":"reboot","verb":"reboot.device","device_ids":["fixture"],"input":{"force":true,"force":false}}`} {
			w1aPGExpect(t, a, w1aPGRequest(http.MethodPost, operationRequestPath+"/preview", body, maker), 400)
		}
	})
	t.Run("old-bearer-zero-effects", func(t *testing.T) {
		for _, p := range []string{"/api/v1/releases", "/api/v1/releases/task/start", "/api/v1/releases/task/resume",
			"/api/v1/releases/task/batches/batch/push", "/api/v1/releases/task/batches/batch/devices/device/attend-install"} {
			r := w1aPGRequest(http.MethodPost, p, "{}", nil)
			r.Header.Set("Authorization", "Bearer synthetic")
			w1aPGExpect(t, a, r, 403)
		}
		r := w1aPGRequest(http.MethodPost, "/api/v1/ops/devices/"+f.device+"/reboot", "{}", maker)
		r.Header.Set("Authorization", "Bearer synthetic")
		w1aPGExpect(t, a, r, 401)
		w1aPGAssert(t, f.db, "old forward endpoints create no effects", `SELECT NOT EXISTS (SELECT 1 FROM ops.operation_requests)
   AND NOT EXISTS(SELECT 1 FROM ops.operation_permits) AND NOT EXISTS(SELECT 1 FROM ops.commands)`)
	})
	patchPolicy := func(t *testing.T, mode string) {
		t.Helper()
		out := w1aPGExpect(t, a, w1aPGRequest(http.MethodGet, operationPolicyPath, "", admin), 200)
		var p map[string]json.RawMessage
		jarvisTestRead(t, out, &p)
		var defaults []map[string]any
		if err := json.Unmarshal(p["defaults"], &defaults); err != nil {
			t.Fatal(err)
		}
		for _, d := range defaults {
			if d["kind"] == "reboot" {
				d["mode"] = mode
			}
		}
		raw, _ := json.Marshal(defaults)
		r := w1aPGRequest(http.MethodPut, operationPolicyPath, fmt.Sprintf(`{"expected_policy_version":%s,"expected_authz_version":%s,
    "reason":"synthetic policy","defaults":%s,"rules":[],"protection_sets":[]}`, p["policy_version"], p["authz_version"], raw), admin)
		r.Header.Set("Idempotency-Key", uuid.NewString())
		w1aPGExpect(t, a, r, 200)
	}
	for _, mode := range []string{"dual_review", "self_confirm", "direct"} {
		t.Run(mode, func(t *testing.T) {
			patchPolicy(t, mode)
			body := fmt.Sprintf(`{"kind":"reboot","verb":"reboot.device","device_ids":[%q],"input":{}}`, f.device)
			out := w1aPGExpect(t, a, w1aPGRequest(http.MethodPost, operationRequestPath+"/preview", body, maker), 200)
			var p map[string]any
			var preview struct {
				Proof  string `json:"preview_proof"`
				SHA    string `json:"preview_sha256"`
				Policy string `json:"policy_version"`
				Authz  string `json:"authz_version"`
			}
			jarvisTestRead(t, out, &preview)
			submit := fmt.Sprintf(`%s,"preview_proof":%q,"preview_sha256":%q,"expected_policy_version":%q,"expected_authz_version":%q}`,
				body[:len(body)-1], preview.Proof, preview.SHA, preview.Policy, preview.Authz)
			op := w1aPGRequest(http.MethodPost, operationRequestPath, submit, maker)
			op.Header.Set("Idempotency-Key", uuid.NewString())
			// A proof issued by one process is verified on another server instance.
			w := w1aPGExpect(t, b, op, 202)
			jarvisTestRead(t, w, &p)
			detail := operationRequestPath + "/" + p["request_id"].(string)
			w1aPGExpect(t, b, w1aPGRequest(http.MethodGet, detail, "", hidden), 404)
			w1aPGExpect(t, b, w1aPGRequest(http.MethodGet, detail+"/targets", "", maker), 200)
			if mode == "dual_review" {
				decision := func(owner *http.Cookie, revision string) *http.Request {
					r := w1aPGRequest(http.MethodPost, detail+"/decision", fmt.Sprintf(`{"expected_revision":%q,"snapshot_sha256":%q,
      "decision":"approve","reason":"synthetic acknowledgement"}`, revision, p["snapshot_sha256"]), owner)
					r.Header.Set("Idempotency-Key", uuid.NewString())
					return r
				}
				denied := w1aPGExpect(t, b, decision(maker, "9999"), 403)
				if !containsOperationError(denied.Body.Bytes(), "OPERATION_SELF_APPROVAL_FORBIDDEN") {
					t.Fatal(denied.Body.String())
				}
				if p["state"] != "awaiting_review" {
					t.Fatal(p)
				}
				w1aPGExpect(t, b, decision(checker, p["revision"].(string)), 202)
			} else if mode == "self_confirm" {
				if p["state"] != "awaiting_confirmation" {
					t.Fatal(p)
				}
				r := w1aPGRequest(http.MethodPost, detail+"/confirm", fmt.Sprintf(`{"expected_revision":%q,"snapshot_sha256":%q,"reason":"synthetic same-user confirmation"}`,
					p["revision"], p["snapshot_sha256"]), maker)
				r.Header.Set("Idempotency-Key", uuid.NewString())
				w1aPGExpect(t, b, r, 202)
			} else if p["state"] != "queued" {
				t.Fatal(p)
			}
			w1aPGAssert(t, f.db, "one request / one command / one effect", `SELECT
     (SELECT count(*) FROM ops.operation_domain_bindings WHERE request_id=$1 AND command_id IS NOT NULL)=1 AND
     (SELECT count(*) FROM ops.operation_permits WHERE request_id=$1)=1`, p["request_id"])
			// Synthetic settlement fixture: domain command is no longer in flight for
			// the next policy mode. The claim carriers are exercised separately.
			w1aPGExec(t, f.db, `UPDATE ops.commands SET status='failed' WHERE command_id=(
     SELECT command_id FROM ops.operation_domain_bindings WHERE request_id=$1 AND command_id IS NOT NULL)`, p["request_id"])
		})
	}
}

func containsOperationError(raw []byte, code string) bool {
	var p struct {
		Code  string `json:"code"`
		Error any    `json:"error"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return false
	}
	if p.Code == code {
		return true
	}
	if s, ok := p.Error.(string); ok {
		return s == code
	}
	if m, ok := p.Error.(map[string]any); ok {
		return m["code"] == code
	}
	return false
}
