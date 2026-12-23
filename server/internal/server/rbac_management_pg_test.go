//go:build integration

package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestRBACManagementHTTPPG(t *testing.T) {
	db := pgtest.Open(t)
	pg := store.NewPGStore(db)
	const fixturePasswordHash = "synthetic-password-hash-only-for-the-isolated-fixture"
	const adminID = "user-admin"
	const viewerID = "fixture-w3b-http-viewer"
	const restrictedID = "fixture-w3b-http-restricted"
	const emptyID = "fixture-w3b-http-empty"
	const legacyMemberID = "user-旧 名/%\\~ "
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "synthetic-step4a-admin-http")
	if err := store.SeedData(db); err != nil {
		t.Fatal(err)
	}
	for _, u := range []store.User{
		{ID: viewerID, Role: "viewer", ScopeMode: store.ScopeGlobal},
		{ID: restrictedID, Role: "admin", ScopeMode: store.ScopeRestricted},
		{ID: legacyMemberID, Role: "viewer", ScopeMode: store.ScopeGlobal},
		{ID: emptyID, Role: "viewer", ScopeMode: store.ScopeRestricted},
	} {
		u.Username, u.PasswordHash = u.ID, fixturePasswordHash
		if err := pg.CreateUser(u); err != nil {
			t.Fatalf("create isolated actor: %v", err)
		}
	}
	w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
		VALUES ('w3b-rbac-fixture-device','W3b HTTP fixture','synthetic','','online',now(),'fixture','{}',now(),'{}')`)
	w1aPGExec(t, db, `WITH role AS (INSERT INTO iam.rbac_roles(name) VALUES ('fixture Mole reader') RETURNING id),
		grants AS (INSERT INTO iam.rbac_role_actions(role_id,action) SELECT id,'mole.read' FROM role)
		INSERT INTO iam.rbac_bindings(user_id,role_id,selector) SELECT $1,id,'global' FROM role`, viewerID)
	login := func(actor, label, kind string) *http.Cookie {
		t.Helper()
		sum := sha256.Sum256([]byte("synthetic W3b HTTP fixture " + label))
		raw := hex.EncodeToString(sum[:])
		var currentPasswordHash string
		if err := db.QueryRowContext(t.Context(), "SELECT password_hash FROM iam.users WHERE id=$1", actor).Scan(&currentPasswordHash); err != nil {
			t.Fatal(err)
		}
		if err := pg.CreateHumanLoginToken(t.Context(), store.AuthToken{
			UserID: actor, TokenHash: hashDashboardAuthToken(raw), SessionKind: kind, ExpiresAt: time.Now().Add(time.Hour),
		}, currentPasswordHash); err != nil {
			t.Fatalf("issue synthetic session: %v", err)
		}
		return &http.Cookie{Name: dashboardAuthCookieName, Value: raw}
	}
	admin := login(adminID, "ordinary admin", store.AuthSessionBrowser)
	admin2 := login(adminID, "other ordinary admin", store.AuthSessionBrowser)
	viewer := login(viewerID, "ordinary viewer", store.AuthSessionBrowser)
	restricted := login(restrictedID, "ordinary restricted", store.AuthSessionBrowser)
	cli := login(adminID, "CLI admin", store.AuthSessionCLI)
	empty := login(emptyID, "zero roles", store.AuthSessionBrowser)
	newHandler := func(enabled, mole bool) http.Handler {
		srv := NewServer(pg, nil, w1aPGOrigin)
		srv.EnableUnifiedDashboard()
		if enabled {
			srv.EnableRBACManagement()
		}
		if mole {
			srv.EnableMoleManagement(store.MolePolicy{ProcessEnabled: true})
		}
		return srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	}
	h := newHandler(true, false)
	disabled := newHandler(false, false)
	const prefix = "/api/v1/ops/rbac"
	request := func(method, target, body, key string, cookie *http.Cookie) *http.Request {
		r := w1aPGRequest(method, target, body, cookie)
		if key != "" {
			r.Header.Add("Idempotency-Key", key)
		}
		return r
	}
	expect := func(handler http.Handler, r *http.Request, status int) *httptest.ResponseRecorder {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		w := w1aPGServe(handler, r.WithContext(ctx))
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: status=%d body=%s cache=%q, want %d and no-store", r.Method, r.URL.Path, w.Code,
				strings.TrimSpace(w.Body.String()), w.Header().Get("Cache-Control"), status)
		}
		return w
	}
	whoami := expect(h, request("GET", dashboardWhoamiPath, "", "", admin), 200)
	var projected struct {
		UserID       string                 `json:"user_id"`
		Role         string                 `json:"role"`
		ScopeMode    string                 `json:"scope_mode"`
		LabelGrants  []store.UserLabelGrant `json:"label_grants"`
		AuthzVersion string                 `json:"authz_version"`
		Capabilities []string               `json:"capabilities"`
		Digest       string                 `json:"capabilities_sha256"`
		Management   *bool                  `json:"rbac_management_enabled"`
	}
	if err := json.Unmarshal(whoami.Body.Bytes(), &projected); err != nil {
		t.Fatal(err)
	}
	version, versionErr := strconv.ParseInt(projected.AuthzVersion, 10, 64)
	_, digestErr := hex.DecodeString(projected.Digest)
	if projected.UserID != adminID || projected.Role != "admin" || projected.ScopeMode != store.ScopeGlobal || projected.LabelGrants == nil ||
		versionErr != nil || version < 1 || digestErr != nil || len(projected.Digest) != sha256.Size*2 ||
		projected.Management == nil || !*projected.Management || !slices.IsSorted(projected.Capabilities) ||
		!slices.Contains(projected.Capabilities, "role.manage") || !slices.Contains(projected.Capabilities, "rbac.audit.read") ||
		slices.Contains(projected.Capabilities, "mole.read") {
		t.Fatalf("whoami lost legacy or effective authority fields: %+v", projected)
	}
	disabledWhoami := expect(disabled, request("GET", dashboardWhoamiPath, "", "", admin), 200)
	if !strings.Contains(disabledWhoami.Body.String(), `"authz_version":`) ||
		!strings.Contains(disabledWhoami.Body.String(), `"rbac_management_enabled":false`) {
		t.Fatal("effective authority must be available independently of the management feature flag")
	}
	zeroWhoami := expect(disabled, request("GET", dashboardWhoamiPath, "", "", empty), 200)
	var self struct {
		Capabilities []string `json:"capabilities"`
	}
	if err := json.Unmarshal(zeroWhoami.Body.Bytes(), &self); err != nil ||
		!slices.Equal(self.Capabilities, []string{"account.password.change", "account.session.read", "account.session.revoke"}) {
		t.Fatalf("zero-role account did not receive only self-service actions: %s", zeroWhoami.Body)
	}
	expect(h, request("GET", accountSessionsPath, "", "", empty), 200)
	expect(h, request("GET", prefix+"/roles", "", "", empty), 403)

	t.Run("Mole rollout keeps legacy member catalog and does not enable RBAC management", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			management bool
			actor      *http.Cookie
			mole       []string
		}{
			{"Mole-only admin", false, admin, []string{"mole.process.manage", "mole.process.read", "mole.read"}},
			{"Mole-only viewer", false, viewer, []string{"mole.read"}},
			{"both enabled", true, admin, []string{"mole.process.manage", "mole.process.read", "mole.read"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				handler := newHandler(tc.management, true)
				w := expect(handler, request("GET", dashboardWhoamiPath, "", "", tc.actor), 200)
				var view struct {
					Management   *bool    `json:"rbac_management_enabled"`
					AuthzVersion string   `json:"authz_version"`
					Digest       string   `json:"capabilities_sha256"`
					Capabilities []string `json:"capabilities"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
					t.Fatal(err)
				}
				var moleActions []string
				for _, action := range view.Capabilities {
					if strings.HasPrefix(action, "mole.") {
						moleActions = append(moleActions, action)
					}
				}
				if view.Management == nil || *view.Management != tc.management ||
					view.AuthzVersion != projected.AuthzVersion || len(view.Digest) != 64 ||
					view.Digest == projected.Digest || !slices.IsSorted(view.Capabilities) ||
					!slices.Equal(moleActions, tc.mole) ||
					tc.management && !slices.Contains(view.Capabilities, "role.manage") {
					t.Fatalf("incorrect rollout projection: %s", w.Body)
				}
				if tc.actor == admin && !tc.management {
					expect(handler, request("GET", "/api/v1/ops/catalog/users", "", "", admin), 200)
					expect(handler, request("GET", prefix+"/org-units", "", "", admin), 404)
				}
			})
		}
	})

	snapshot := func() string {
		t.Helper()
		var value string
		if err := db.QueryRowContext(t.Context(), `SELECT concat_ws(',',authz_version,
			(SELECT count(*) FROM iam.org_units),(SELECT count(*) FROM iam.org_unit_members),(SELECT count(*) FROM iam.rbac_roles),
			(SELECT coalesce(sum(revision),0) FROM iam.rbac_roles),(SELECT count(*) FROM iam.rbac_role_actions),
			(SELECT count(*) FROM iam.rbac_bindings),(SELECT count(*) FROM iam.rbac_org_defaults),(SELECT count(*) FROM iam.rbac_audit),
			(SELECT count(*) FROM iam.rbac_idempotency),(SELECT count(*) FROM ops.commands)) FROM iam.rbac_authority WHERE id=1`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	roleBody := fmt.Sprintf(`{"name":"Fixture %% Role","actions":["device.monitor.read","device.read"],"expected_authz_version":%q}`, projected.AuthzVersion)
	versionField := fmt.Sprintf(`"expected_authz_version":%q`, projected.AuthzVersion)
	orgBody := fmt.Sprintf(`{"name":"Fixture Team","parent_id":"",%s}`, versionField)
	before := snapshot()
	t.Run("protected_superadmin_status_conflict", func(t *testing.T) {
		var revision int64
		if err := db.QueryRowContext(t.Context(), `SELECT rbac_revision FROM iam.users WHERE id=$1`, adminID).Scan(&revision); err != nil {
			t.Fatal(err)
		}
		body := fmt.Sprintf(`{"disabled":true,"expected_revision":%q,%s}`, strconv.FormatInt(revision, 10), versionField)
		w := w1aPGExpect(t, h, request(http.MethodPatch, prefix+"/members/"+adminID+"/status", body, uuid.NewString(), admin), http.StatusConflict)
		var response struct {
			Code    string `json:"error"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if response.Code != "RBAC_LAST_ADMIN" || response.Message != "系统必须保留唯一受保护的全局超级管理员" {
			t.Fatalf("unexpected protected superadmin denial: %s", w.Body)
		}
		w1aPGAssert(t, db, "protected superadmin status write changed the user or authority version", `SELECT
			rbac_disabled_at IS NULL AND rbac_revision=$2
			AND (SELECT authz_version FROM iam.rbac_authority WHERE id=1)=$3
			FROM iam.users WHERE id=$1`, adminID, revision, version)
	})
	for _, tc := range []struct {
		label, method, target, body string
		cookie                      *http.Cookie
		tweak                       func(*http.Request)
		status                      int
	}{
		{"unknown route", "POST", prefix + "/organization", orgBody, admin, nil, 404},
		{"encoded canonical alias", "POST", prefix + "/org-%75nits", orgBody, admin, nil, 404},
		{"unclean path", "POST", prefix + "/./org-units", orgBody, admin, nil, 404},
		{"unknown verb", "OPTIONS", prefix + "/org-units", orgBody, admin, nil, 404},
		{"missing cookie", "POST", prefix + "/roles", roleBody, nil, nil, 401},
		{"CLI token in cookie", "POST", prefix + "/roles", roleBody, cli, nil, 401},
		{"combined auth sources", "POST", prefix + "/roles", roleBody, admin, func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic-fixture") }, 401},
		{"duplicate session cookie", "POST", prefix + "/roles", roleBody, admin, func(r *http.Request) { r.AddCookie(admin2) }, 401},
		{"legacy dashboard cookie", "POST", prefix + "/roles", roleBody, admin, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: dashboardCookieName, Value: "synthetic"}) }, 401},
		{"viewer cannot manage", "POST", prefix + "/roles", roleBody, viewer, nil, 403},
		{"SoD rejects one role requesting and approving the same OTA phase", "POST", prefix + "/roles",
			fmt.Sprintf(`{"name":"fixture forbidden combination","actions":["ota.apply.request","ota.apply.approve"],%s}`, versionField),
			admin, nil, 409},
		{"restricted cannot manage", "POST", prefix + "/org-units", orgBody, restricted, nil, 403},
		{"foreign origin", "POST", prefix + "/roles", roleBody, admin, func(r *http.Request) { r.Header.Set("Origin", "https://fixture.invalid") }, 403},
		{"missing origin", "POST", prefix + "/roles", roleBody, admin, func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"duplicate origin", "POST", prefix + "/roles", roleBody, admin, func(r *http.Request) { r.Header.Add("Origin", w1aPGOrigin) }, 403},
		{"missing fetch site", "POST", prefix + "/roles", roleBody, admin, func(r *http.Request) { r.Header.Del("Sec-Fetch-Site") }, 403},
		{"unexpected mutation query", "POST", prefix + "/roles?q=Fixture", roleBody, admin, nil, 400},
		{"duplicate query", "GET", prefix + "/roles?page=1&page=2", "", admin, nil, 400},
		{"unknown list query", "GET", prefix + "/roles?org_unit_id=fixture", "", admin, nil, 400},
		{"duplicate idempotency header", "POST", prefix + "/roles", roleBody, admin, func(r *http.Request) { r.Header.Add("Idempotency-Key", uuid.NewString()) }, 400},
		{"unknown body key", "POST", prefix + "/roles", fmt.Sprintf(`{"name":"Fixture","actions":[],"role_id":"fixture",%s}`, versionField), admin, nil, 400},
		{"duplicate body key", "POST", prefix + "/roles", fmt.Sprintf(`{"name":"Fixture","name":"Replacement","actions":[],%s}`, versionField), admin, nil, 400},
		{"case variant body key", "POST", prefix + "/roles", fmt.Sprintf(`{"name":"Fixture","Actions":[],%s}`, versionField), admin, nil, 400},
		{"explicit null", "POST", prefix + "/roles", fmt.Sprintf(`{"name":"Fixture","actions":null,%s}`, versionField), admin, nil, 400},
		{"trailing JSON body", "POST", prefix + "/roles", roleBody + "{}", admin, nil, 400},
		{"unquoted authz version", "POST", prefix + "/roles", fmt.Sprintf(`{"name":"Fixture","actions":[],"expected_authz_version":%d}`, version), admin, nil, 400},
		{"oversize body", "POST", prefix + "/roles", fmt.Sprintf(`{"name":%q,"actions":[],%s}`, strings.Repeat("x", 65<<10), versionField), admin, nil, 413},
		{"missing management object", "GET", prefix + "/roles/" + uuid.NewString(), "", admin, nil, 404},
		{"role scope denial before object", "GET", prefix + "/roles/" + uuid.NewString(), "", viewer, nil, 403},
	} {
		t.Run(tc.label, func(t *testing.T) {
			r := request(tc.method, tc.target, tc.body, uuid.NewString(), tc.cookie)
			if tc.tweak != nil {
				tc.tweak(r)
			}
			expect(h, r, tc.status)
			if current := snapshot(); current != before {
				t.Fatalf("rejected request changed RBAC state or device command queue: %q → %q", before, current)
			}
		})
	}
	expect(disabled, request("POST", prefix+"/roles", roleBody, uuid.NewString(), admin), 404)
	if snapshot() != before {
		t.Fatal("management flag-off path modified storage")
	}

	readReceipt := func(w *httptest.ResponseRecorder) store.RBACMutationReceipt {
		t.Helper()
		var result store.RBACMutationReceipt
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.SubjectRef == "" || result.AuthzVersion <= 0 || result.Result != "ok" {
			t.Fatalf("malformed success receipt: %+v %v", result, err)
		}
		return result
	}
	// Pin the pool to exactly one connection. If HTTP fails to pass the held
	// mutation lease through to storage, these valid requests time out.
	db.SetMaxOpenConns(1)
	sharedKey := uuid.NewString()
	created := expect(h, request("POST", prefix+"/roles", roleBody, sharedKey, admin), 201)
	role := readReceipt(created)
	committed := snapshot()
	if replay := expect(h, request("POST", prefix+"/roles", roleBody, sharedKey, admin2), 201); replay.Body.String() != created.Body.String() || snapshot() != committed {
		t.Fatal("same-key replay changed the original HTTP receipt or storage")
	}
	expect(h, request("POST", prefix+"/roles", strings.Replace(roleBody, "Fixture %", "Other", 1), sharedKey, admin), 409)
	if snapshot() != committed {
		t.Fatal("same-key conflict changed storage")
	}
	department := readReceipt(expect(h, request("POST", prefix+"/org-units", orgBody, sharedKey, admin), 201))
	w1aPGAssert(t, db, "same key must namespace two different operations", `SELECT count(*)=2 FROM iam.rbac_idempotency WHERE actor_user_id=$1 AND request_id=$2`, adminID, sharedKey)
	memberTarget := prefix + "/members/" + viewerID
	noExpected := fmt.Sprintf(`{"org_unit_id":%q,%s}`, department.SubjectRef, versionField)
	expect(h, request("PUT", memberTarget, noExpected, uuid.NewString(), admin), 400)
	memberPut := fmt.Sprintf(`{"org_unit_id":%q,"expected_org_unit_id":"",%s}`, department.SubjectRef, versionField)
	expect(h, request("PUT", memberTarget, memberPut, uuid.NewString(), admin), 200)

	roles := expect(h, request("GET", prefix+"/roles?q=%25&page_size=1", "", "", admin), 200)
	var rolePage store.RBACManagementPage[store.RBACRoleItem]
	if err := json.Unmarshal(roles.Body.Bytes(), &rolePage); err != nil || rolePage.Total != 1 || len(rolePage.Items) != 1 || rolePage.Items[0].ID != role.SubjectRef {
		t.Fatalf("literal role search did not filter before pagination: %+v, %v", rolePage, err)
	}
	roleDetail := expect(h, request("GET", prefix+"/roles/"+role.SubjectRef, "", "", admin), 200)
	var detail store.RBACRoleItem
	if err := json.Unmarshal(roleDetail.Body.Bytes(), &detail); err != nil || detail.ID != role.SubjectRef || !slices.Equal(detail.Actions, []string{"device.monitor.read", "device.read"}) {
		t.Fatalf("role detail: %+v, %v", detail, err)
	}
	members := expect(h, request("GET", prefix+"/org-units/"+department.SubjectRef+"/members?page_size=1", "", "", admin), 200)
	var memberPage store.RBACManagementPage[store.RBACMemberItem]
	if err := json.Unmarshal(members.Body.Bytes(), &memberPage); err != nil || memberPage.Total != 1 || len(memberPage.Items) != 1 || memberPage.Items[0].UserID != viewerID {
		t.Fatalf("department membership filter/count escaped its scope: %+v, %v", memberPage, err)
	}
	expect(h, request("GET", prefix+"/org-units/"+department.SubjectRef+"/members", "", "", viewer), 403)
	expect(h, request("GET", prefix+"/audit?q=rbac.role.create", "", "", admin), 200)

	// A legacy user may have Unicode, spaces and literal URI syntax in the ID.
	// Its sole canonical route representation must be stable across retries,
	// while the API and SQL continue using the original identity.
	legacySegment := "~" + base64.RawURLEncoding.EncodeToString([]byte(legacyMemberID))
	legacyTarget := prefix + "/members/" + legacySegment
	legacyBindings := legacyTarget + "/bindings"
	legacyMembers := expect(h, request("GET", prefix+"/members?q="+url.QueryEscape(legacyMemberID), "", "", admin), 200)
	var legacyPage store.RBACManagementPage[store.RBACMemberItem]
	if err := json.Unmarshal(legacyMembers.Body.Bytes(), &legacyPage); err != nil || legacyPage.Total != 1 ||
		len(legacyPage.Items) != 1 || legacyPage.Items[0].UserID != legacyMemberID {
		t.Fatalf("legacy member picker changed the raw identifier: %+v %v", legacyPage, err)
	}
	beforeAliases := snapshot()
	for _, alias := range []string{
		url.PathEscape(legacyMemberID),                                  // raw legacy IDs may not enter by percent escapes
		legacySegment + "=",                                             // no padding
		"%7E" + strings.TrimPrefix(legacySegment, "~"),                  // no encoded alias
		"~" + base64.RawURLEncoding.EncodeToString([]byte(viewerID)),    // no alias for canonical ASCII
		"~" + base64.RawURLEncoding.EncodeToString([]byte("user-\x00")), // raw Cc forbidden
	} {
		expect(h, request("PUT", prefix+"/members/"+alias, memberPut, uuid.NewString(), admin), 404)
	}
	if snapshot() != beforeAliases {
		t.Fatal("a rejected alias changed management state")
	}
	legacyMemberKey := uuid.NewString()
	legacyMemberPut := expect(h, request("PUT", legacyTarget, memberPut, legacyMemberKey, admin), 200)
	if got := readReceipt(legacyMemberPut).SubjectRef; got != legacyMemberID {
		t.Fatalf("assignment receipt used the route alias: %q", got)
	}
	if replay := expect(h, request("PUT", legacyTarget, memberPut, legacyMemberKey, admin2), 200); replay.Body.String() != legacyMemberPut.Body.String() {
		t.Fatal("legacy member alias did not preserve the original receipt across sessions")
	}
	expect(h, request("PUT", prefix+"/members/"+restrictedID, memberPut, legacyMemberKey, admin), 409)
	w1aPGAssert(t, db, "member write targeted the raw legacy ID", `SELECT EXISTS(SELECT 1 FROM iam.org_unit_members WHERE user_id=$1 AND org_unit_id=$2)`, legacyMemberID, department.SubjectRef)
	assertRouteDigest := func(key, op, method, target, canonicalBody string) {
		t.Helper()
		preimage := fmt.Sprintf(`{"method":%q,"path":%q,"body":%s}`, method, target, canonicalBody)
		digest := sha256.Sum256([]byte(preimage))
		w1aPGAssert(t, db, "idempotency digest must bind the canonical HTTP alias", `SELECT EXISTS(SELECT 1 FROM iam.rbac_idempotency
			WHERE actor_user_id=$1 AND request_id=$2 AND operation=$3 AND request_sha256=$4)`, adminID, key, op, digest[:])
	}
	assertRouteDigest(legacyMemberKey, "rbac.membership.put", "PUT", legacyTarget,
		fmt.Sprintf(`{%s,"org_unit_id":%q,"expected_org_unit_id":""}`, versionField, department.SubjectRef))

	const legacyBindingProject = "fixture-w3b-alias-project"
	w1aPGExec(t, db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES($1,'Fixture Alias Project',ARRAY['region'])`, legacyBindingProject)
	nodeID := store.OrganizationNodeID(legacyBindingProject, nil)
	bindingBody := fmt.Sprintf(`{%s,"role_id":%q,"selector":"device_node","project_id":%q,"node_id":%q,"descendants":false}`, versionField, role.SubjectRef, legacyBindingProject, nodeID)
	bindingKey := uuid.NewString()
	bound := readReceipt(expect(h, request("POST", legacyBindings, bindingBody, bindingKey, admin), 201))
	assertRouteDigest(bindingKey, "rbac.binding.create", "POST", legacyBindings, bindingBody)
	bindings := expect(h, request("GET", legacyBindings+"?q="+legacyBindingProject, "", "", admin), 200)
	var bindPage store.RBACManagementPage[store.RBACBindingItem]
	if err := json.Unmarshal(bindings.Body.Bytes(), &bindPage); err != nil || bindPage.Total != 1 || len(bindPage.Items) != 1 ||
		bindPage.Items[0].ID != bound.SubjectRef || bindPage.Items[0].UserID != legacyMemberID {
		t.Fatalf("legacy binding list changed the actual user: %+v %v", bindPage, err)
	}
	nextVersion := fmt.Sprintf(`"expected_authz_version":%q`, strconv.FormatInt(bound.AuthzVersion, 10))
	bindingDeleteTarget := legacyBindings + "/" + bound.SubjectRef
	bindingDeleteKey := uuid.NewString()
	unbound := readReceipt(expect(h, request("DELETE", bindingDeleteTarget, "{"+nextVersion+"}", bindingDeleteKey, admin), 200))
	assertRouteDigest(bindingDeleteKey, "rbac.binding.delete", "DELETE", bindingDeleteTarget, "{"+nextVersion+"}")
	nextVersion = fmt.Sprintf(`"expected_authz_version":%q`, strconv.FormatInt(unbound.AuthzVersion, 10))
	memberDeleteKey := uuid.NewString()
	removed := readReceipt(expect(h, request("DELETE", legacyTarget, fmt.Sprintf(`{%s,"expected_org_unit_id":%q}`, nextVersion, department.SubjectRef), memberDeleteKey, admin), 200))
	if removed.SubjectRef != legacyMemberID {
		t.Fatalf("deletion receipt changed the raw ID: %q", removed.SubjectRef)
	}
	assertRouteDigest(memberDeleteKey, "rbac.membership.delete", "DELETE", legacyTarget,
		fmt.Sprintf(`{%s,"org_unit_id":"","expected_org_unit_id":%q}`, nextVersion, department.SubjectRef))
	w1aPGAssert(t, db, "deleted alias grants and membership resolved to raw ID", `SELECT
		NOT EXISTS(SELECT 1 FROM iam.org_unit_members WHERE user_id=$1) AND
		NOT EXISTS(SELECT 1 FROM iam.rbac_bindings WHERE user_id=$1)`, legacyMemberID)

	t.Run("assignment preview uses shared authority, stays read-only and binds the exact candidate", func(t *testing.T) {
		const target = prefix + "/members/" + emptyID
		expect := func(r *http.Request, status int) *httptest.ResponseRecorder {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			w := w1aPGServe(h, r.WithContext(ctx))
			if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s %s: status=%d body=%s cache=%q, want %d and no-store", r.Method, r.URL.Path, w.Code,
					strings.TrimSpace(w.Body.String()), w.Header().Get("Cache-Control"), status)
			}
			return w
		}
		before := snapshot()
		candidate := []store.RBACBindingInput{{RoleID: role.SubjectRef, Selector: "device_node", ProjectID: legacyBindingProject,
			NodeID: nodeID, Descendants: true}}
		body := struct {
			store.RBACBindingsReplaceInput
			Version int64 `json:"expected_authz_version,string"`
		}{store.RBACBindingsReplaceInput{ExpectedRevision: 1, Bindings: candidate}, removed.AuthzVersion}
		jsonBody := func() string {
			t.Helper()
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
		expect(request("POST", target+"/assignment/preview", jsonBody(), "", viewer), 403)
		crossOrigin := request("POST", target+"/assignment/preview", jsonBody(), "", admin)
		crossOrigin.Header.Set("Origin", "http://external.invalid")
		expect(crossOrigin, 403)
		var preview store.RBACAssignmentPreview
		if err := json.Unmarshal(expect(request("POST", target+"/assignment/preview", jsonBody(), "", admin), 200).Body.Bytes(), &preview); err != nil {
			t.Fatal(err)
		}
		if snapshot() != before || preview.AuthzVersion != removed.AuthzVersion || preview.Revision != 1 ||
			preview.AffectedMemberCount != 1 || !slices.Equal(preview.Added, candidate) || !slices.Equal(preview.Candidate, candidate) ||
			len(preview.Current)+len(preview.Removed) != 0 || len(preview.InputSHA256) != 64 {
			t.Fatalf("preview changed state or projected the wrong candidate: %+v", preview)
		}
		expect(request("PUT", target+"/assignment", jsonBody(), uuid.NewString(), admin), 400)
		body.InputSHA256 = preview.InputSHA256
		body.Bindings[0].Descendants = false
		expect(request("PUT", target+"/assignment", jsonBody(), uuid.NewString(), admin), 409)
		if snapshot() != before {
			t.Fatal("rejected assignment changed state")
		}
		body.Bindings[0].Descendants = true
		result := readReceipt(expect(request("PUT", target+"/assignment", jsonBody(), uuid.NewString(), admin), 200))
		var effective store.RBACEffectiveAccess
		if err := json.Unmarshal(expect(request("GET", target+"/effective-access", "", "", admin), 200).Body.Bytes(), &effective); err != nil {
			t.Fatal(err)
		}
		if effective.UserID != emptyID || effective.AuthzVersion != result.AuthzVersion || effective.Revision != 2 ||
			!slices.ContainsFunc(effective.Actions, func(entry store.RBACEffectiveAction) bool {
				return entry.Action == "device.read" && len(entry.Bindings) == 1 && entry.Bindings[0].RBACBindingInput == candidate[0]
			}) {
			t.Fatalf("effective access lost action or node scope: %+v", effective)
		}
		expect(request("HEAD", target+"/effective-access", "", "", admin), 200)
		expect(request("GET", target+"/effective-access", "", "", viewer), 403)
	})

	// Revoke the specific original browser session through the existing account
	// store. The other browser session can still retrieve the same receipt.
	db.SetMaxOpenConns(8)
	var originalSessionID string
	if err := db.QueryRowContext(t.Context(), `SELECT session_id::text FROM iam.auth_tokens WHERE token_hash=$1`, hashDashboardAuthToken(admin.Value)).Scan(&originalSessionID); err != nil {
		t.Fatal(err)
	}
	if err := pg.RevokeOwnSession(t.Context(), hashDashboardAuthToken(admin2.Value), originalSessionID, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	committed = snapshot()
	expect(h, request("POST", prefix+"/roles", roleBody, sharedKey, admin), 401)
	expect(h, request("GET", prefix+"/roles", "", "", admin), 401)
	if replay := expect(h, request("POST", prefix+"/roles", roleBody, sharedKey, admin2), 201); replay.Body.String() != created.Body.String() || snapshot() != committed {
		t.Fatal("revocation either exposed a receipt to the old session or changed the valid replay")
	}
}
