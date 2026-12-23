package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestPhase1EnrollmentScope(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	ctx := t.Context()
	st := store.NewMockStore()
	cookies := dashboardReleaseTestSessions(t, st)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const (
		project   = "enrollment-organization"
		site      = "enrollment-site"
		shortCode = "LOCAL-6914"
	)
	for _, key := range []string{fileACLKey, site} {
		check(st.UpsertLabelKey(ctx, store.LabelKey{Key: key, Kind: store.LabelKindDimension, Controlled: true}))
	}
	for _, val := range []store.LabelValue{
		{Key: fileACLKey, Value: "A"}, {Key: fileACLKey, Value: "B"},
		{Key: site, Value: "same-site"}, {Key: site, Value: "controlled-only"},
	} {
		check(st.UpsertLabelValue(ctx, val))
	}
	check(st.UpsertProject(ctx, store.Project{ID: project, DisplayName: "Enrollment fixture", Dimensions: []string{fileACLKey, site}}))
	now := time.Now()
	for _, key := range []struct {
		id, region string
		manual     bool
	}{
		{"scope-a-manual", "A", true}, {"scope-b-manual", "B", true},
		{"scope-a-automatic", "A", false}, {"scope-no-org", "", true},
	} {
		check(st.CreateInstallerKey(ctx, store.EnrollmentInstallerKey{
			ID: key.id, SecretPlaintext: "local-fixture-secret", LabelKey: fileACLKey, LabelValue: key.region,
			RequireApproval: key.manual, ExpiresAt: now.Add(time.Hour),
		}))
	}
	seed := func(id, key string) store.EnrollmentResult {
		t.Helper()
		nonce := "nonce-for-" + id
		row, err := st.EnrollDevice(ctx, store.EnrollmentRequest{
			DeviceID: id, HardwareFingerprintHash: "fixture-fingerprint-" + id, Hostname: "fixture-host-" + id,
			InstallerKeyID: key, Nonce: nonce, Timestamp: now, ShortCode: shortCode,
			InstallerKeyProof: store.InstallerKeyProof("local-fixture-secret", id, nonce, now),
		})
		if err != nil || row.Status == store.EnrollmentStatusRejected {
			t.Fatalf("seed %s: result %v error %v", id, row, err)
		}
		return row
	}
	for i := range 505 {
		seed(fmt.Sprintf("scoped-a-%03d", i), "scope-a-manual")
	}
	seed("scoped-b-hidden", "scope-b-manual")
	seed("scoped-no-org", "scope-no-org")
	active := seed("scoped-a-active", "scope-a-automatic")
	if active.Status != store.EnrollmentStatusActive || active.DeviceToken == "" {
		t.Fatal("fixture did not issue a device credential")
	}
	// In production EnrollDevice writes this label on activation. The legacy
	// mock auto-enrollment path does not persist it.
	check(st.UpsertDeviceLabel(ctx, store.DeviceLabel{
		DeviceID: active.DeviceID, Key: fileACLKey, Value: "A", Source: store.LabelSourceManual, Locked: true,
	}))

	srv := NewServer(st, nil, "http://dashboard.test")
	srv.EnableUnifiedDashboard()
	_, attachLab := LabEnrollmentOptions(st)
	attachLab(srv)
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), st))
	const enroll = "/api/v1/ops/enrollments"
	const approve = enroll + "/approve"
	send := func(role, method, path, body string, mutate ...func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		req := dashboardReleaseRequest(method, path, body, cookies[role])
		for _, f := range mutate {
			f(req)
		}
		return fileACLSend(h, req)
	}
	parsed := func(w *httptest.ResponseRecorder) map[string]json.RawMessage {
		t.Helper()
		var v map[string]json.RawMessage
		check(json.Unmarshal(w.Body.Bytes(), &v))
		return v
	}
	assertError := func(w *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		p001Status(t, w, status)
		if got := parsed(w)["error"]; string(got) != fmt.Sprintf("%q", code) {
			t.Fatalf("expected error %s, got %s", code, w.Body.String())
		}
	}
	var nodeID string
	for _, region := range []string{"A", "B"} {
		req := fmt.Sprintf(`{"project_id":%q,"path":[{"key":%q,"value":%q},{"key":%q,"value":"same-site"}]}`, project, fileACLKey, region, site)
		r := send("admin", "POST", "/api/v1/ops/catalog/organization-tree", req)
		p001Status(t, r, http.StatusOK)
		var node struct {
			ID string `json:"id"`
		}
		check(json.Unmarshal(parsed(r)["node"], &node))
		if node.ID == "" {
			t.Fatal("created organization path lacks an ID")
		}
		if region == "B" {
			nodeID = node.ID
		}
	}

	for _, role := range []string{"operator", "viewer"} {
		w := send(role, "GET", enroll+"?page=2&page_size=20&q=scoped", "")
		p001Status(t, w, http.StatusOK)
		p := parsed(w)
		if string(p["total"]) != "505" || string(p["page"]) != "2" || string(p["page_size"]) != "20" ||
			string(p["counts"]) != `{"active":1,"pending":505,"rejected":0,"revoked":0}` {
			t.Fatalf("scope must precede count and pagination: %s", w.Body.String())
		}
		if strings.Contains(w.Body.String(), "scoped-b-hidden") || strings.Contains(w.Body.String(), "scoped-no-org") ||
			strings.Contains(w.Body.String(), shortCode) || strings.Contains(w.Body.String(), "HardwareFingerprintHash") {
			t.Fatalf("browser list returned unauthorized or sensitive fields for %s", role)
		}
		writeHeader := w.Header().Get(managementWriteHeader)
		if (role == "operator" && writeHeader != "1") || (role == "viewer" && writeHeader != "") {
			t.Fatalf("incorrect enrollment write hint for %s: %q", role, writeHeader)
		}
	}
	w := send("operator", "GET", enroll+"?org_node_id="+nodeID, "")
	p001Status(t, w, http.StatusOK)
	if p := parsed(w); string(p["enrollments"]) != "[]" || string(p["total"]) != "0" ||
		string(p["counts"]) != `{"active":0,"pending":0,"rejected":0,"revoked":0}` {
		t.Fatalf("hidden node yielded data: %s", w.Body.String())
	}
	assertError(send("ungranted", "GET", enroll, ""), http.StatusForbidden, "FORBIDDEN")
	assertError(send("operator", "GET", enroll+"?page=1&page=2", ""), http.StatusBadRequest, "INVALID_TARGET")
	w = send("operator", "GET", enroll+"?status=active", "")
	p001Status(t, w, http.StatusOK)
	if strings.Contains(w.Body.String(), "DeviceToken") || strings.Contains(w.Body.String(), active.DeviceToken) ||
		!strings.Contains(w.Body.String(), `"can_link_device":true`) {
		t.Fatal("active row must link without exposing its credential")
	}

	approval := func(id, targetRegion, targetSite, code string) string {
		return fmt.Sprintf(`{"device_ids":[%q],"short_code":%q,"override_project_id":%q,"override_labels":[{"key":%q,"value":%q},{"key":%q,"value":%q}]}`,
			id, code, project, fileACLKey, targetRegion, site, targetSite)
	}
	const target = "scoped-a-001"
	body := approval(target, "A", "same-site", shortCode)
	assertError(send("viewer", "POST", approve, body), http.StatusForbidden, "FORBIDDEN")
	assertError(send("operator", "POST", approve, body, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") }), http.StatusForbidden, "CROSS_ORIGIN")
	assertError(send("operator", "POST", approve, `{}`), http.StatusBadRequest, "SHORT_CODE_REQUIRED")
	assertError(send("operator", "POST", approve, `{"device_ids":["scoped-a-001"]}`), http.StatusBadRequest, "SHORT_CODE_REQUIRED")
	assertError(send("operator", "POST", approve, `{"device_ids":["scoped-a-001"],"override_labels":null}`), http.StatusBadRequest, "INVALID_ORG_OVERRIDE")
	assertError(send("operator", "POST", approve, `{"device_ids":["scoped-a-001"],"override_labels":[],"override_labels":null}`), http.StatusBadRequest, "INVALID_ORG_OVERRIDE")
	assertError(send("operator", "POST", approve, approval(target, "A", "unregistered", shortCode)), http.StatusBadRequest, "CONTROLLED_VALUE_REJECTED")
	assertError(send("operator", "POST", approve, approval(target, "A", "controlled-only", shortCode)), http.StatusBadRequest, "CONTROLLED_VALUE_REJECTED")
	assertError(send("operator", "POST", approve, approval("scoped-b-hidden", "A", "same-site", shortCode)), http.StatusForbidden, "FORBIDDEN")
	assertError(send("operator", "POST", approve, approval("scoped-b-hidden", "A", "same-site", "WRONG")), http.StatusForbidden, "FORBIDDEN")
	assertError(send("operator", "POST", approve, approval(target, "B", "same-site", shortCode)), http.StatusForbidden, "FORBIDDEN")
	assertError(send("operator", "POST", approve, approval(target, "A", "same-site", "WRONG")), http.StatusConflict, "ENROLLMENT_CODE_OR_STATE_MISMATCH")
	for _, endpoint := range []string{enroll + "/reject", enroll + "/" + target + "/revoke"} {
		assertError(send("operator", "POST", endpoint, "{}"), http.StatusForbidden, "FORBIDDEN")
	}
	w = send("operator", "POST", approve, body)
	p001Status(t, w, http.StatusOK)
	if string(parsed(w)["approved"]) != "1" {
		t.Fatal("valid override did not approve the selected device")
	}
	w = send("operator", "GET", enroll+"?status=active&device_id="+target, "")
	p001Status(t, w, http.StatusOK)
	if !strings.Contains(w.Body.String(), `"target_org":{"project_id":`) ||
		!strings.Contains(w.Body.String(), `"value":"same-site"`) ||
		!strings.Contains(w.Body.String(), `"ApprovedBy":"fixture-release-operator"`) {
		t.Fatalf("approved path not projected: %s", w.Body.String())
	}

	srv.labEnrollment = nil
	assertError(send("operator", "POST", approve, `{}`), http.StatusBadRequest, "INVALID_TARGET")
	assertError(send("operator", "POST", approve, `{"device_ids":["scoped-a-002","scoped-b-hidden"]}`), http.StatusForbidden, "FORBIDDEN")
	w = send("operator", "GET", enroll+"?device_id=scoped-a-002", "")
	p001Status(t, w, http.StatusOK)
	if string(parsed(w)["total"]) != "1" {
		t.Fatal("mixed-scope approval modified its valid member")
	}
	w = send("operator", "POST", approve, `{"device_ids":["scoped-a-002","scoped-a-003"]}`)
	p001Status(t, w, http.StatusOK)
	if string(parsed(w)["approved"]) != "2" {
		t.Fatal("authorized explicit bulk approval did not settle both members")
	}
	const legacy = "phase1-legacy-enrollment-demo"
	check(st.CreateToken(store.AuthToken{UserID: "fixture-release-admin", TokenHash: hashBearerToken(legacy), ExpiresAt: now.Add(time.Hour)}))
	bearer := func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+legacy) }
	w = send("", "GET", enroll+"?limit=1", "", bearer)
	p001Status(t, w, http.StatusOK)
	if p := parsed(w); len(p) != 2 || string(p["total"]) != "1" {
		t.Fatalf("legacy response shape or limit changed: %s", w.Body.String())
	}
	assertError(send("", "POST", approve, approval("scoped-a-005", "A", "same-site", shortCode), bearer),
		http.StatusBadRequest, "INVALID_ORG_OVERRIDE")
}
