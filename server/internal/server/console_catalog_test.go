package server

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestUnifiedDashboardCatalogBrowser(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_RECOVERY_PREVIEW_BROWSER") != "1" {
		t.Skip("opt in to local Chrome")
	}
	_, h, _ := stage3Fixture(t, false, false)
	server := httptest.NewServer(h)
	defer server.Close()
	cmd := exec.CommandContext(t.Context(), "node", "../../../web/catalog-browser.mjs")
	cmd.Env = append(os.Environ(), "UI_FIXTURE_ORIGIN="+server.URL, "UI_FIXTURE_PASSWORD="+unifiedDemoPassword)
	output, err := cmd.CombinedOutput()
	t.Logf("%s", output)
	if err != nil {
		t.Fatal(err)
	}
}

func TestUnifiedDashboardCatalogPermissions(t *testing.T) {
	f, h, _ := stage3Fixture(t, false, false)
	cookies := stage3Cookies(t, f.store)
	for _, partition := range []string{"A", "B"} {
		err := f.store.CreateFile(&store.File{
			FileID: "catalog-fixture-" + partition, FileName: "fixture.zip",
			ScopeMode: store.FileRestricted, ScopeKey: fileACLKey,
			ScopeValue: partition, OwnerUserID: "stage3-admin",
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	const prefix = "/api/v1/ops/catalog/"
	for _, tc := range []struct {
		view string
		role string
		want int
	}{
		{"files", "admin", 200}, {"files", "scoped", 200}, {"files", "viewer", 200}, {"files", "empty", 403},
		{"label-keys", "viewer", 200}, {"label-keys", "scoped", 403},
		{"p2p-policies", "viewer", 200}, {"p2p-policies", "scoped", 403},
		{"projects", "viewer", 200}, {"projects", "scoped", 403},
		{"status", "scoped", 200}, {"alerts", "scoped", 200}, {"logs", "scoped", 200},
		{"users", "admin", 200}, {"users", "operator", 403}, {"users", "viewer", 403}, {"users", "scoped", 403},
		{"users", "expired", 401}, {"files", "", 401},
	} {
		t.Run(tc.view+"/"+tc.role, func(t *testing.T) {
			w := fileACLSend(h, dashboardReleaseRequest("GET", prefix+tc.view, "", cookies[tc.role]))
			p001Status(t, w, tc.want)
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("catalog response is cacheable: %v", w.Header())
			}
			if tc.view == "files" && tc.role == "scoped" &&
				(!strings.Contains(w.Body.String(), "catalog-fixture-A") || strings.Contains(w.Body.String(), "catalog-fixture-B")) {
				t.Fatal("restricted file catalog did not enforce the file partition")
			}
		})
	}

	crossOrigin := dashboardReleaseRequest("GET", prefix+"users", "", cookies["admin"])
	crossOrigin.Header.Set("Sec-Fetch-Site", "cross-site")
	p001Status(t, fileACLSend(h, crossOrigin), 403)
	p001Status(t, fileACLSend(h, dashboardReleaseRequest("DELETE", prefix+"users", "", cookies["admin"])), 401)

	for _, role := range []string{"admin", "operator"} {
		w := fileACLSend(h, dashboardReleaseRequest("GET", recoveryPreviewPath+"?view=files", "", cookies[role]))
		p001Status(t, w, 200)
		if visible := strings.Contains(w.Body.String(), `name="deviceops-admin"`); visible != (role == "admin") {
			t.Fatalf("user catalog visibility for %s = %v", role, visible)
		}
	}
	p001Status(t, fileACLSend(h, dashboardReleaseRequest("GET", recoveryPreviewPath+"?view=users", "", cookies["operator"])), 403)

	f.srv.unifiedDashboard = false
	fallback := f.srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(f.srv), f.srv.store))
	p001Status(t, fileACLSend(fallback, dashboardReleaseRequest("GET", prefix+"files", "", cookies["admin"])), http.StatusNotFound)
}

func TestUnifiedDashboardCatalogWrites(t *testing.T) {
	f, h, cli := stage3Fixture(t, false, false)
	cookies := stage3Cookies(t, f.store)
	send := func(role, method, target, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := dashboardReleaseRequest(method, consoleCatalogPrefix+target, body, cookies[role])
		if method == "PUT" || method == "DELETE" {
			r.Header.Set("Origin", "http://dashboard.test")
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set("Content-Type", "application/json")
		}
		w := fileACLSend(h, r)
		p001Status(t, w, status)
		return w
	}

	if w := send("scoped", "GET", "files", "", 200); w.Header().Get(managementWriteHeader) != "1" {
		t.Fatal("scoped operator could not see the file upload capability")
	}
	if w := send("operator", "GET", "label-keys", "", 200); w.Header().Get(managementWriteHeader) != "" {
		t.Fatal("non-admin was offered label writes")
	}
	const label = `{"key":"catalog-fixture","kind":"dimension","controlled":true,"description":"fixture"}`
	send("operator", "POST", "label-keys", label, 403)
	send("admin", "POST", "label-keys", label, 200)
	send("admin", "POST", "label-values?key=catalog-fixture", `{"value":"区域/甲"}`, 200)
	if w := send("viewer", "GET", "label-values?key=catalog-fixture", "", 200); !strings.Contains(w.Body.String(), "区域/甲") {
		t.Fatal("label value did not round-trip")
	}
	send("admin", "DELETE", "label-values?key=catalog-fixture&value="+url.QueryEscape("区域/甲"), "", 200)
	send("admin", "POST", "projects", `{"id":"catalog-project","display_name":"项目","dimensions":["catalog-fixture"]}`, 200)
	send("admin", "DELETE", "projects?project_id=catalog-project", "", 200)
	send("admin", "DELETE", "label-keys?key=catalog-fixture", "", 200)

	const policy = `{"name":"catalog-policy","priority":10,"network":"any","enabled":true,"config":{"p2p_enabled":false}}`
	policyResponse := send("admin", "POST", "p2p-policies", policy, 201)
	var row store.P2PPolicy
	if err := json.Unmarshal(policyResponse.Body.Bytes(), &row); err != nil || row.ID <= 0 {
		t.Fatalf("invalid policy create response: %v", err)
	}
	policyTarget := "p2p-policies?policy_id=" + strconv.FormatInt(row.ID, 10)
	r := dashboardReleaseRequest("PUT", consoleCatalogPrefix+policyTarget, policy, cookies["admin"])
	p001Status(t, fileACLSend(h, r), 403)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Origin", "http://different.test")
	p001Status(t, fileACLSend(h, r), 403)
	send("admin", "PUT", policyTarget, strings.Replace(policy, "true", "false", 1), 200)
	send("viewer", "DELETE", policyTarget, "", 403)
	send("admin", "DELETE", policyTarget, "", 200)
	send("admin", "POST", "policy-import", `{"policies":[`+policy+`]}`, 200)

	send("admin", "POST", "users", `{"username":"catalog-test","password":"Synthetic-fixture-password","role":"viewer"}`, 201)
	send("admin", "POST", "user-grants", `{"user":"catalog-test","role":"operator","key":"file-acl-partition","value":"A"}`, 401)
	send("admin", "POST", "user-revoke", `{"user":"catalog-test","key":"file-acl-partition","value":"A"}`, 401)
	cliReq := dashboardReleaseRequest("GET", consoleCatalogPrefix+"users", "", nil)
	cliReq.Header.Set("Authorization", "Bearer "+cli)
	p001Status(t, fileACLSend(h, cliReq), 401)

	const payload = "synthetic package bytes"
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for name, value := range map[string]string{"file_type": "windows_app", "scope_mode": "restricted",
		"scope_key": fileACLKey, "scope_value": "A"} {
		if err := writer.WriteField(name, value); err != nil {
			t.Fatal(err)
		}
	}
	part, err := writer.CreateFormFile("file", "console-fixture.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(part, payload); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	upload := dashboardReleaseRequest("POST", consoleCatalogPrefix+"files", body.String(), cookies["scoped"])
	upload.Header.Set("Content-Type", writer.FormDataContentType())
	w := fileACLSend(h, upload)
	p001Status(t, w, 201)
	var file struct {
		ID string `json:"file_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &file); err != nil || file.ID == "" {
		t.Fatalf("invalid upload response: %v", err)
	}
	download := "file-download?file_id=" + url.QueryEscape(file.ID)
	if w := send("scoped", "GET", download, "", 200); w.Body.String() != payload ||
		w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
		t.Fatal("uploaded file bytes or download headers differ")
	}
	send("expired", "GET", download, "", 401)
	send("empty", "GET", download, "", 403)
}
