package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const phase1CatalogFiles = consoleCatalogPrefix + "files"
const phase1ArtifactBytes = "phase1-synthetic-artifact"

func phase1ArtifactUpload(t *testing.T, cookie *http.Cookie, name string, fields map[string]string) *http.Request {
	t.Helper()
	return phase1ArtifactUploadBytes(t, cookie, name, fields, phase1ArtifactBytes)
}

func phase1ArtifactUploadBytes(t *testing.T, cookie *http.Cookie, name string, fields map[string]string, content string) *http.Request {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for key, value := range fields {
		if err := form.WriteField(key, value); err != nil {
			t.Fatal(err)
		}
	}
	part, err := form.CreateFormFile("file", name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	r := dashboardReleaseRequest(http.MethodPost, phase1CatalogFiles, body.String(), cookie)
	r.Header.Set("Content-Type", form.FormDataContentType())
	return r
}

func phase1ArtifactPatch(cookie *http.Cookie, id, body string) *http.Request {
	r := dashboardReleaseRequest(http.MethodPatch, phase1CatalogFiles+"?file_id="+url.QueryEscape(id), body, cookie)
	r.Header.Set("Origin", "http://dashboard.test")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Content-Type", "application/json")
	return r
}

func phase1DecodeResponse(t *testing.T, w *httptest.ResponseRecorder, status int) map[string]any {
	t.Helper()
	p001Status(t, w, status)
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response %s: %v", w.Body, err)
	}
	return body
}

func phase1FileFixture(t *testing.T, st store.Store) http.Handler {
	t.Helper()
	srv := NewServer(st, nil, "http://dashboard.test")
	srv.EnableUnifiedDashboard()
	return srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), st))
}

type fileMetadataConflictFixture struct{ *dashboardReleaseStore }

func (s *fileMetadataConflictFixture) UpdateFileMetadata(ctx context.Context, scope store.FileCatalogScope, id string, patch store.FileMetadataPatch) (*store.File, error) {
	for _, task := range s.tasks {
		if task.FileID == id && patch.Purpose != nil {
			return nil, store.ErrFileMetadataInUse
		}
	}
	return s.MockStore.UpdateFileMetadata(ctx, scope, id, patch)
}

func TestPhase1FileMetadataHTTP(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FILE_STORAGE_DIR", dir)
	st := &fileMetadataConflictFixture{newDashboardReleaseStore(t)}
	cookies := dashboardReleaseTestSessions(t, st)
	h := phase1FileFixture(t, st)

	sum := sha256.Sum256([]byte(phase1ArtifactBytes))
	digest := hex.EncodeToString(sum[:])
	ids := make(map[string]string)
	for _, tc := range []struct {
		purpose, name, platform, models, fileType string
	}{
		{"installer_bundle", "p1-installer.zip", "", "", "system"},
		{"business_app", "p1-app.apk", "", "", "apk"},
		{"device_agent", "p1-agent.exe", "win", "", "windows_app"},
		{"business_config", "p1-config.json", "", "", "system"},
	} {
		content := phase1ArtifactBytes
		if tc.purpose == "business_config" {
			content = `{"fixture":"phase1-synthetic-artifact"}`
		}
		sum := sha256.Sum256([]byte(content))
		digest := hex.EncodeToString(sum[:])
		fields := map[string]string{
			"purpose": tc.purpose, "platform": tc.platform, "artifact_version": " 1.2.3 ",
			"scope_mode": store.FileRestricted, "scope_key": fileACLKey, "scope_value": "A", "sha256": strings.ToUpper(digest),
		}
		if tc.models != "" {
			fields["target_models"] = tc.models
		}
		body := phase1DecodeResponse(t, fileACLSend(h, phase1ArtifactUploadBytes(t, cookies["operator"], tc.name, fields, content)), 201)
		if body["purpose"] != tc.purpose || body["purpose_source"] != "explicit" || body["sha256"] != digest ||
			body["file_type"] != tc.fileType || body["artifact_version"] != "1.2.3" {
			t.Fatalf("wrong %s upload projection: %v", tc.purpose, body)
		}
		ids[tc.purpose] = body["file_id"].(string)
	}
	list := func(role, query string, want int) []any {
		t.Helper()
		body := phase1DecodeResponse(t, fileACLSend(h, dashboardReleaseRequest("GET", phase1CatalogFiles+query, "", cookies[role])), 200)
		rows, ok := body["files"].([]any)
		if !ok || int(body["total"].(float64)) != want {
			t.Fatalf("wrong file page/count: %v", body)
		}
		return rows
	}
	rows := list("viewer", "?purpose=business_app&platform=android&q=p1-app", 1)
	if len(rows) != 1 || rows[0].(map[string]any)["file_id"] != ids["business_app"] {
		t.Fatalf("file filters did not match the APK fallback platform: %v", rows)
	}
	list("operator", "?purpose=ota_firmware&platform=linux&target_model=SYNTH-B", 0)
	list("operator", "?purpose=ota_firmware&target_model=synth-b", 0)
	list("operator", "?purpose=ota_firmware&page_size=1&page=2", 0)
	list("operator", "?scope_mode=restricted&scope_key="+fileACLKey+"&scope_value=B", 0)
	list("operator", "?scope_mode=legacy_global", 0)
	list("operator", "?q=%25", 0)
	legacy := list("admin", "?purpose=business_app&q="+dashboardReleaseFileB, 1)[0].(map[string]any)
	if legacy["purpose_source"] != "legacy_fallback" || legacy["platform"] != "android" || legacy["artifact_version"] != nil {
		t.Fatalf("old file fallback: %v", legacy)
	}
	for _, query := range []string{"?purpose=bogus", "?platform=bogus", "?scope_value=B", "?purpose=business_app&purpose=ota_firmware"} {
		body := phase1DecodeResponse(t, fileACLSend(h, dashboardReleaseRequest("GET", phase1CatalogFiles+query, "", cookies["operator"])), 400)
		if body["error"] != "INVALID_FILE_FILTER" {
			t.Fatalf("invalid filter error: %v", body)
		}
	}

	before, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	mismatch := phase1DecodeResponse(t, fileACLSend(h, phase1ArtifactUpload(t, cookies["admin"], "p1-mismatch.apk", map[string]string{
		"purpose": "business_app", "sha256": strings.Repeat("0", 64),
	})), 400)
	after, err := os.ReadDir(dir)
	if err != nil || len(after) != len(before) || mismatch["error"] != "SHA256_MISMATCH" {
		t.Fatalf("mismatch left file bytes or wrong error: %v, %v", mismatch, err)
	}
	list("admin", "?q=p1-mismatch", 0)
	for _, fields := range []map[string]string{
		{"purpose": "business_app", "target_models": `["SYNTH-A"]`},
		{"purpose": "business_app", "file_type": "system"},
		{"purpose": "business_app", "artifact_version": strings.Repeat("东", 43)},
	} {
		body := phase1DecodeResponse(t, fileACLSend(h, phase1ArtifactUpload(t, cookies["admin"], "p1-invalid.apk", fields)), 400)
		if body["error"] != "INVALID_FILE_METADATA" {
			t.Fatalf("invalid upload accepted: %v", body)
		}
	}

	for _, row := range []struct {
		file, body string
		fields     map[string]string
	}{
		{"unverified.bin", phase1ArtifactBytes, map[string]string{"purpose": "ota_firmware", "platform": "linux", "target_models": `["SYNTH-A"]`}},
		{"fixture.bin", otaFixtureHeader + "non-executable", map[string]string{"purpose": "installer_bundle"}},
		{"reserved.ota", phase1ArtifactBytes, map[string]string{"purpose": "installer_bundle"}},
	} {
		body := phase1DecodeResponse(t, fileACLSend(h, phase1ArtifactUploadBytes(t, cookies["admin"], row.file, row.fields, row.body)), 403)
		if body["error"] != "OTA_ARTIFACT_ONLY" {
			t.Fatalf("generic OTA upload did not fail closed: %v", body)
		}
	}
	app := ids["business_app"]
	for _, tc := range []struct {
		role, id, body, header, value string
		status                        int
	}{
		{"viewer", app, `{"artifact_version":"2"}`, "", "", 403},
		{"share", app, `{"artifact_version":"2"}`, "", "", 401},
		{"operator", dashboardReleaseFileB, `{"artifact_version":"2"}`, "", "", 404},
		{"operator", dashboardReleaseShared, `{"artifact_version":"2"}`, "", "", 403},
		{"admin", app, `{"artifact_version":"2"}`, "Origin", "http://other.invalid", 403},
		{"admin", app, `{"artifact_version":"2"}`, "Sec-Fetch-Site", "same-site", 403},
		{"admin", app, `{"artifact_version":"2"}`, "Sec-Fetch-Site", "", 403},
		{"admin", app, `{"artifact_version":"2","artifact_version":"3"}`, "", "", 400},
		{"admin", app, `{"storage_path":"fixture"}`, "", "", 400},
		{"admin", app, `{"platform":"linux"}`, "", "", 400},
		{"operator", app, `{"purpose":"ota_firmware","platform":"linux","target_models":["SYNTH-A"]}`, "", "", 403},
	} {
		req := phase1ArtifactPatch(cookies[tc.role], tc.id, tc.body)
		if tc.header != "" {
			if tc.value == "" {
				req.Header.Del(tc.header)
			} else {
				req.Header.Set(tc.header, tc.value)
			}
		}
		p001Status(t, fileACLSend(h, req), tc.status)
	}
	p001Status(t, fileACLSend(h, dashboardReleaseRequest("PATCH", consoleCatalogPrefix+"projects", "{}", cookies["admin"])), 401)
	body := phase1DecodeResponse(t, fileACLSend(h, phase1ArtifactPatch(cookies["operator"], app, `{"artifact_version":" 2.0 "}`)), 200)
	if body["artifact_version"] != "2.0" || body["sha256"] != digest ||
		body["scope_key"] != fileACLKey || body["scope_value"] != "A" || body["file_type"] != "apk" {
		t.Fatalf("metadata update changed delivery fields: %v", body)
	}
	download := fileACLSend(h, dashboardReleaseRequest("GET", consoleCatalogPrefix+"file-download?file_id="+app, "", cookies["viewer"]))
	p001Status(t, download, 200)
	if download.Body.String() != phase1ArtifactBytes {
		t.Fatal("metadata edit changed artifact bytes")
	}
	body = phase1DecodeResponse(t, fileACLSend(h, phase1ArtifactPatch(cookies["operator"], app, `{"artifact_version":null}`)), 200)
	if body["artifact_version"] != nil || body["purpose"] != "business_app" {
		t.Fatalf("patch null/omitted semantics: %v", body)
	}
	p001Status(t, fileACLSend(h, phase1ArtifactPatch(cookies["operator"], app, `{"artifact_version":"2.0"}`)), 200)

	bearer := "p1-file-metadata-legacy-fixture"
	if err := st.CreateToken(store.AuthToken{UserID: "fixture-release-admin", TokenHash: hashBearerToken(bearer), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	asBearer := phase1ArtifactPatch(cookies["admin"], app, `{"artifact_version":"2"}`)
	asBearer.Header.Set("Authorization", "Bearer "+bearer)
	p001Status(t, fileACLSend(h, asBearer), 401)
	legacyList := p001Request(h, "GET", "/api/v1/files", bearer, "", nil)
	p001Status(t, legacyList, 200)
	if strings.Contains(legacyList.Body.String(), "purpose_source") || strings.Contains(legacyList.Body.String(), "artifact_version") {
		t.Fatalf("legacy file payload was expanded: %s", legacyList.Body)
	}
	{
		request := dashboardReleaseBody(ids["business_config"], "system", "ids", dashboardReleaseDeviceA)
		w := fileACLSend(h, dashboardReleaseRequest("POST", dashboardReleaseCreatePath, request, cookies["operator"]))
		if body := phase1DecodeResponse(t, w, 400); body["error"] != "INVALID_FILE_PURPOSE" {
			t.Fatalf("unexpected configuration release error: %v", body)
		}
		legacy := p001Request(h, "POST", "/api/v1/releases", bearer, request, nil)
		if body := phase1DecodeResponse(t, legacy, 403); body["error"] != "OPERATION_LEGACY_DISABLED" {
			t.Fatalf("unexpected legacy release error: %v", body)
		}
	}
	release := func(artifact, kind string, status int) map[string]any {
		t.Helper()
		request := dashboardReleaseBody(artifact, "apk", "ids", dashboardReleaseDeviceA)
		if kind != "" {
			request = strings.TrimSuffix(request, "}") + fmt.Sprintf(`,"upgrade_kind":%q}`, kind)
		}
		return phase1DecodeResponse(t, fileACLSend(h, dashboardReleaseRequest("POST", dashboardReleaseCreatePath, request, cookies["operator"])), status)
	}
	if body := release(app, "device_agent", 400); body["error"] != "INVALID_FILE_PURPOSE" {
		t.Fatalf("draft used wrong upgrade kind: %v", body)
	}
	if body := release(app, "bogus", 400); body["error"] != "INVALID_UPGRADE_KIND" {
		t.Fatalf("draft used invalid upgrade kind: %v", body)
	}
	task := release(app, "business_app", 201)["task_id"].(string)
	oldTask := release(dashboardReleaseShared, "", 201)["task_id"].(string)
	p001Status(t, fileACLSend(h, phase1ArtifactPatch(cookies["operator"], app, `{"purpose":"device_agent"}`)), 409)
	detail := func(taskID string) map[string]any {
		t.Helper()
		body := phase1DecodeResponse(t, fileACLSend(h, dashboardReleaseRequest("GET", dashboardReleaseCreatePath+"/"+taskID, "", cookies["viewer"])), 200)
		return body["task"].(map[string]any)
	}
	if row := detail(task); row["upgrade_kind"] != "business_app" || row["artifact_version"] != "2.0" || row["file_name"] != "p1-app.apk" {
		t.Fatalf("draft detail missing metadata: %v", row)
	}
	if row := detail(oldTask); row["upgrade_kind"] != "business_app" || row["artifact_version"] != "" || row["file_name"] == "" {
		t.Fatalf("legacy draft metadata fallback: %v", row)
	}
	page := phase1DecodeResponse(t, fileACLSend(h, dashboardReleaseRequest("GET", dashboardReleaseCreatePath, "", cookies["operator"])), 200)
	rows = page["tasks"].([]any)
	if len(rows) != 2 || rows[1].(map[string]any)["upgrade_kind"] != "business_app" {
		t.Fatalf("draft list metadata: %v", page)
	}
}
