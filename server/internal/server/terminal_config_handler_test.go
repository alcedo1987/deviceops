package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func exactConfigTestBytes() string {
	body := "\"" + strings.Repeat("界", (TerminalConfigMaxContent-2)/3)
	return body + strings.Repeat("z", TerminalConfigMaxContent-len(body)-1) + "\""
}

func TestTerminalConfigInputIsExclusiveAndByteBounded(t *testing.T) {
	rt := `{"kind":"runtime_parameters","device_ids":["scope-device"],"selected_keys":["agent_log_level"],"parameters":{"agent_log_level":"debug"}}`
	if _, err := decodeConfigPreview([]byte(rt)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.ReplaceAll(rt, `"kind"`, `"Kind"`),
		strings.Replace(rt, `"device_ids":["scope-device"]`, `"device_ids":["scope-device","scope-device"]`, 1),
		strings.Replace(rt, `"selected_keys":["agent_log_level"]`, `"selected_keys":["constructor"]`, 1),
		strings.Replace(rt, `"parameters":`, `"profile_id":null,"parameters":`, 1),
		strings.TrimSuffix(rt, "}") + `,"agent_extensions":{"agent_log_level":"error"}}`,
		strings.Replace(rt, `"agent_log_level":"debug"`, `"agent_log_level":"debug","\u0061gent_log_level":"info"`, 1),
	} {
		if _, err := decodeConfigPreview([]byte(bad)); !errors.Is(err, errConfigRequest) {
			t.Fatalf("invalid input got %v: %s", err, bad)
		}
	}
	id := uuid.NewString()
	base := map[string]any{"kind": configKindBusiness, "device_ids": []string{"scope-device"},
		"profile_id": id, "profile_revision": "1", "path_option_id": strings.Repeat("1", 64),
		"activation_mode": "reboot_required"}
	payload := exactConfigTestBytes()
	for _, extra := range []string{"", " "} {
		base["content_text"] = payload + extra
		b, _ := json.Marshal(base)
		_, err := decodeConfigPreview(b)
		if extra == "" && err != nil || extra != "" && !errors.Is(err, errConfigSize) {
			t.Fatalf("boundary bytes %d: %v", len(payload+extra), err)
		}
	}
	base["file_id"], base["content_text"] = id, payload
	b, _ := json.Marshal(base)
	if _, err := decodeConfigPreview(b); !errors.Is(err, errConfigRequest) {
		t.Fatal("both file and inline text accepted")
	}
}

func TestTerminalConfigFormatSafetyAndDiff(t *testing.T) {
	for name, input := range map[string]string{
		"valid.json": `{"label":"合成","count":3}`, "valid.yaml": "mode: safe\nlist:\n  - item\n",
		"valid.xml": "<settings><label>安全</label></settings>", "valid.ini": "[section]\nkey=value", "valid.conf": "mode=normal",
	} {
		if err := validateConfigArtifact(name, []byte(input)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, input := range map[string]string{
		"duplicate.json": `{"a":1,"\u0061":2}`, "surrogate.json": `{"a":"\uD800"}`,
		"tag.yaml": "key: !memo safe\n", "alias.yaml": "named: &value local\nreferenced: *value\n",
		"multi.yaml": "---\nkey: one\n---\nkey: two\n", "depth.yaml": "key: " + strings.Repeat("[", 25) + "1" + strings.Repeat("]", 25),
		"dtd.xml": "<!DOCTYPE settings><settings/>", "entity.xml": "<settings>&unregistered;</settings>",
		"duplicate.ini": "[section]\nname=one\nname=two", "control.conf": "mode=one\x00",
	} {
		if err := validateConfigArtifact(name, []byte(input)); !errors.Is(err, errConfigFormat) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
	before, after := []byte("name=first\n"), []byte("name=<literal>\n")
	a, b := sha256.Sum256(before), sha256.Sum256(after)
	lines, reason := terminalConfigTextDiff(a[:], a[:], b[:], before, after)
	if reason != "" || len(lines) != 2 || lines[1].Text != "name=<literal>" {
		t.Fatalf("unexpected authorized diff %#v, %s", lines, reason)
	}
	for _, input := range []struct {
		observed []byte
		original []byte
	}{{nil, before}, {b[:], before}, {a[:], []byte("changed bytes")}} {
		lines, reason := terminalConfigTextDiff(input.observed, a[:], b[:], input.original, after)
		if len(lines) > 0 || reason == "" {
			t.Fatal("diff exposed unverified material")
		}
	}
}

func TestTerminalConfigReferencedArtifactBoundsAndTargetACL(t *testing.T) {
	root := t.TempDir()
	t.Setenv("FILE_STORAGE_DIR", root)
	d := exactConfigTestBytes()
	f := &store.File{FileID: uuid.NewString(), FileName: "sample.JSON",
		ScopeMode: store.FileRestricted, ScopeKey: "site", ScopeValue: "a"}
	f.StoragePath = filepath.Join(root, f.FileID+".json")
	f.Purpose = store.FilePurposeBusinessConfig
	if !configArtifactCovers(f, map[string]string{"site": "a"}) || configArtifactCovers(f, map[string]string{"site": "b"}) {
		t.Fatal("target partition ACL not enforced")
	}
	for _, extra := range []string{"", " "} {
		body := []byte(d + extra)
		hash := sha256.Sum256(body)
		f.FileSize, f.SHA256 = int64(len(body)), hex.EncodeToString(hash[:])
		if err := os.WriteFile(f.StoragePath, body, 0600); err != nil {
			t.Fatal(err)
		}
		_, err := readConfigArtifact(f, "settings.json")
		if extra == "" && err != nil || extra != "" && !errors.Is(err, errConfigSize) {
			t.Fatalf("reference boundary %d: %v", len(body), err)
		}
	}
	f.FileSize = TerminalConfigMaxContent
	if err := os.WriteFile(f.StoragePath, []byte(d), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readConfigArtifact(f, "settings.json"); !errors.Is(err, errConfigDigest) {
		t.Fatalf("stored digest forgery accepted: %v", err)
	}
}

func TestTerminalConfigCatalogPrivateUpload(t *testing.T) {
	root := t.TempDir()
	t.Setenv("FILE_STORAGE_DIR", root)
	st := newDashboardReleaseStore(t)
	cookies := dashboardReleaseTestSessions(t, st)
	h := phase1FileFixture(t, st)
	fields := map[string]string{"purpose": store.FilePurposeBusinessConfig, "platform": "linux",
		"scope_mode": store.FileRestricted, "scope_key": fileACLKey, "scope_value": "A"}
	const filename = "boundary.json"
	content := exactConfigTestBytes()
	send := func(body string) *httptest.ResponseRecorder {
		return fileACLSend(h, phase1ArtifactUploadBytes(t, cookies["operator"], filename, fields, body))
	}
	uploaded := phase1DecodeResponse(t, send(content), http.StatusCreated)
	id, _ := uploaded["file_id"].(string)
	if id == "" {
		t.Fatal("upload did not return an ID")
	}
	f, err := st.GetFileByID(id)
	if err != nil || f == nil {
		t.Fatalf("get private artifact: %v", err)
	}
	mode, err := os.Stat(f.StoragePath)
	if err != nil || mode.Mode().Perm() != 0600 || f.HTTPURL != "" || f.StorageMode != store.FileStorageConfigPrivate {
		t.Fatalf("unexpected private storage: %v", err)
	}
	got, err := readConfigArtifact(f, filename)
	if err != nil || string(got) != content {
		t.Fatalf("read private artifact: %v", err)
	}
	p001Status(t, send(content+" "), http.StatusRequestEntityTooLarge)
	p001Status(t, send(`{"setting":1,"setting":2}`), http.StatusBadRequest)
	for _, action := range []string{"download", "torrent"} {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+id+"/"+action, nil)
		p001Status(t, fileACLSend(h, request), http.StatusNotFound)
	}
}

func TestTerminalConfigPrivateArtifactManagementIsolation(t *testing.T) {
	f, h, _ := stage3Fixture(t, false, false)
	cookies := stage3Cookies(t, f.store)
	content := []byte(`{"fixture":"private-content"}`)
	path := filepath.Join(t.TempDir(), "fixture.json")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}

	addFile := func(purpose, mode string) string {
		t.Helper()
		id := uuid.NewString()
		err := f.store.CreateFile(&store.File{
			FileID: id, FileName: "fixture.json", FileType: "system", FileSize: int64(len(content)),
			StorageMode: mode, StoragePath: path, ScopeMode: store.FileGlobalShared,
			OwnerUserID: "stage3-admin", FileMetadata: store.FileMetadata{Purpose: purpose},
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	download := func(role, id string) *httptest.ResponseRecorder {
		return fileACLSend(h, dashboardReleaseRequest(http.MethodGet,
			consoleCatalogPrefix+"file-download?file_id="+id, "", cookies[role]))
	}

	ordinary := addFile("", "local")
	p001Status(t, download("viewer", ordinary), http.StatusOK)
	for _, tc := range []struct {
		name    string
		purpose string
		mode    string
	}{
		{name: "business purpose", purpose: store.FilePurposeBusinessConfig, mode: "local"},
		{name: "private storage", mode: store.FileStorageConfigPrivate},
		{name: "both markers", purpose: store.FilePurposeBusinessConfig, mode: store.FileStorageConfigPrivate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := addFile(tc.purpose, tc.mode)
			for _, role := range []string{"viewer", "operator", "admin"} {
				w := download(role, id)
				p001Status(t, w, http.StatusNotFound)
				if !strings.Contains(w.Body.String(), "FILE_NOT_FOUND") || strings.Contains(w.Body.String(), string(content)) {
					t.Fatalf("private artifact response for %s: %s", role, w.Body.String())
				}
			}
			w := fileACLSend(h, dashboardReleaseRequest(http.MethodPost, "/api/v1/ops/bootstrap-links",
				`{"installer_key_id":"synthetic-stage3-key","file_id":"`+id+`"}`, cookies["admin"]))
			p001Status(t, w, http.StatusNotFound)
		})
	}

	before, err := f.store.GetFileByID(ordinary)
	if err != nil {
		t.Fatal(err)
	}
	w := fileACLSend(h, phase1ArtifactPatch(cookies["admin"], ordinary, `{"purpose":"business_config"}`))
	p001Status(t, w, http.StatusForbidden)
	after, err := f.store.GetFileByID(ordinary)
	if err != nil {
		t.Fatal(err)
	}
	if after.Purpose != before.Purpose || after.ScopeMode != before.ScopeMode ||
		after.StorageMode != before.StorageMode || !after.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatal("denied reclassification changed the public catalog record")
	}
}

func TestTerminalConfigProtectedRoutesAndDedicatedDeepLink(t *testing.T) {
	st := store.NewMockStore()
	srv := NewServer(st, NewConnectionManager(), "")
	srv.EnableUnifiedDashboard()
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), st))
	for _, target := range []string{terminalConfigPath, terminalConfigPath + "/options", terminalConfigPath + "/previews/" + uuid.NewString()} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("Authorization", "Bearer synthetic-not-a-human-cookie")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d", target, w.Code)
		}
	}
	id := uuid.NewString()
	for _, bad := range []string{
		"view=release&tab=config&task_id=" + id, "view=release&tab=software&config_task_id=" + id,
		"view=release&tab=config&config_task_id=00000000-0000-0000-0000-000000000000", "view=release&tab=config&config_page=0",
	} {
		if _, ok := parseConsolePageRoute(bad); ok {
			t.Fatalf("cross-slice link unexpectedly accepted: %s", bad)
		}
	}
	if _, ok := parseConsolePageRoute("view=release&tab=config&config_task_id=" + id + "&config_kind=business_config&config_page=2"); !ok {
		t.Fatal("valid dedicated config link rejected")
	}
}
