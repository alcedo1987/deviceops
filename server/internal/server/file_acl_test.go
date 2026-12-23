package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

const fileACLKey = "file-acl-partition"

type fileACLReleaseMock struct {
	*store.MockStore
	tasks   map[string]*store.ReleaseTask
	batches map[string][]*store.ReleaseBatch
	members map[string][]*store.ReleaseBatchDevice
	seedIDs []string
}

func (s *fileACLReleaseMock) CreateReleaseTask(task *store.ReleaseTask) error {
	s.tasks[task.TaskID] = task
	return nil
}
func (s *fileACLReleaseMock) GetReleaseTask(id string) (*store.ReleaseTask, error) {
	return s.tasks[id], nil
}
func (s *fileACLReleaseMock) CreateReleaseBatches(id string, rows []*store.ReleaseBatch) error {
	s.batches[id] = rows
	return nil
}
func (s *fileACLReleaseMock) GetReleaseBatches(id string) ([]*store.ReleaseBatch, error) {
	return s.batches[id], nil
}
func (s *fileACLReleaseMock) CreateReleaseBatchDevices(batchID string, ids []string, fileID string) error {
	for _, id := range ids {
		s.members[batchID] = append(s.members[batchID], &store.ReleaseBatchDevice{DeviceID: id, FileID: fileID})
	}
	return nil
}
func (s *fileACLReleaseMock) GetReleaseBatchDevices(batchID, _ string, _, _ int) ([]*store.ReleaseBatchDevice, int, error) {
	return s.members[batchID], len(s.members[batchID]), nil
}
func (s *fileACLReleaseMock) FindSuperSeeds(store.ReleaseTarget) ([]string, error) {
	return s.seedIDs, nil
}

func fileACLSetup(t *testing.T, st store.Store, a, b string) map[string]string {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.UpsertLabelKey(ctx, store.LabelKey{Key: fileACLKey, Kind: store.LabelKindDimension, Controlled: true}))
	for _, value := range []string{"A", "B"} {
		must(st.UpsertLabelValue(ctx, store.LabelValue{Key: fileACLKey, Value: value}))
	}
	must(st.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: a, Key: fileACLKey, Value: "A", Source: store.LabelSourceManual}))
	must(st.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: b, Key: fileACLKey, Value: "B", Source: store.LabelSourceManual}))
	tokens := make(map[string]string)
	for _, c := range []struct {
		id, role string
		grants   []string
	}{
		{"opA", "operator", []string{"A"}},
		{"opB", "operator", []string{"B"}},
		{"multi", "operator", []string{"A", "B"}},
		{"wildcard", "operator", []string{""}},
		{"viewerA", "viewer", []string{"A"}},
		{"global", "admin", nil},
		{"empty", "operator", nil},
		{"expired", "operator", []string{"A"}},
		{"service", "viewer", []string{"A"}},
	} {
		u := store.User{ID: "acl-" + c.id, Username: "acl-" + c.id, Role: c.role}
		if c.id == "global" {
			u.ScopeMode = store.ScopeGlobal
		}
		raw := "fixture-file-acl-" + c.id
		digest := hashBearerToken(raw)
		if c.id == "service" {
			u.PrincipalKind, u.ServiceTarget = store.PrincipalService, a
			raw = serviceTokenPrefix + strings.Repeat("a", 64)
			digest = hashServiceToken(raw)
		}
		must(st.CreateUser(u))
		for _, value := range c.grants {
			must(st.UpsertUserLabelGrant(store.UserLabelGrant{UserID: u.ID, Key: fileACLKey, Value: value}))
		}
		expiry := time.Now().Add(time.Hour)
		if c.id == "expired" {
			expiry = time.Now().Add(-time.Hour)
		}
		must(st.CreateToken(store.AuthToken{UserID: u.ID, TokenHash: digest, ExpiresAt: expiry}))
		tokens[c.id] = raw
	}
	raw := dashboardShareTokenPrefix + strings.Repeat("b", 64)
	must(st.CreateToken(store.AuthToken{UserID: "acl-global", TokenHash: hashDashboardShareToken(raw),
		ExpiresAt: time.Now().Add(time.Hour), ShareScope: &store.ShareScope{Path: "/dashboard", Global: true}}))
	tokens["share"] = raw
	return tokens
}

// A real named synthetic browser session, not a Bearer or share cookie.
func fileACLBrowserCookie(t *testing.T, st store.Store, role string) *http.Cookie {
	t.Helper()
	raw := fmt.Sprintf("%064x", time.Now().UnixNano())
	token := store.AuthToken{UserID: "acl-" + role, TokenHash: hashDashboardAuthToken(raw), ExpiresAt: time.Now().Add(time.Hour), SessionKind: store.AuthSessionBrowser}
	if err := st.CreateToken(token); err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: dashboardAuthCookieName, Value: raw}
}
func fileACLDashboardDraft(h http.Handler, c *http.Cookie, body string) *httptest.ResponseRecorder {
	return fileACLSend(h, dashboardReleaseRequest(http.MethodPost, dashboardReleaseCreatePath, body, c))
}

func fileACLUpload(t *testing.T, name, typ, mode, key, value, bearer string) *http.Request {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for k, v := range map[string]string{"file_type": typ, "scope_mode": mode, "scope_key": key, "scope_value": value} {
		if v != "" {
			if err := form.WriteField(k, v); err != nil {
				t.Fatal(err)
			}
		}
	}
	part, err := form.CreateFormFile("file", name)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(part, "synthetic-artifact-bytes")
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/files/upload", &body)
	r.Header.Set("Content-Type", form.FormDataContentType())
	r.Header.Set("X-Upload-By", "ignored-for-owner")
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	return r
}

func fileACLSend(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func fileACLReleaseBody(file, targetType, target string) string {
	raw, _ := json.Marshal(map[string]any{
		"name": "synthetic fixture", "file_id": file, "file_type": "apk",
		"batch_size": 1, "target": map[string]string{"type": targetType, "value": target},
	})
	return string(raw)
}

func fileACLResponseID(t *testing.T, w *httptest.ResponseRecorder, field string) string {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &fields); err != nil {
		t.Fatal(err)
	}
	var value string
	if err := json.Unmarshal(fields[field], &value); err != nil || value == "" {
		t.Fatalf("missing %s in %s", field, w.Body)
	}
	return value
}

func TestFileACLHTTPMatrix(t *testing.T) {
	base := p001New(t)
	st := &fileACLReleaseMock{MockStore: base.st, tasks: map[string]*store.ReleaseTask{},
		batches: map[string][]*store.ReleaseBatch{}, members: map[string][]*store.ReleaseBatchDevice{}}
	token := fileACLSetup(t, st, base.idA, base.idB)
	dir := t.TempDir()
	t.Setenv("FILE_STORAGE_DIR", dir)
	h := AuthMiddleware(SetupRouter(NewServer(st, nil, "http://deviceops.test")), st)

	for _, tc := range []struct {
		name, role string
		want       int
	}{
		{"anonymous", "", 401}, {"expired", "expired", 401}, {"viewer", "viewerA", 403},
		{"share-bearer", "share", 401}, {"share-cookie", "", 403}, {"service", "service", 403}, {"empty", "empty", 403},
	} {
		t.Run("upload/"+tc.name, func(t *testing.T) {
			r := fileACLUpload(t, "file.apk", "apk", "restricted", fileACLKey, "A", token[tc.role])
			if tc.name == "share-cookie" {
				r.AddCookie(&http.Cookie{Name: dashboardCookieName, Value: token["share"]})
			}
			p001Status(t, fileACLSend(h, r), tc.want)
		})
	}
	for _, tc := range []struct {
		id, token, cookie string
		want              int
	}{
		{"anonymous", "", "", 401}, {"expired", token["expired"], "", 401},
		{"share-bearer", token["share"], "", 401}, {"share-cookie", "", token["share"], 403},
		{"service", token["service"], "", 403}, {"empty", token["empty"], "", 403},
	} {
		t.Run("read-and-release/"+tc.id, func(t *testing.T) {
			headers := map[string]string{}
			if tc.cookie != "" {
				headers["Cookie"] = dashboardCookieName + "=" + tc.cookie
			}
			for _, path := range []string{"/api/v1/files", "/api/v1/files/unknown"} {
				p001Status(t, p001Request(h, "GET", path, tc.token, "", headers), tc.want)
			}
			p001Status(t, p001Request(h, "POST", "/api/v1/releases", tc.token, "{}", headers), 403)
		})
	}

	for _, tc := range []struct {
		name, filename, fileType, role, mode, value string
		want                                        int
	}{
		{"other-partition", "file.apk", "apk", "opA", "restricted", "B", 403},
		{"undeclared", "file.apk", "apk", "opA", "", "", 403},
		{"unauthorized-shared", "file.apk", "apk", "opA", "global_shared", "", 403},
		{"unknown-mode", "file.apk", "apk", "global", "public", "", 400},
		{"unknown-dictionary-value", "file.apk", "apk", "wildcard", "restricted", "Z", 400},
		{"missing-value", "file.apk", "apk", "opA", "restricted", "", 400},
		{"type-mismatch", "payload.exe", "apk", "global", "", "", 400},
		{"unsafe-extent", "archive.zip%0a", "system", "global", "", "", 400},
		{"backslash-name", `..\file.apk`, "apk", "global", "", "", 400},
	} {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			key := fileACLKey
			if tc.mode != "restricted" {
				key = ""
			}
			r := fileACLUpload(t, tc.filename, tc.fileType, tc.mode, key, tc.value, token[tc.role])
			p001Status(t, fileACLSend(h, r), tc.want)
		})
	}
	t.Run("size-limit", func(t *testing.T) {
		r := fileACLUpload(t, "large.apk", "apk", "restricted", fileACLKey, "A", token["opA"])
		r.ContentLength = maxUploadFileBytes + (1 << 20) + 1
		p001Status(t, fileACLSend(h, r), 413)
	})

	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("denied writes left artifacts: %d, %v", len(entries), err)
	}

	upload := func(role, name, typ, mode, value string) string {
		t.Helper()
		var key string
		if mode == "restricted" {
			key = fileACLKey
		}
		w := fileACLSend(h, fileACLUpload(t, name, typ, mode, key, value, token[role]))
		p001Status(t, w, 201)
		id := fileACLResponseID(t, w, "file_id")
		if _, err := uuid.Parse(id); err != nil {
			t.Fatal(err)
		}
		f, err := st.GetFileByID(id)
		if err != nil || f.OwnerUserID != "acl-"+role || f.CreatedBy != "acl-"+role ||
			filepath.Dir(f.StoragePath) != dir || !strings.HasPrefix(filepath.Base(f.StoragePath), id) ||
			f.ScopeValue != value || f.ScopeKey != key {
			t.Fatalf("unexpected persisted metadata %v, %v", f, err)
		}
		return id
	}
	privateA := upload("opA", "tenant-A.apk", "apk", "restricted", "A")
	privateB := upload("global", "tenant-B.apk", "apk", "restricted", "B")
	shared := upload("global", "shared.apk", "apk", "global_shared", "")
	legacy := upload("global", "legacy.apk", "apk", "", "")
	otherType := upload("multi", "tenant-A.bin", "system", "restricted", "A")
	global, _ := st.GetFileByID(legacy)
	if global.CatalogMode() != store.FileLegacyGlobal {
		t.Fatal("omitted scope must never publish a shared file")
	}
	for _, tc := range []struct {
		role string
		ids  []string
	}{
		{"opA", []string{shared, privateA}}, {"viewerA", []string{shared, privateA}}, {"opB", []string{shared, privateB}},
		{"multi", []string{shared, privateB, privateA}}, {"wildcard", []string{shared, privateB, privateA}},
		{"global", []string{legacy, shared, privateB, privateA}},
	} {
		t.Run("pagination/"+tc.role, func(t *testing.T) {
			for page := 1; page <= len(tc.ids)+1; page++ {
				path := fmt.Sprintf("/api/v1/files?file_type=apk&page_size=1&page=%d", page)
				w := p001Request(h, "GET", path, token[tc.role], "", nil)
				p001Status(t, w, 200)
				var d struct {
					Total int                      `json:"total"`
					Files []map[string]interface{} `json:"files"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil || d.Total != len(tc.ids) || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("visibility/page mismatch: %s", w.Body)
				}
				if page <= len(tc.ids) {
					if len(d.Files) != 1 || d.Files[0]["file_id"] != tc.ids[page-1] || strings.Contains(w.Body.String(), dir) {
						t.Fatal(w.Body.String())
					}
				} else if len(d.Files) != 0 {
					t.Fatal(w.Body.String())
				}
			}
		})
	}
	own := p001Request(h, "GET", "/api/v1/files/"+privateA, token["viewerA"], "", nil)
	p001Status(t, own, 200)
	if strings.Contains(own.Body.String(), dir) || own.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("restricted detail returned a host path or cacheable body")
	}
	absent := p001Request(h, "GET", "/api/v1/files/missing", token["opA"], "", nil)
	p001Status(t, absent, 404)
	for _, id := range []string{privateB, legacy} {
		denied := p001Request(h, "GET", "/api/v1/files/"+id, token["opA"], "", nil)
		p001Status(t, denied, 404)
		if denied.Body.String() != absent.Body.String() {
			t.Fatal("invisible file leaks metadata")
		}
	}

	for _, tc := range []struct {
		name, role, file, target string
		seeds                    []string
		want                     int
	}{
		{"own", "opA", privateA, base.idA, nil, 201},
		{"outside-scope", "opA", privateA, base.idB, nil, 403},
		{"outside-file-partition", "multi", privateA, base.idB, nil, 403},
		{"global-file-partition", "global", privateA, base.idB, nil, 403},
		{"whole-target-rejected", "multi", privateA, base.idA + "," + base.idB, nil, 403},
		{"other-file", "opA", privateB, base.idA, nil, 404},
		{"historic-file", "opA", legacy, base.idA, nil, 404},
		{"historic-global", "global", legacy, base.idA + "," + base.idB, nil, 201},
		{"shared-within-scope", "multi", shared, base.idA + "," + base.idB, nil, 201},
		{"shared-wrong-target-scope", "opA", shared, base.idB, nil, 403},
		{"seed-outside-scope", "opA", shared, base.idA, []string{base.idB}, 403},
		{"seed-wrong-partition", "multi", privateA, base.idA, []string{base.idB}, 403},
		{"unknown-device", "global", shared, "missing-device", nil, 403},
		{"file-type-conflict", "opA", otherType, base.idA, nil, 400},
	} {
		t.Run("release/"+tc.name, func(t *testing.T) {
			st.seedIDs = tc.seeds
			before := [3]int{len(st.tasks), len(st.batches), len(st.members)}
			body := fileACLReleaseBody(tc.file, "ids", tc.target)
			p001Status(t, p001Request(h, "POST", "/api/v1/releases", token[tc.role], body, nil), 403)
			w := fileACLDashboardDraft(h, fileACLBrowserCookie(t, st, tc.role), body)
			p001Status(t, w, tc.want)
			after := [3]int{len(st.tasks), len(st.batches), len(st.members)}
			if tc.want != 201 && before != after {
				t.Fatalf("denied release changed rows: %v -> %v", before, after)
			}
		})
	}
	st.seedIDs = nil
	p001Status(t, p001Request(h, "GET", "/api/v1/files/"+privateB+"/download", "", "", nil), 200)
	p001Status(t, p001Request(h, "GET", "/api/v1/files/"+privateB+"/download", token["service"], "", nil), 403)
	p001Status(t, p001Request(h, "POST", "/api/v1/ops/bootstrap-links", token["global"],
		fmt.Sprintf(`{"installer_key_id":"fixture","file_id":%q}`, privateA), nil), 403)

	if err := st.DeleteDeviceLabel(t.Context(), base.idA, fileACLKey); err != nil {
		t.Fatal(err)
	}
	for id, task := range st.tasks {
		if task.FileID == privateA {
			p001Status(t, p001Request(h, "GET", "/api/v1/releases/"+id, token["global"], "", nil), 404)
		}
	}
	if err := st.DeleteUserLabelGrant("acl-opA", fileACLKey, "A"); err != nil {
		t.Fatal(err)
	}
	p001Status(t, p001Request(h, "GET", "/api/v1/files", token["opA"], "", nil), 403)
	if err := st.DeleteLabelValue(t.Context(), fileACLKey, "A"); err != nil {
		t.Fatal(err)
	}
	w := p001Request(h, "GET", "/api/v1/files?page_size=20", token["viewerA"], "", nil)
	p001Status(t, w, 200)
	if !strings.Contains(w.Body.String(), shared) || slices.ContainsFunc([]string{privateA, otherType}, func(id string) bool {
		return strings.Contains(w.Body.String(), id)
	}) {
		t.Fatal(w.Body.String())
	}
	p001Status(t, p001Request(h, "GET", "/api/v1/files/"+privateA, token["viewerA"], "", nil), 404)
}
