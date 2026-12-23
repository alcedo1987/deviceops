package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

const (
	dashboardReleaseDeviceA  = "DEV-001"
	dashboardReleaseDeviceA2 = "DEV-002"
	dashboardReleaseDeviceB  = "DEV-011"
	dashboardReleaseFileA    = "demo-release-file-a"
	dashboardReleaseFileB    = "demo-release-file-b"
	dashboardReleaseShared   = "demo-release-file-shared"
	dashboardReleasePrivate  = "demo-release-file-private"
)

type dashboardReleaseStore struct {
	*fileACLReleaseMock
	catalogErr   error
	catalogCalls atomic.Int32
	prefetches   int
	commands     int
}

func (s *dashboardReleaseStore) ListFilesForScope(ctx context.Context, scope store.FileCatalogScope, fileType string, page, size int) ([]*store.File, int, error) {
	s.catalogCalls.Add(1)
	if s.catalogErr != nil {
		return nil, 0, s.catalogErr
	}
	return s.MockStore.ListFilesForScope(ctx, scope, fileType, page, size)
}

func (s *dashboardReleaseStore) CreateReleaseDraft(_ context.Context, task *store.ReleaseTask, batches []*store.ReleaseBatch, members map[string][]string) error {
	task.CreatedAt = time.Now()
	task.UpdatedAt = task.CreatedAt
	s.tasks[task.TaskID] = task
	s.batches[task.TaskID] = batches
	for _, batch := range batches {
		for _, id := range members[batch.BatchID] {
			row := &store.ReleaseBatchDevice{BatchID: batch.BatchID, DeviceID: id, FileID: task.FileID, Status: "pending"}
			s.members[batch.BatchID] = append(s.members[batch.BatchID], row)
		}
	}
	return nil
}

func (s *dashboardReleaseStore) ListReleaseTasks(status string, page, size int) ([]*store.ReleaseTask, int, error) {
	var rows []*store.ReleaseTask
	for _, row := range s.tasks {
		if status == "" || row.Status == status {
			rows = append(rows, row)
		}
	}
	slices.SortFunc(rows, func(a, b *store.ReleaseTask) int { return b.CreatedAt.Compare(a.CreatedAt) })
	total := len(rows)
	start := min((page-1)*size, total)
	return rows[start:min(start+size, total)], total, nil
}

func (s *dashboardReleaseStore) FilterSuperSeedsByLanAffinity(_ context.Context, _ string, _ []string) ([]string, error) {
	s.prefetches++
	return nil, errors.New("unexpected seed prefetch")
}

func (s *dashboardReleaseStore) CreateCommand(_ device.Command) error {
	s.commands++
	return errors.New("unexpected device command")
}

func newDashboardReleaseStore(t *testing.T) *dashboardReleaseStore {
	t.Helper()
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	st := &dashboardReleaseStore{fileACLReleaseMock: &fileACLReleaseMock{
		MockStore: store.NewMockStore(), tasks: make(map[string]*store.ReleaseTask),
		batches: make(map[string][]*store.ReleaseBatch), members: make(map[string][]*store.ReleaseBatchDevice),
		seedIDs: []string{dashboardReleaseDeviceA},
	}}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.UpsertLabelKey(t.Context(), store.LabelKey{Key: fileACLKey, Kind: store.LabelKindDimension, Controlled: true}))
	for _, value := range []string{"A", "B"} {
		must(st.UpsertLabelValue(t.Context(), store.LabelValue{Key: fileACLKey, Value: value}))
	}
	for _, d := range []struct{ id, partition string }{
		{dashboardReleaseDeviceA, "A"}, {dashboardReleaseDeviceA2, "A"}, {dashboardReleaseDeviceB, "B"},
	} {
		must(st.UpdateDeviceStatus(d.id, device.StatusOnline))
		must(st.UpsertDeviceLabel(t.Context(), store.DeviceLabel{DeviceID: d.id, Key: fileACLKey, Value: d.partition, Source: store.LabelSourceManual}))
	}
	must(st.AddDeviceTag(t.Context(), store.DeviceTag{DeviceID: dashboardReleaseDeviceA, Tag: "demo-release-tag"}))
	for _, f := range []store.File{
		{FileID: dashboardReleaseFileA, FileName: "分区 A 合成安装包.zip", FileType: "windows_app", ScopeMode: store.FileRestricted, ScopeKey: fileACLKey, ScopeValue: "A"},
		{FileID: dashboardReleaseFileB, FileName: "分区 B 合成安装包.apk", FileType: "apk", ScopeMode: store.FileRestricted, ScopeKey: fileACLKey, ScopeValue: "B"},
		{FileID: dashboardReleaseShared, FileName: "全局共享合成包.apk", FileType: "apk", ScopeMode: store.FileGlobalShared},
		{FileID: dashboardReleasePrivate, FileName: "全局私有合成包.apk", FileType: "apk", ScopeMode: store.FileLegacyGlobal},
	} {
		f.FileSize = 12345
		f.OwnerUserID = "demo-release-admin"
		f.StoragePath = "/synthetic/private/storage"
		f.TorrentPath = "/synthetic/private/torrent"
		must(st.CreateFile(&f))
	}
	return st
}

func dashboardReleaseTestUser(t *testing.T, st store.Store, u store.User, grant string) {
	t.Helper()
	u.ID = u.Username
	if err := st.CreateUser(u); err != nil {
		t.Fatal(err)
	}
	if grant != "" {
		if err := st.UpsertUserLabelGrant(store.UserLabelGrant{UserID: u.ID, Key: fileACLKey, Value: grant}); err != nil {
			t.Fatal(err)
		}
	}
}

func dashboardReleaseTestSessions(t *testing.T, st store.Store) map[string]*http.Cookie {
	t.Helper()
	cookies := make(map[string]*http.Cookie)
	now := time.Now()
	for _, account := range []struct{ name, role, mode, grant string }{
		{"admin", "admin", store.ScopeGlobal, ""},
		{"operator", "operator", store.ScopeRestricted, "A"},
		{"viewer", "viewer", store.ScopeRestricted, "A"},
		{"ungranted", "operator", store.ScopeRestricted, ""},
	} {
		dashboardReleaseTestUser(t, st, store.User{Username: "fixture-release-" + account.name, Role: account.role, ScopeMode: account.mode}, account.grant)
		raw := "synthetic-release-session-" + account.name
		if err := st.CreateToken(store.AuthToken{TokenHash: hashDashboardAuthToken(raw), UserID: "fixture-release-" + account.name, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		cookies[account.name] = &http.Cookie{Name: dashboardAuthCookieName, Value: raw}
	}
	tokens := []struct {
		name, cookie, raw, hash string
		expiry                  time.Time
		scope                   *store.ShareScope
	}{
		{"expired", dashboardAuthCookieName, "synthetic-release-expired", hashDashboardAuthToken("synthetic-release-expired"), now.Add(-time.Hour), nil},
		{"share", dashboardCookieName, dashboardShareTokenPrefix + strings.Repeat("e", 64), hashDashboardShareToken(dashboardShareTokenPrefix + strings.Repeat("e", 64)), now.Add(time.Hour), &store.ShareScope{Path: "/dashboard/", Global: true}},
	}
	for _, tok := range tokens {
		if err := st.CreateToken(store.AuthToken{TokenHash: tok.hash, UserID: "fixture-release-admin", ExpiresAt: tok.expiry, ShareScope: tok.scope}); err != nil {
			t.Fatal(err)
		}
		cookies[tok.name] = &http.Cookie{Name: tok.cookie, Value: tok.raw}
	}
	return cookies
}

func dashboardReleaseRequest(method, path, body string, cookie *http.Cookie) *http.Request {
	r := httptest.NewRequest(method, "http://dashboard.test"+path, strings.NewReader(body))
	if method == http.MethodPost {
		r.Header.Set("Origin", "http://dashboard.test")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	return r
}

func dashboardReleaseBody(file, fileType, targetType, target string) string {
	return fmt.Sprintf(`{"name":"草稿测试","description":"synthetic draft","file_id":%q,"file_type":%q,"target":{"type":%q,"value":%q},"batch_size":1,"batch_interval_minutes":9}`, file, fileType, targetType, target)
}

func TestDashboardReleaseCatalog(t *testing.T) {
	st := newDashboardReleaseStore(t)
	cookies := dashboardReleaseTestSessions(t, st)
	h := AuthMiddleware(SetupRouter(NewServer(st, nil, "http://dashboard.test")), st)
	for _, tc := range []struct {
		account string
		allowed []string
	}{
		{"admin", []string{dashboardReleaseFileA, dashboardReleaseFileB, dashboardReleaseShared, dashboardReleasePrivate}},
		{"operator", []string{dashboardReleaseFileA, dashboardReleaseShared}},
		{"viewer", nil},
		{"share", nil},
	} {
		t.Run(tc.account, func(t *testing.T) {
			for _, data := range []bool{false, true} {
				calls := st.catalogCalls.Load()
				r := dashboardReleaseRequest(http.MethodGet, "/dashboard/", "", cookies[tc.account])
				if data {
					r.Header.Set("Accept", boardMedia)
				}
				w := fileACLSend(h, r)
				if tc.account == "share" {
					p001Status(t, w, http.StatusUnauthorized)
					if st.catalogCalls.Load() != calls {
						t.Fatal("untracked share reached the release catalog")
					}
					continue
				}
				p001Status(t, w, http.StatusOK)
				body := w.Body.String()
				readOnly := tc.allowed == nil
				if w.Header().Get("Cache-Control") != "no-store" || strings.Contains(body, "/synthetic/private/") {
					t.Fatal("cache or path leak")
				}
				if !data {
					if !strings.Contains(body, "/ui/board.js") || strings.Contains(body, "file_id") {
						t.Fatal("unexpected board document")
					}
					continue
				}
				if strings.Contains(body, `"CanWrite":true`) == readOnly {
					t.Fatal("wrong create permission")
				}
				for _, id := range []string{dashboardReleaseFileA, dashboardReleaseFileB, dashboardReleaseShared, dashboardReleasePrivate} {
					if strings.Contains(body, `"file_id":"`+id+`"`) != slices.Contains(tc.allowed, id) {
						t.Fatalf("unexpected visibility for %s", id)
					}
				}
				if queried := st.catalogCalls.Load() != calls; queried == readOnly {
					t.Fatalf("unexpected catalog lookup for %s", tc.account)
				}
			}
		})
	}
	r := dashboardReleaseRequest(http.MethodGet, "/dashboard/", "", cookies["operator"])
	r.Header.Set("Accept", boardMedia)
	st.catalogErr = errors.New("/synthetic/private/catalog-error")
	w := fileACLSend(h, r)
	p001Status(t, w, http.StatusOK)
	if body := w.Body.String(); !strings.Contains(body, `"FilesUnavailable":true`) || !strings.Contains(body, `"Tasks":[]`) || strings.Contains(body, st.catalogErr.Error()) {
		t.Fatal("catalog failure did not degrade safely")
	}
	withoutCatalog := struct {
		store.Store
		store.ScopeAuthority
	}{st, st}
	h = AuthMiddleware(SetupRouter(NewServer(withoutCatalog, nil, "http://dashboard.test")), withoutCatalog)
	w = fileACLSend(h, r)
	p001Status(t, w, http.StatusServiceUnavailable)
	if strings.Contains(w.Body.String(), dashboardReleasePrivate) {
		t.Fatal("unverifiable authority exposed the private catalog")
	}
	w = httptest.NewRecorder()
	serveBoard(w, r, "任务列表", "tasks", boardTasks(dashboardTasksData{CanWrite: true}))
	if body := w.Body.String(); !strings.Contains(body, `"Files":null`) || !strings.Contains(body, `"FilesUnavailable":false`) {
		t.Fatal("empty catalog indistinguishable from an unavailable catalog")
	}
}

func TestDashboardReleaseCreate(t *testing.T) {
	st := newDashboardReleaseStore(t)
	cookies := dashboardReleaseTestSessions(t, st)
	h := AuthMiddleware(SetupRouter(NewServer(st, nil, "http://dashboard.test")), st)
	body := dashboardReleaseBody(dashboardReleaseFileA, "windows_app", "ids", dashboardReleaseDeviceA)
	for _, tc := range []struct {
		name, account, body, code string
		edit                      func(*http.Request)
		status                    int
	}{
		{name: "anonymous", code: "UNAUTHORIZED", status: 401},
		{name: "expired", account: "expired", code: "UNAUTHORIZED", status: 401},
		{name: "viewer", account: "viewer", code: "FORBIDDEN", status: 403},
		{name: "ungranted", account: "ungranted", code: "FORBIDDEN", status: 403},
		{name: "share", account: "share", code: "FORBIDDEN", status: 403},
		{name: "cross-origin", account: "operator", code: "CROSS_ORIGIN", status: 403, edit: func(r *http.Request) { r.Header.Set("Origin", "http://other.test") }},
		{name: "duplicate-origin", account: "operator", code: "CROSS_ORIGIN", status: 403, edit: func(r *http.Request) { r.Header.Add("Origin", "http://dashboard.test") }},
		{name: "null-origin", account: "operator", code: "CROSS_ORIGIN", status: 403, edit: func(r *http.Request) { r.Header.Set("Origin", "null") }},
		{name: "cross-site", account: "operator", code: "CROSS_ORIGIN", status: 403, edit: func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }},
		{name: "missing-fetch-site", account: "operator", code: "CROSS_ORIGIN", status: 403, edit: func(r *http.Request) { r.Header.Del("Sec-Fetch-Site") }},
		{name: "other-partition-file", account: "operator", body: dashboardReleaseBody(dashboardReleaseFileB, "apk", "ids", dashboardReleaseDeviceA), code: "FILE_NOT_FOUND", status: 404},
		{name: "global-private-file", account: "operator", body: dashboardReleaseBody(dashboardReleasePrivate, "apk", "ids", dashboardReleaseDeviceA), code: "FILE_NOT_FOUND", status: 404},
		{name: "missing-file", account: "operator", body: dashboardReleaseBody("missing:file", "apk", "ids", dashboardReleaseDeviceA), code: "FILE_NOT_FOUND", status: 404},
		{name: "forged-file-type", account: "operator", body: dashboardReleaseBody(dashboardReleaseFileA, "apk", "ids", dashboardReleaseDeviceA), code: "INVALID_FILE_TYPE", status: 400},
		{name: "mixed-targets", account: "operator", body: dashboardReleaseBody(dashboardReleaseShared, "apk", "ids", dashboardReleaseDeviceA+","+dashboardReleaseDeviceB), code: "FORBIDDEN", status: 403},
		{name: "file-partition-even-for-admin", account: "admin", body: dashboardReleaseBody(dashboardReleaseFileA, "windows_app", "ids", dashboardReleaseDeviceB), code: "FORBIDDEN", status: 403},
		{name: "all-outside-operator-scope", account: "operator", body: dashboardReleaseBody(dashboardReleaseShared, "apk", "all", ""), code: "FORBIDDEN", status: 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := tc.body
			if payload == "" {
				payload = body
			}
			r := dashboardReleaseRequest(http.MethodPost, dashboardReleaseCreatePath, payload, cookies[tc.account])
			if tc.edit != nil {
				tc.edit(r)
			}
			w := fileACLSend(h, r)
			p001Status(t, w, tc.status)
			if code := fileACLResponseID(t, w, "error"); code != tc.code || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("unexpected rejection: %s, headers: %v", w.Body, w.Header())
			}
		})
	}

	st.seedIDs = []string{dashboardReleaseDeviceA, dashboardReleaseDeviceB}
	w := fileACLSend(h, dashboardReleaseRequest(http.MethodPost, dashboardReleaseCreatePath, body, cookies["operator"]))
	p001Status(t, w, http.StatusForbidden)

	for _, tc := range []struct{ method, path string }{
		{"GET", dashboardReleaseCreatePath}, {"PUT", dashboardReleaseCreatePath}, {"POST", dashboardReleaseCreatePath + "/x"},
		{"POST", "/api/v1/ops/%72eleases"}, {"GET", "/api/v1/files"}, {"GET", "/api/v1/files/" + dashboardReleaseFileA},
		{"GET", "/api/v1/releases"},
	} {
		w = fileACLSend(h, dashboardReleaseRequest(tc.method, tc.path, body, cookies["operator"]))
		p001Status(t, w, http.StatusUnauthorized)
	}
	rPrevious := dashboardReleaseRequest(http.MethodPost, "/api/v1/releases", body, cookies["operator"])
	p001Status(t, fileACLSend(h, rPrevious), http.StatusForbidden)
	rawBearer := "synthetic-release-bearer"
	if err := st.CreateToken(store.AuthToken{UserID: "fixture-release-admin", TokenHash: hashBearerToken(rawBearer), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	r := dashboardReleaseRequest(http.MethodPost, dashboardReleaseCreatePath, body, nil)
	r.Header.Set("Authorization", "Bearer "+rawBearer)
	p001Status(t, fileACLSend(h, r), http.StatusUnauthorized)
	if len(st.tasks)+len(st.batches)+len(st.members)+st.prefetches+st.commands != 0 {
		t.Fatal("a rejected request left release or dispatch state")
	}

	st.seedIDs = []string{dashboardReleaseDeviceA}
	r = dashboardReleaseRequest(http.MethodPost, dashboardReleaseCreatePath, body, cookies["operator"])
	r.Header.Set("X-Upload-By", "untrusted")
	w = fileACLSend(h, r)
	p001Status(t, w, http.StatusCreated)
	id := fileACLResponseID(t, w, "task_id")
	task := st.tasks[id]
	if task == nil || task.Status != "draft" || task.CreatedBy != "fixture-release-operator" ||
		task.FileID != dashboardReleaseFileA || task.TotalDevices != 1 || task.PendingDevices != 1 || task.TotalBatches != 1 ||
		task.BatchSize != 1 || task.BatchIntervalMinutes != 9 || task.InstallArgs != "" || task.InstallSuccessCodes != "" {
		t.Fatalf("unexpected release draft: %+v", task)
	}
	batches := st.batches[id]
	if len(batches) != 2 || batches[0].Status != "pending" || batches[0].IsSeedBatch ||
		batches[1].Status != "pending" || !batches[1].IsSeedBatch || st.prefetches != 0 || st.commands != 0 {
		t.Fatal("the draft started a batch or seed prefetch")
	}
	if batches[0].PendingDevices != batches[0].TotalDevices || batches[0].PendingDevices != len(st.members[batches[0].BatchID]) {
		t.Fatalf("batch counters do not match the new draft members: batch=%+v members=%v", batches[0], st.members[batches[0].BatchID])
	}
	for _, path := range []string{"/dashboard/", "/dashboard/tasks/" + id} {
		r = dashboardReleaseRequest(http.MethodGet, path, "", cookies["operator"])
		r.Header.Set("Accept", boardMedia)
		w = fileACLSend(h, r)
		p001Status(t, w, http.StatusOK)
		if text := w.Body.String(); !strings.Contains(text, id) || !strings.Contains(text, "草稿测试") || !strings.Contains(text, "draft") {
			t.Fatalf("new task not readable at %s", path)
		}
	}
}
