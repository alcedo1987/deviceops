package server

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestFileACLUIDashboardPackage(t *testing.T) {
	f := p001New(t)
	tokens := fileACLSetup(t, f.st, f.idA, f.idB)
	_ = makeUserToken(t, f.st, "package-viewer", "viewer", nil)
	const viewer = "package-viewer-session"
	const writer = "package-writer-session"
	const scoped = "package-scoped-session"
	const expired = "expired-package-session"
	for _, session := range []struct {
		raw, user string
		expiry    time.Time
	}{
		{writer, "acl-global", time.Now().Add(time.Hour)},
		{viewer, "user-package-viewer", time.Now().Add(time.Hour)},
		{scoped, "acl-opA", time.Now().Add(time.Hour)},
		{expired, "acl-global", time.Now().Add(-time.Hour)},
	} {
		if err := f.st.CreateToken(store.AuthToken{
			TokenHash: hashDashboardAuthToken(session.raw), UserID: session.user, ExpiresAt: session.expiry,
		}); err != nil {
			t.Fatal(err)
		}
	}
	share := dashboardShareTokenPrefix + strings.Repeat("d", 64)
	if err := f.st.CreateToken(store.AuthToken{
		TokenHash: hashDashboardShareToken(share), UserID: "acl-global", ExpiresAt: time.Now().Add(time.Hour),
		ShareScope: &store.ShareScope{Path: "/dashboard/enrollment-keys", Global: true},
	}); err != nil {
		t.Fatal(err)
	}

	h := AuthMiddleware(SetupRouter(NewServer(f.st, nil, "http://dashboard.test")), f.st)
	dir := t.TempDir()
	t.Setenv("FILE_STORAGE_DIR", dir)

	t.Run("page-visibility-and-existing-catalog-cookie-boundary", func(t *testing.T) {
		for _, tc := range []struct {
			name, cookie string
			write        bool
			status       int
		}{
			{"writer", dashboardAuthCookieName + "=" + writer, true, 200},
			{"viewer", dashboardAuthCookieName + "=" + viewer, false, 200},
			{"share", dashboardCookieName + "=" + share, false, 401},
			{"restricted", dashboardAuthCookieName + "=" + scoped, false, 403},
		} {
			t.Run(tc.name, func(t *testing.T) {
				w := p001Request(h, "GET", "/dashboard/enrollment-keys", "", "", map[string]string{"Cookie": tc.cookie, "Accept": boardMedia})
				p001Status(t, w, tc.status)
				for _, marker := range []string{`"CanWrite":true`} {
					if strings.Contains(w.Body.String(), marker) != tc.write {
						t.Fatalf("unexpected role visibility for %s", marker)
					}
				}
			})
		}
		for _, path := range []string{"/api/v1/files", "/api/v1/files/file-01", dashboardPackageUploadPath} {
			w := p001Request(h, "GET", path, "", "", map[string]string{"Cookie": dashboardAuthCookieName + "=" + writer})
			p001Status(t, w, 401)
		}
	})

	for _, tc := range []struct {
		name, session, bearer, share, origin, site string
		file, kind, mode, key, value               string
		want                                       int
		wantMode                                   string
	}{
		{name: "omitted-scope-is-legacy", session: writer, origin: "same", file: "fixture.zip", want: 201, wantMode: store.FileLegacyGlobal},
		{name: "explicit-legacy", session: writer, origin: "same", mode: store.FileLegacyGlobal, want: 201, wantMode: store.FileLegacyGlobal},
		{name: "explicit-shared", session: writer, origin: "same", site: "same-origin", mode: store.FileGlobalShared, want: 201, wantMode: store.FileGlobalShared},
		{name: "anonymous", origin: "same", want: 401},
		{name: "expired", session: expired, origin: "same", want: 401},
		{name: "viewer", session: viewer, origin: "same", want: 403},
		{name: "restricted", session: scoped, origin: "same", mode: store.FileRestricted, key: fileACLKey, value: "A", want: 403},
		{name: "share-cookie", share: share, origin: "same", want: 401},
		{name: "share-as-login-cookie", session: share, origin: "same", want: 401},
		{name: "share-bearer", bearer: share, origin: "same", want: 401},
		{name: "service", bearer: tokens["service"], origin: "same", want: 403},
		{name: "human-bearer-at-browser-route", bearer: tokens["global"], origin: "same", want: 403},
		{name: "cross-origin", session: writer, origin: "http://other.test", want: 403},
		{name: "missing-origin", session: writer, want: 403},
		{name: "wrong-fetch-site", session: writer, origin: "same", site: "same-site", want: 403},
		{name: "private-package-cannot-bind", session: writer, origin: "same", mode: store.FileRestricted, key: fileACLKey, value: "A", want: 400},
		{name: "invalid-global-shape", session: writer, origin: "same", mode: store.FileGlobalShared, key: fileACLKey, value: "B", want: 400},
		{name: "system-zip-required", session: writer, origin: "same", file: "fixture.exe", kind: "windows_app", want: 400},
		{name: "non-zip-rejected", session: writer, origin: "same", file: "fixture.bin", want: 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name, typ := tc.file, tc.kind
			if name == "" {
				name = "fixture.zip"
			}
			if typ == "" {
				typ = "system"
			}
			req := fileACLUpload(t, name, typ, tc.mode, tc.key, tc.value, tc.bearer)
			req.URL.Path = dashboardPackageUploadPath
			origin := tc.origin
			if origin == "same" {
				origin = "http://" + req.Host
			}
			if origin != "" {
				req.Header.Set("Origin", origin)
			}
			if tc.site != "" {
				req.Header.Set("Sec-Fetch-Site", tc.site)
			}
			if tc.session != "" {
				req.AddCookie(&http.Cookie{Name: dashboardAuthCookieName, Value: tc.session})
			}
			if tc.share != "" {
				req.AddCookie(&http.Cookie{Name: dashboardCookieName, Value: tc.share})
			}
			w := fileACLSend(h, req)
			p001Status(t, w, tc.want)
			if tc.wantMode == "" {
				if strings.Contains(w.Body.String(), `"file_id"`) {
					t.Fatal("blocked request returned a file ID")
				}
				return
			}
			fileID := fileACLResponseID(t, w, "file_id")
			file, err := f.st.GetFileByID(fileID)
			if err != nil || file.CatalogMode() != tc.wantMode || file.OwnerUserID != "acl-global" || file.ScopeKey != "" {
				t.Fatalf("unexpected file metadata: %v, %v", file, err)
			}
		})
	}

	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 3 {
		t.Fatalf("blocked request left file artifacts: %d entries, %v", len(entries), err)
	}
	if _, total, err := f.st.ListFiles("", 1, 20); err != nil || total != 3 {
		t.Fatalf("blocked request left file records: %d, %v", total, err)
	}

	t.Run("human-scoped-bearer-keeps-existing-upload-route", func(t *testing.T) {
		req := fileACLUpload(t, "fixture.zip", "system", store.FileRestricted, fileACLKey, "A", tokens["opA"])
		w := fileACLSend(h, req)
		p001Status(t, w, 201)
		id := fileACLResponseID(t, w, "file_id")
		p001Status(t, p001Request(h, "POST", "/api/v1/ops/bootstrap-links", tokens["global"],
			fmt.Sprintf(`{"installer_key_id":"fixture","file_id":%q}`, id), nil), 403)
	})
}
