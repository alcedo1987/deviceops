package server

import (
	"net/http"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

type releaseLegacyGuardStore struct {
	*store.MockStore
	drafts int
}

func (s *releaseLegacyGuardStore) CreateReleaseTask(*store.ReleaseTask) error {
	s.drafts++
	return nil
}

// 文件/发布写接口 RBAC(RV-20260605-26):viewer→403;operator/admin 过鉴权(后续按 body 走业务,非 401/403)。
func TestFilesReleasesWriteRBAC(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	mock := store.NewMockStore()
	viewer := makeUserToken(t, mock, "fv", "viewer", nil)
	operator := makeUserToken(t, mock, "fo", "operator", nil)
	st := &releaseLegacyGuardStore{MockStore: mock}
	h := AuthMiddleware(SetupRouter(NewServer(st, nil, "")), st)
	const upload = "/api/v1/files/upload"
	if got := p001Request(h, "POST", upload, "", "{}", nil).Code; got != http.StatusUnauthorized {
		t.Fatalf("anonymous file upload = %d", got)
	}
	if got := p001Request(h, "POST", upload, viewer, "{}", nil).Code; got != http.StatusForbidden {
		t.Fatalf("viewer file upload = %d", got)
	}
	if got := p001Request(h, "POST", upload, operator, "{}", nil).Code; got == http.StatusUnauthorized || got == http.StatusForbidden {
		t.Fatalf("operator file upload failed admission = %d", got)
	}
	for _, path := range []string{
		"/api/v1/releases",
		"/api/v1/releases/t1/start",
		"/api/v1/releases/t1/resume",
		"/api/v1/releases/t1/batches/b1/push",
		"/api/v1/releases/t1/batches/b1/devices/d1/attend-install",
	} {
		for _, token := range []string{"", viewer, operator} {
			if got := p001Request(h, "POST", path, token, "{}", nil).Code; got != http.StatusForbidden {
				t.Fatalf("legacy release write %s = %d", path, got)
			}
		}
	}
	if st.drafts != 0 {
		t.Fatalf("legacy writes stored %d releases", st.drafts)
	}
	if rows, err := mock.ListCommands(device.CommandFilters{}); err != nil || len(rows) != 0 {
		t.Fatalf("legacy writes queued %d commands: %v", len(rows), err)
	}
}

// Disabled legacy create does not disclose an unknown file to either caller.
func TestCreateReleaseMissingFileRBAC(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	mock := store.NewMockStore()
	opHN := makeUserToken(t, mock, "ophn", "operator", []string{"华北"})
	global := makeUserToken(t, mock, "opall", "operator", nil)
	h := AuthMiddleware(SetupRouter(NewServer(mock, nil, "")), mock)
	const body = `{"name":"r","file_id":"f","file_type":"apk","target":{"type":"region","value":"华北"}}`
	for _, token := range []string{opHN, global} {
		if code := p001Request(h, "POST", "/api/v1/releases", token, body, nil).Code; code != http.StatusForbidden {
			t.Fatalf("legacy release write = %d, want 403", code)
		}
	}
}
