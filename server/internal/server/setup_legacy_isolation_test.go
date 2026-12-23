package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestSetupLegacyInstallerKeyOriginInput(t *testing.T) {
	srv := NewServer(store.NewMockStore(), NewConnectionManager(), "https://setup.test")
	actor := &store.User{ID: "fixture-admin", Role: "admin", ScopeMode: store.ScopeGlobal, PrincipalKind: store.PrincipalHuman}
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"create", srv.handleCreateInstallerKey},
		{"rotate", srv.handleRotateInstallerKey},
		{"revoke", srv.handleRevokeInstallerKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, body := range []string{`{"key_origin":"setup_session"}`, `{"key_origin":null}`} {
				r := httptest.NewRequest(http.MethodPost, "/api/v1/ops/enrollment-keys", strings.NewReader(body))
				r = r.WithContext(withUser(r.Context(), actor))
				r.SetPathValue("key_id", "fixture-manual")
				w := httptest.NewRecorder()
				tc.handler.ServeHTTP(w, r)
				if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "不可设置装机密钥来源") {
					t.Fatalf("status=%d body=%s", w.Code, w.Body.Bytes())
				}
			}
		})
	}
}

func TestSetupLegacyArtifactEntrypoints(t *testing.T) {
	s := store.NewMockStore()
	fileID := uuid.NewString()
	if err := s.CreateFile(&store.File{
		FileID: fileID, FileName: "fixture.apk", FileType: "apk", FileSize: 7,
		SHA256: strings.Repeat("a", 64), StorageMode: "local", ScopeMode: store.FileGlobalShared,
		OwnerUserID: "fixture-admin", SetupOnly: true,
		FileMetadata: store.FileMetadata{Purpose: store.FilePurposeInstallerBundle, Platform: "android", ArtifactVersion: "fixture"},
	}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(s, NewConnectionManager(), "https://setup.test")
	for _, entry := range []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"download", srv.handleFileDownload},
		{"torrent", srv.handleFileTorrent},
	} {
		t.Run(entry.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+fileID+"/"+entry.name, nil)
			w := httptest.NewRecorder()
			entry.handler.ServeHTTP(w, r)
			if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "FILE_NOT_FOUND") {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.Bytes())
			}
		})
	}
	t.Run("bootstrap", func(t *testing.T) {
		body, err := json.Marshal(map[string]string{"file_id": fileID, "installer_key_id": "fixture-manual"})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/v1/ops/bootstrap-links", strings.NewReader(string(body)))
		r = r.WithContext(withUser(r.Context(), &store.User{ID: "fixture-admin", Role: "admin", ScopeMode: store.ScopeGlobal, PrincipalKind: store.PrincipalHuman}))
		w := httptest.NewRecorder()
		srv.handleCreateBootstrapLink(w, r)
		if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "FILE_NOT_FOUND") {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.Bytes())
		}
	})
}

func TestSetupKitSignatureBindsApprovedSHAPlatformAndVersion(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	message := setupKitSignatureMessage("android", "1.0.17", digest)
	want := "deviceops-setup-kit-v1\nandroid\n1.0.17\n" + digest + "\n"
	if string(message) != want {
		t.Fatal("detached signature input changed")
	}
	signature := base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, message))
	for _, tc := range []struct {
		name                        string
		key                         ed25519.PublicKey
		sig, platform, version, sha string
		want                        bool
	}{
		{"approved", public, signature, "android", "1.0.17", digest, true},
		{"missing-signature", public, "", "android", "1.0.17", digest, false},
		{"wrong-digest", public, signature, "android", "1.0.17", strings.Repeat("b", 64), false},
		{"wrong-platform", public, signature, "windows", "1.0.17", digest, false},
		{"wrong-version", public, signature, "android", "1.0.18", digest, false},
		{"wrong-key", other, signature, "android", "1.0.17", digest, false},
		{"malformed", public, signature + "=", "android", "1.0.17", digest, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validSetupKitSignature(tc.key, tc.sig, tc.platform, tc.version, tc.sha); got != tc.want {
				t.Fatalf("valid signature = %t, want %t", got, tc.want)
			}
		})
	}
}
