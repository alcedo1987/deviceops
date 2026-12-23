package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

// 建一个带角色/区域的用户并签发 token，返回明文 token。
func makeUserToken(t *testing.T, mock *store.MockStore, username, role string, regions []string) string {
	t.Helper()
	scope := store.ScopeRestricted
	if len(regions) == 0 {
		scope = store.ScopeGlobal
	}
	if err := mock.CreateUser(store.User{ScopeMode: scope, ID: "user-" + username, Username: username, PasswordHash: "x", Role: role, Regions: regions}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	raw, _ := generateRawToken()
	if err := mock.CreateToken(store.AuthToken{TokenHash: hashBearerToken(raw), UserID: "user-" + username, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	return raw
}

func postWithToken(t *testing.T, ts *httptest.Server, path, token string, body interface{}) int {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(http.MethodPost, ts.URL+path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func TestRBACWriteOperations(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "") // 不白名单 → 强制走 token
	t.Setenv(authBasicCredentialsEnv, "")

	mock := store.NewMockStore()
	online, region := forceFirstOnline(t, mock)
	otherRegion := "华南"
	if region == otherRegion {
		otherRegion = "华北"
	}

	viewerTok := makeUserToken(t, mock, "v", "viewer", nil)
	opAllTok := makeUserToken(t, mock, "opall", "operator", nil)                       // 全区域
	opOtherTok := makeUserToken(t, mock, "opother", "operator", []string{otherRegion}) // 仅其它区域
	adminTok := makeUserToken(t, mock, "adm", "admin", nil)

	ts := httptest.NewServer(AuthMiddleware(SetupRouter(NewServer(mock, nil, "")), mock))
	t.Cleanup(ts.Close)

	path := "/api/v1/ops/devices/" + online + "/reboot"

	for _, token := range []string{viewerTok, opAllTok, opOtherTok, adminTok, ""} {
		if code := postWithToken(t, ts, path, token, map[string]any{"force": true}); code != http.StatusUnauthorized {
			t.Fatalf("retired Bearer reboot=%d, want 401", code)
		}
	}
	rows, _ := mock.ListCommands(device.CommandFilters{DeviceID: online})
	if len(rows) != 0 {
		t.Fatal("legacy reboot wrote a command")
	}
}

func TestRBACBatchRebootRegion(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")

	mock := store.NewMockStore()
	_, region := forceFirstOnline(t, mock)
	otherRegion := "华南"
	if region == otherRegion {
		otherRegion = "华北"
	}
	opScoped := makeUserToken(t, mock, "ops1", "operator", []string{region}) // 只有本区域

	ts := httptest.NewServer(AuthMiddleware(SetupRouter(NewServer(mock, nil, "")), mock))
	t.Cleanup(ts.Close)

	for _, target := range []string{region, otherRegion} {
		if code := postWithToken(t, ts, "/api/v1/ops/batch/reboot", opScoped, map[string]any{"region": target, "confirm": true}); code != http.StatusNotFound {
			t.Fatalf("retired batch endpoint for target %q = %d, want 404", target, code)
		}
	}
}

func TestRBACLabelGrantAllowsMatchingDeviceAndRejectsMismatch(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")

	mock := store.NewMockStore()
	online, _ := forceFirstOnline(t, mock)
	if err := mock.UpsertLabelKey(nil, store.LabelKey{Key: "site", Kind: store.LabelKindDimension}); err != nil {
		t.Fatalf("UpsertLabelKey: %v", err)
	}
	if err := mock.UpsertDeviceLabel(nil, store.DeviceLabel{DeviceID: online, Key: "site", Value: "hospital-a", Source: store.LabelSourceManual}); err != nil {
		t.Fatalf("UpsertDeviceLabel: %v", err)
	}
	allowedTok := makeUserToken(t, mock, "opsite", "operator", []string{"unmatched-fixture-region"})
	if err := mock.UpsertUserLabelGrant(store.UserLabelGrant{UserID: "user-opsite", Key: "site", Value: "hospital-a"}); err != nil {
		t.Fatalf("UpsertUserLabelGrant allowed: %v", err)
	}
	deniedTok := makeUserToken(t, mock, "opwrong", "operator", []string{"unmatched-fixture-region"})
	if err := mock.UpsertUserLabelGrant(store.UserLabelGrant{UserID: "user-opwrong", Key: "site", Value: "hospital-b"}); err != nil {
		t.Fatalf("UpsertUserLabelGrant denied: %v", err)
	}

	ts := httptest.NewServer(AuthMiddleware(SetupRouter(NewServer(mock, nil, "")), mock))
	t.Cleanup(ts.Close)
	path := "/api/v1/ops/devices/" + online
	for _, tc := range []struct {
		token string
		want  int
	}{{allowedTok, 200}, {deniedTok, 404}} {
		r, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		r.Header.Set("Authorization", "Bearer "+tc.token)
		out, err := ts.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		out.Body.Close()
		if out.StatusCode != tc.want {
			t.Fatalf("scoped device read=%d, want %d", out.StatusCode, tc.want)
		}
	}
}

func TestUserRegionsMirrorToLabelGrants(t *testing.T) {
	mock := store.NewMockStore()
	if err := mock.CreateUser(store.User{ID: "user-region", Username: "region-user", PasswordHash: "x", Role: "operator", Regions: []string{"华东"}}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	grants, err := mock.ListUserLabelGrants("user-region")
	if err != nil {
		t.Fatalf("ListUserLabelGrants: %v", err)
	}
	if len(grants) != 1 || grants[0].Key != "region" || grants[0].Value != "华东" {
		t.Fatalf("region grants = %+v, want region=华东", grants)
	}
}

// Compatibility channels never get management write authority.
func TestRV28TrustedChannelNotAdminByDefault(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "127.0.0.1/32,::1/128") // 本机白名单 → 无 token 也过 AuthMiddleware(受信通道)
	t.Setenv(authBasicCredentialsEnv, "")

	mock := store.NewMockStore()
	online, _ := forceFirstOnline(t, mock)
	ts := httptest.NewServer(AuthMiddleware(SetupRouter(NewServer(mock, nil, "")), mock))
	t.Cleanup(ts.Close)

	getCode := func(path string) int {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}

	// The mock fixture still accepts its compatibility read channel.
	t.Setenv(authTrustChannelsAsAdminEnv, "false")
	if code := getCode("/api/v1/ops/monitor/status"); code != http.StatusOK {
		t.Fatalf("默认:受信通道读 monitor = %d, want 200", code)
	}
	if code := postWithToken(t, ts, "/api/v1/ops/devices/"+online+"/reboot", "", map[string]any{"force": true}); code != http.StatusUnauthorized {
		t.Fatalf("默认:受信通道无 token reboot = %d, want 401", code)
	}
	if code := postWithToken(t, ts, "/api/v1/ops/auth/users", "", map[string]any{"username": "x", "password": "y"}); code != http.StatusForbidden {
		t.Fatalf("默认:受信通道无 token 建用户 = %d, want 403", code)
	}

	// The former override no longer grants write authority.
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	if code := postWithToken(t, ts, "/api/v1/ops/devices/"+online+"/reboot", "", map[string]any{"force": true}); code != http.StatusUnauthorized {
		t.Fatalf("trusted channel unexpectedly wrote: %d", code)
	}
	if code := postWithToken(t, ts, "/api/v1/ops/auth/users", "", map[string]any{"username": "u9", "password": "p9"}); code != http.StatusForbidden {
		t.Fatalf("trusted channel unexpectedly created user: %d", code)
	}
}

// 只读端点：任何已认证角色(含 viewer)都可读。
func TestRBACReadAllowedForViewer(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	mock := store.NewMockStore()
	viewerTok := makeUserToken(t, mock, "vr", "viewer", nil)
	ts := httptest.NewServer(AuthMiddleware(SetupRouter(NewServer(mock, nil, "")), mock))
	t.Cleanup(ts.Close)

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/ops/monitor/status", nil)
	req.Header.Set("Authorization", "Bearer "+viewerTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("viewer 读 monitor = %d, want 200", resp.StatusCode)
	}
}
