package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func requestJSONWithToken(t *testing.T, ts *httptest.Server, method, path, token string, body interface{}) (int, map[string]interface{}) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, err := http.NewRequest(method, ts.URL+path, &buf)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]interface{}{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return resp.StatusCode, out
}

func TestEnrollmentKeyHTTPCreateListRotateRevokeEvents(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")

	mock := store.NewMockStore()
	viewerToken := makeUserToken(t, mock, "key-viewer", "viewer", nil)
	operatorToken := makeUserToken(t, mock, "key-operator", "operator", nil)
	ts := httptest.NewServer(AuthMiddleware(SetupRouter(NewServer(mock, nil, "")), mock))
	t.Cleanup(ts.Close)

	body := map[string]interface{}{
		"id":               "ik_http_old",
		"ttl_seconds":      3600,
		"max_enrollments":  2,
		"batch_label":      "batch-http",
		"label_key":        "region",
		"label_value":      "华东",
		"require_approval": true,
	}
	if code, _ := requestJSONWithToken(t, ts, http.MethodPost, "/api/v1/ops/enrollment-keys", viewerToken, body); code != http.StatusForbidden {
		t.Fatalf("viewer create = %d, want 403", code)
	}
	code, out := requestJSONWithToken(t, ts, http.MethodPost, "/api/v1/ops/enrollment-keys", operatorToken, body)
	if code != http.StatusCreated {
		t.Fatalf("operator create = %d out=%v", code, out)
	}
	if out["installer_key"] == "" || out["one_time"] != true {
		t.Fatalf("create 应返回一次性明文: %v", out)
	}
	key := out["key"].(map[string]interface{})
	if key["id"] != "ik_http_old" || key["remaining_enrollments"].(float64) != 2 {
		t.Fatalf("create key metadata 异常: %v", key)
	}

	code, out = requestJSONWithToken(t, ts, http.MethodGet, "/api/v1/ops/enrollment-keys?revoked=false", operatorToken, nil)
	if code != http.StatusOK {
		t.Fatalf("list = %d out=%v", code, out)
	}
	listed := out["installer_keys"].([]interface{})
	if len(listed) != 1 {
		t.Fatalf("list total 异常: %v", out)
	}
	listedKey := listed[0].(map[string]interface{})
	for _, forbidden := range []string{"installer_key", "secret_hash", "secret_cipher", "secret_plaintext"} {
		if _, ok := listedKey[forbidden]; ok {
			t.Fatalf("list 泄露敏感字段 %s: %v", forbidden, listedKey)
		}
	}

	rotateBody := map[string]interface{}{
		"id":              "ik_http_new",
		"ttl_seconds":     7200,
		"max_enrollments": 1,
		"reason":          "scheduled",
	}
	code, out = requestJSONWithToken(t, ts, http.MethodPost, "/api/v1/ops/enrollment-keys/ik_http_old/rotate", operatorToken, rotateBody)
	if code != http.StatusOK {
		t.Fatalf("rotate = %d out=%v", code, out)
	}
	if out["installer_key"] == "" || out["old_id"] != "ik_http_old" {
		t.Fatalf("rotate 应返回新 key 明文与 old_id: %v", out)
	}

	code, out = requestJSONWithToken(t, ts, http.MethodPost, "/api/v1/ops/enrollment-keys/ik_http_new/revoke", operatorToken, map[string]interface{}{"reason": "test-done"})
	if code != http.StatusOK || out["revoked"] != true {
		t.Fatalf("revoke = %d out=%v", code, out)
	}
	code, out = requestJSONWithToken(t, ts, http.MethodGet, "/api/v1/ops/enrollment-keys/ik_http_new/events", operatorToken, nil)
	if code != http.StatusOK {
		t.Fatalf("events = %d out=%v", code, out)
	}
	events := out["events"].([]interface{})
	if len(events) < 2 {
		t.Fatalf("events too few: %v", out)
	}
}
