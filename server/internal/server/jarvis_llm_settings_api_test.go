package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newAISettingsTestServer(t *testing.T, locked bool) (*Server, http.Handler, map[string]*http.Cookie) {
	t.Helper()
	f, h, _ := stage3Fixture(t, false, false)
	mgr := NewJarvisLLMManager(f.srv, nil, nil, nil, locked)
	f.srv.ConfigureJarvisLLMManager(mgr)
	mgr.Bootstrap(t.Context())
	return f.srv, h, stage3Cookies(t, f.store)
}

func TestJarvisAISettingsAuthAndMasking(t *testing.T) {
	const envSecret = "sk-synthetic-secret-never-echo-9999"
	t.Setenv("DEVICEOPS_JARVIS_PLANNER_ENABLED", "1")
	t.Setenv("DEVICEOPS_JARVIS_PLANNER_BASE_URL", "https://api.deepseek.com/v1")
	t.Setenv("DEVICEOPS_JARVIS_PLANNER_MODEL", "deepseek-chat")
	t.Setenv("DEVICEOPS_JARVIS_PLANNER_API_KEY", envSecret)

	_, h, cookies := newAISettingsTestServer(t, true)

	// Unauthenticated request -> 401
	req := httptest.NewRequest(http.MethodGet, jarvisAISettingsPath, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET expected 401, got %d", w.Code)
	}

	// Non-admin viewer -> 403
	req = httptest.NewRequest(http.MethodGet, jarvisAISettingsPath, nil)
	req.AddCookie(cookies["viewer"])
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer GET expected 403, got %d", w.Code)
	}

	// Global admin -> 200, masked key only, never echoes raw secret!
	req = httptest.NewRequest(http.MethodGet, jarvisAISettingsPath, nil)
	req.AddCookie(cookies["admin"])
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("admin GET expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), envSecret) {
		t.Fatal("raw API key leaked in GET /api/v1/ops/ai/settings response")
	}
	var got aiSettingsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Locked || got.Source != "env" || !got.Planner.Enabled || !got.Planner.Active ||
		got.Planner.Mode != "llm" || !got.Planner.APIKeyConfigured || got.Planner.APIKeyHint != "sk-****9999" ||
		len(got.Presets.Planner) < 5 {
		t.Fatalf("unexpected GET payload: %+v", got)
	}

	// Locked PUT -> 403 CONFIG_LOCKED
	putReq := httptest.NewRequest(http.MethodPut, jarvisAISettingsPath, bytes.NewBufferString(`{"expected_revision":1,"planner":{"enabled":false},"embedding":{"enabled":false}}`))
	putReq.Host = "127.0.0.1:8080"
	putReq.Header.Set("Origin", "http://127.0.0.1:8080")
	putReq.Header.Set("Sec-Fetch-Site", "same-origin")
	putReq.AddCookie(cookies["admin"])
	w = httptest.NewRecorder()
	h.ServeHTTP(w, putReq)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "CONFIG_LOCKED") {
		t.Fatalf("locked PUT expected 403 CONFIG_LOCKED, got %d: %s", w.Code, w.Body.String())
	}
}

func TestJarvisAISettingsLiveProbeLoopbackAndSSRFBlock(t *testing.T) {
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"pong"}}]}`))
	}))
	defer mockLLM.Close()

	_, h, cookies := newAISettingsTestServer(t, false)

	// 1. Live loopback probe succeeds
	body, _ := json.Marshal(aiSettingsTestRequest{
		Target:  "planner",
		BaseURL: mockLLM.URL + "/v1",
		Model:   "local-qwen",
	})
	req := httptest.NewRequest(http.MethodPost, jarvisAISettingsTestPath, bytes.NewReader(body))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Origin", "http://127.0.0.1:8080")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(cookies["admin"])
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("loopback probe expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var res struct {
		OK         bool   `json:"ok"`
		StatusCode int    `json:"status_code"`
		ErrorCode  string `json:"error_code"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || !res.OK || res.StatusCode != 200 {
		t.Fatalf("expected ok probe result, got %+v (%s)", res, w.Body.String())
	}

	// 2. Cloud metadata SSRF probe blocked
	ssrfBody, _ := json.Marshal(aiSettingsTestRequest{
		Target:  "planner",
		BaseURL: "https://169.254.169.254/latest/meta-data",
		Model:   "gpt-4o-mini",
		APIKey:  "sk-test",
	})
	req = httptest.NewRequest(http.MethodPost, jarvisAISettingsTestPath, bytes.NewReader(ssrfBody))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Origin", "http://127.0.0.1:8080")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(cookies["admin"])
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("ssrf probe expected 200 structured failure, got %d", w.Code)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || res.OK || res.ErrorCode != "INVALID_CONFIG" {
		t.Fatalf("expected INVALID_CONFIG for metadata SSRF, got %+v", res)
	}
}

func TestJarvisAISettingsTrustedEnvAndCrossHostKeyGuard(t *testing.T) {
	t.Setenv("DEVICEOPS_JARVIS_EMBEDDING_ENABLED", "1")
	t.Setenv("DEVICEOPS_JARVIS_EMBEDDING_BASE_URL", "https://embedder:8444/v1")
	t.Setenv("DEVICEOPS_JARVIS_EMBEDDING_MODEL", "bge-small-zh-v1.5")
	t.Setenv("DEVICEOPS_JARVIS_EMBEDDING_API_KEY", "sk-env-embed-1234")

	f, h, _ := stage3Fixture(t, false, false)
	mgr := NewJarvisLLMManager(f.srv, nil, nil, nil, false)
	f.srv.ConfigureJarvisLLMManager(mgr)
	mgr.Bootstrap(t.Context())
	cookies := stage3Cookies(t, f.store)

	if !mgr.isTrustedEnvBaseURL("embedding", "https://embedder:8444/v1/") {
		t.Fatal("expected operator env base URL to be trusted")
	}
	if mgr.isTrustedEnvBaseURL("embedding", "https://other-private:8444/v1") {
		t.Fatal("arbitrary private host must NOT be trusted")
	}

	// Verify use_saved_key does NOT send saved env key to a different host
	var receivedAuth string
	otherHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"index":0,"embedding":[0.6,0.8]}]}`))
	}))
	defer otherHost.Close()

	body, _ := json.Marshal(aiSettingsTestRequest{
		Target:      "embedding",
		BaseURL:     otherHost.URL + "/v1",
		Model:       "nomic-embed-text",
		UseSavedKey: true,
	})
	req := httptest.NewRequest(http.MethodPost, jarvisAISettingsTestPath, bytes.NewReader(body))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Origin", "http://127.0.0.1:8080")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(cookies["admin"])
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if receivedAuth != "" {
		t.Fatalf("cross-host probe leaked saved Authorization header: %q", receivedAuth)
	}
}
