package jarvisquery

import (
	"net/http"
	"net/netip"
	"testing"
)

func TestOpenAIEndpointSSRFPolicy(t *testing.T) {
	allowed := []string{
		"https://api.deepseek.com/v1",
		"https://openrouter.ai/api/v1",
		"https://api.openai.com/v1",
		"http://127.0.0.1:11434/v1",
		"http://localhost:11434/v1",
		"http://[::1]:8000/v1",
		"http://host.docker.internal:11434/v1",
		"https://host.docker.internal:11434/v1",
	}
	for _, raw := range allowed {
		if _, ok := openAIEndpoint(raw, "chat", "completions"); !ok {
			t.Fatalf("expected endpoint %q to be allowed", raw)
		}
	}

	blocked := []string{
		"http://api.openai.com/v1",
		"https://169.254.169.254/latest/meta-data",
		"http://169.254.169.254/v1",
		"https://100.100.100.200/v1",
		"https://10.0.0.5/v1",
		"https://172.16.0.10/v1",
		"https://192.168.1.50/v1",
		"https://[fc00::1]/v1",
		"https://[fe80::1]/v1",
		"https://0.0.0.0/v1",
		"http://host.docker.internal.evil.com/v1",
		"https://user:pass@api.openai.com/v1",
	}
	for _, raw := range blocked {
		if _, ok := openAIEndpoint(raw, "chat", "completions"); ok {
			t.Fatalf("expected endpoint %q to be blocked", raw)
		}
	}
}

func TestAllowedDialIPPolicy(t *testing.T) {
	cases := []struct {
		host string
		ip   string
		want bool
	}{
		{"api.openai.com", "8.8.8.8", true},
		{"api.openai.com", "127.0.0.1", false},
		{"api.openai.com", "10.0.0.1", false},
		{"api.openai.com", "192.168.1.1", false},
		{"api.openai.com", "169.254.169.254", false},
		{"api.openai.com", "100.100.100.200", false},
		{"api.openai.com", "0.250.250.254", false},
		{"localhost", "127.0.0.1", true},
		{"localhost", "::1", true},
		{"localhost", "192.168.1.1", false},
		{"host.docker.internal", "192.168.65.254", true},
		{"host.docker.internal", "172.17.0.1", true},
		{"host.docker.internal", "0.250.250.254", true},
		{"host.docker.internal", "127.0.0.1", true},
		{"host.docker.internal", "169.254.169.254", false},
		{"host.docker.internal", "100.100.100.200", false},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		if got := allowedDialIP(tc.host, addr); got != tc.want {
			t.Fatalf("allowedDialIP(%q, %q) = %v, want %v", tc.host, tc.ip, got, tc.want)
		}
	}

	// Trusted operator-declared env sidecars (e.g. https://embedder:8444/v1)
	// may dial RFC1918 private IPs while cloud metadata / CGNAT / link-local stay blocked.
	if allowedDialIP("embedder", netip.MustParseAddr("172.18.0.5")) {
		t.Fatal("console policy must block private RFC1918 IP for embedder")
	}
	if !allowedDialIPWithPolicy("embedder", netip.MustParseAddr("172.18.0.5"), true) {
		t.Fatal("trusted env policy must allow RFC1918 sidecar IP for embedder")
	}
	for _, blocked := range []string{"169.254.169.254", "100.100.100.200", "0.0.0.0", "fe80::1"} {
		if allowedDialIPWithPolicy("embedder", netip.MustParseAddr(blocked), true) {
			t.Fatalf("trusted env policy must still block %s", blocked)
		}
	}
}

func TestLocalModelAllowsEmptyAPIKey(t *testing.T) {
	if _, err := NewOpenAIToolCaller("http://host.docker.internal:11434/v1", "qwen2.5:7b", ""); err != nil {
		t.Fatalf("local ollama host should allow empty api key: %v", err)
	}
	if _, err := NewOpenAIToolCaller("https://api.openai.com/v1", "gpt-4o-mini", ""); err == nil {
		t.Fatal("remote https host must require api key")
	}
}

func TestProbeOpenAIChatAndEmbedding(t *testing.T) {
	caller, err := newOpenAIToolCaller("https://planner.invalid/v1", "test-model", "sk-test")
	if err != nil {
		t.Fatal(err)
	}
	caller.client.Transport = modelRoundTrip(func(req *http.Request) (*http.Response, error) {
		return modelResponse(http.StatusOK, `{"choices":[{"message":{"role":"assistant","content":"pong"}}]}`), nil
	})
	if res := probeOpenAIChatClient(t.Context(), caller); !res.OK || res.StatusCode != 200 {
		t.Fatalf("expected chat probe ok, got %+v", res)
	}

	caller.client.Transport = modelRoundTrip(func(*http.Request) (*http.Response, error) {
		return modelResponse(http.StatusUnauthorized, `{"error":"bad key"}`), nil
	})
	if res := probeOpenAIChatClient(t.Context(), caller); res.OK || res.ErrorCode != "AUTH_FAILED" {
		t.Fatalf("expected AUTH_FAILED, got %+v", res)
	}

	embedder, err := newOpenAIEmbedder("https://embed.invalid/v1", "text-embedding-3-small", "sk-test")
	if err != nil {
		t.Fatal(err)
	}
	embedder.client.Transport = modelRoundTrip(func(*http.Request) (*http.Response, error) {
		return modelResponse(http.StatusOK, `{"data":[{"index":0,"embedding":[0.6,0.8]}]}`), nil
	})
	if res := probeOpenAIEmbeddingClient(t.Context(), embedder); !res.OK || res.Dimensions != 2 {
		t.Fatalf("expected embedding probe ok dim=2, got %+v", res)
	}
}
