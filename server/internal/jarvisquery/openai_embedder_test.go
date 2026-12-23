package jarvisquery

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestOpenAIEmbedder(t *testing.T) {
	const apiKey = "only-a-synthetic-embedding-test-credential"
	t.Run("explicit enable and loopback policy", func(t *testing.T) {
		t.Setenv("DEVICEOPS_JARVIS_EMBEDDING_ENABLED", "")
		t.Setenv("DEVICEOPS_JARVIS_EMBEDDING_BASE_URL", "https://embedding.invalid/v1")
		t.Setenv("DEVICEOPS_JARVIS_EMBEDDING_MODEL", "test-embedder")
		t.Setenv("DEVICEOPS_JARVIS_EMBEDDING_API_KEY", apiKey)
		if embedder, err := OpenAIEmbedderFromEnv(); embedder != nil || err != nil {
			t.Fatalf("must be disabled without opt-in: %v", err)
		}
		t.Setenv("DEVICEOPS_JARVIS_EMBEDDING_ENABLED", "1")
		if embedder, err := OpenAIEmbedderFromEnv(); embedder == nil || err != nil {
			t.Fatalf("enabled fixture configuration rejected: %v", err)
		}
		for _, endpoint := range []string{
			"http://embedding.invalid/v1",
			"http://localhost.embedding.invalid/v1",
			"https://embedding.invalid:99999/v1",
			"https://example-key@embedding.invalid/v1",
			"https://embedding.invalid/v1?key=example-key",
			"https://embedding.invalid/v1#example-key",
			"file:///tmp/example-key",
		} {
			c, err := newOpenAIEmbedder(endpoint, "test-embedder", apiKey)
			if c != nil || !errors.Is(err, errEmbeddingConfig) || strings.Contains(err.Error(), "example-key") {
				t.Fatalf("invalid endpoint admitted or disclosed: %v", err)
			}
		}
		for endpoint, want := range map[string]string{
			"http://localhost:8181/v1": "http://127.0.0.1:8181/v1/embeddings",
			"http://[::1]:8181":        "http://[::1]:8181/v1/embeddings",
		} {
			c, err := newOpenAIEmbedder(endpoint, "test-embedder", "")
			if err != nil || c.endpoint != want || c.client.Timeout != embeddingInitTimeout ||
				c.client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
				t.Fatalf("invalid loopback bounds: %v", err)
			}
		}
	})

	t.Run("request and response ordering", func(t *testing.T) {
		c, err := newOpenAIEmbedder("https://embedding.invalid/compatible/v1", "test-embedder", apiKey)
		if err != nil {
			t.Fatal(err)
		}
		c.client.Transport = modelRoundTrip(func(req *http.Request) (*http.Response, error) {
			if req.Method != http.MethodPost || req.URL.String() != "https://embedding.invalid/compatible/v1/embeddings" ||
				req.Header.Get("Authorization") != "Bearer "+apiKey || req.Header.Get("Content-Type") != "application/json" {
				t.Fatal("unexpected embedding HTTP contract")
			}
			raw, err := io.ReadAll(req.Body)
			var body struct {
				Model string   `json:"model"`
				Input []string `json:"input"`
			}
			if err != nil || strings.Contains(string(raw), apiKey) || json.Unmarshal(raw, &body) != nil ||
				body.Model != "test-embedder" || !reflect.DeepEqual(body.Input, []string{"one", "two"}) {
				t.Fatal("invalid embedding body")
			}
			return modelResponse(http.StatusOK, `{"data":[{"index":1,"embedding":[0,1]},{"index":0,"embedding":[1,0]}]}`), nil
		})
		got, err := c.Embed(t.Context(), []string{"one", "two"})
		if err != nil || !reflect.DeepEqual(got, [][]float64{{1, 0}, {0, 1}}) {
			t.Fatalf("provider index ordering lost: %+v, %v", got, err)
		}
	})

	t.Run("malformed and oversized responses", func(t *testing.T) {
		for _, raw := range []string{
			`{"data":[{"index":0,"embedding":[0,0]}]}`,
			`{"data":[{"embedding":[0,1]}]}`,
			`{"data":[{"index":1,"embedding":[0,1]}]}`,
			`{"data":[{"index":0,"embedding":[0,1e9999]}]}`,
			`{"data":[{"index":0,"embedding":[0,NaN]}]}`,
			`{"data":[{"index":0,"embedding":[null,1]}]}`,
			strings.Repeat(" ", maxEmbeddingResponse) + `{"data":[{"index":0,"embedding":[0,1]}]}`,
		} {
			c, err := newOpenAIEmbedder("https://embedding.invalid/v1/embeddings", "test-embedder", apiKey)
			if err != nil {
				t.Fatal(err)
			}
			c.client.Transport = modelRoundTrip(func(*http.Request) (*http.Response, error) {
				return modelResponse(http.StatusOK, raw), nil
			})
			if got, err := c.Embed(t.Context(), []string{"safe"}); got != nil || !errors.Is(err, errInvalidEmbedding) {
				t.Fatalf("invalid provider response admitted: %d bytes, %v", len(raw), err)
			}
		}
	})

	t.Run("redirect and transport error do not leak", func(t *testing.T) {
		c, err := newOpenAIEmbedder("https://embedding.invalid/v1", "test-embedder", apiKey)
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		c.client.Transport = modelRoundTrip(func(*http.Request) (*http.Response, error) {
			calls++
			response := modelResponse(http.StatusTemporaryRedirect, apiKey)
			response.Header.Set("Location", "https://offscope.invalid")
			return response, nil
		})
		if got, err := c.Embed(t.Context(), []string{"safe"}); got != nil || !errors.Is(err, errEmbeddingUnavailable) || calls != 1 {
			t.Fatalf("redirect followed or private response leaked: calls=%d, err=%v", calls, err)
		}
		c.client.Transport = modelRoundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New(apiKey) })
		if got, err := c.Embed(t.Context(), []string{"safe"}); got != nil ||
			!errors.Is(err, errEmbeddingUnavailable) || strings.Contains(err.Error(), apiKey) {
			t.Fatalf("private transport detail escaped: %v", err)
		}
	})
}
