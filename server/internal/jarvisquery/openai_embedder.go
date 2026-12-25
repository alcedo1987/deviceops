package jarvisquery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxEmbeddingResponse = 2 << 20

var (
	errEmbeddingConfig      = errors.New("invalid embedding configuration")
	errEmbeddingUnavailable = errors.New("embedding service unavailable")
)

// OpenAIEmbedderFromEnv keeps embedding opt-in independent of the planner
// and accepts operator-configured HTTPS sidecars as well as loopback services.
func OpenAIEmbedderFromEnv() (Embedder, error) {
	switch os.Getenv("DEVICEOPS_JARVIS_EMBEDDING_ENABLED") {
	case "", "0":
		return nil, nil
	case "1":
		e, err := newOpenAIEmbedderWithPolicy(
			os.Getenv("DEVICEOPS_JARVIS_EMBEDDING_BASE_URL"),
			os.Getenv("DEVICEOPS_JARVIS_EMBEDDING_MODEL"),
			os.Getenv("DEVICEOPS_JARVIS_EMBEDDING_API_KEY"),
			true,
		)
		if err != nil {
			return nil, err
		}
		return e, nil
	default:
		return nil, errEmbeddingConfig
	}
}

type openAIEmbedder struct {
	endpoint string
	model    string
	apiKey   string
	client   *http.Client
}

// NewOpenAIEmbedder constructs a validated OpenAI-compatible embedding client.
// Local model hosts (loopback / host.docker.internal) may omit apiKey.
func NewOpenAIEmbedder(baseURL, model, apiKey string) (Embedder, error) {
	return newOpenAIEmbedderWithPolicy(baseURL, model, apiKey, false)
}

// NewTrustedOpenAIEmbedder constructs an embedding client for an operator-declared
// environment endpoint that may resolve to RFC1918 private container networks over HTTPS.
func NewTrustedOpenAIEmbedder(baseURL, model, apiKey string) (Embedder, error) {
	return newOpenAIEmbedderWithPolicy(baseURL, model, apiKey, true)
}

func newOpenAIEmbedder(baseURL, model, apiKey string) (*openAIEmbedder, error) {
	return newOpenAIEmbedderWithPolicy(baseURL, model, apiKey, false)
}

func newOpenAIEmbedderWithPolicy(baseURL, model, apiKey string, allowTrustedPrivate bool) (*openAIEmbedder, error) {
	endpoint, ok := openAIEndpointWithPolicy(baseURL, allowTrustedPrivate, "embeddings")
	if !ok || !validValue(model, 256) || apiKey == "" && !IsLocalModelHost(endpoint.Hostname()) ||
		apiKey != "" && (!validValue(apiKey, 4096) || strings.IndexFunc(apiKey, unicode.IsSpace) >= 0) {
		return nil, errEmbeddingConfig
	}
	if port := endpoint.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, errEmbeddingConfig
		}
	}
	if endpoint.Scheme == "http" && strings.EqualFold(endpoint.Hostname(), "localhost") {
		// Bind insecure loopback to a numeric address instead of resolving a
		// machine-specific hostname or using environment proxy settings.
		port := endpoint.Port()
		endpoint.Host = "127.0.0.1"
		if port != "" {
			endpoint.Host = net.JoinHostPort(endpoint.Host, port)
		}
	}
	return &openAIEmbedder{
		endpoint: endpoint.String(),
		model:    model,
		apiKey:   apiKey,
		client: &http.Client{
			Transport: modelTransport(allowTrustedPrivate),
			Timeout:   embeddingInitTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (e *openAIEmbedder) Embed(ctx context.Context, input []string) ([][]float64, error) {
	if len(input) == 0 || len(input) > maxEmbeddingEntries {
		return nil, errInvalidEmbedding
	}
	for _, value := range input {
		if len(value) > maxEmbeddingText || !utf8.ValidString(value) || strings.TrimSpace(value) == "" ||
			strings.IndexFunc(value, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }) >= 0 {
			return nil, errInvalidEmbedding
		}
	}
	body, err := json.Marshal(struct {
		Model string   `json:"model"`
		Input []string `json:"input"`
	}{e.model, input})
	if err != nil {
		return nil, errInvalidEmbedding
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, errEmbeddingUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	if e.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+e.apiKey)
	}
	res, err := e.client.Do(req)
	if err != nil {
		return nil, embeddingTransportError(ctx, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errEmbeddingUnavailable
	}
	if res.ContentLength > maxEmbeddingResponse {
		return nil, errInvalidEmbedding
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxEmbeddingResponse+1))
	if err != nil {
		return nil, embeddingTransportError(ctx, err)
	}
	if len(raw) > maxEmbeddingResponse {
		return nil, errInvalidEmbedding
	}
	return decodeEmbeddings(raw, len(input))
}

func decodeEmbeddings(raw []byte, want int) ([][]float64, error) {
	var response struct {
		Data []struct {
			Index     *int       `json:"index"`
			Embedding []*float64 `json:"embedding"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &response) != nil || len(response.Data) != want {
		return nil, errInvalidEmbedding
	}
	ordered := make([][]float64, want)
	dimension := len(response.Data[0].Embedding)
	for _, item := range response.Data {
		if item.Index == nil || *item.Index < 0 || *item.Index >= want || ordered[*item.Index] != nil {
			return nil, errInvalidEmbedding
		}
		if len(item.Embedding) != dimension || dimension == 0 || dimension > maxEmbeddingDimension {
			return nil, errInvalidEmbedding
		}
		vector := make([]float64, dimension)
		for i, value := range item.Embedding {
			if value == nil {
				return nil, errInvalidEmbedding
			}
			vector[i] = *value
		}
		if _, ok := normalizedEmbedding(vector, dimension); !ok {
			return nil, errInvalidEmbedding
		}
		ordered[*item.Index] = vector
	}
	return ordered, nil
}

func embeddingTransportError(ctx context.Context, err error) error {
	var timeout net.Error
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout():
		return context.DeadlineExceeded
	default:
		return errEmbeddingUnavailable
	}
}
