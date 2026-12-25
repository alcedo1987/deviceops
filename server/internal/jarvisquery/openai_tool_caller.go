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
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxProviderResponse = 384 << 10
	openAITimeout       = 10 * time.Second
)

var (
	errPlannerConfig    = errors.New("invalid console model configuration")
	errModelUnavailable = errors.New("console model unavailable")
)

// OpenAIToolCallerFromEnv creates a separate, opt-in console planner client.
// The legacy investigation worker's provider and credentials are independent.
func OpenAIToolCallerFromEnv() (ToolCaller, error) {
	switch os.Getenv("DEVICEOPS_JARVIS_PLANNER_ENABLED") {
	case "", "0":
		return nil, nil
	case "1":
		caller, err := newOpenAIToolCallerWithPolicy(
			os.Getenv("DEVICEOPS_JARVIS_PLANNER_BASE_URL"),
			os.Getenv("DEVICEOPS_JARVIS_PLANNER_MODEL"),
			os.Getenv("DEVICEOPS_JARVIS_PLANNER_API_KEY"),
			true,
		)
		if err != nil {
			return nil, err
		}
		return caller, nil
	default:
		return nil, errPlannerConfig
	}
}

type openAIToolCaller struct {
	endpoint string
	model    string
	apiKey   string
	deepSeek bool
	client   *http.Client
}

// NewOpenAIToolCaller constructs a validated OpenAI-compatible planner client.
// Local model hosts (loopback / host.docker.internal) may omit apiKey.
func NewOpenAIToolCaller(baseURL, model, apiKey string) (ToolCaller, error) {
	return newOpenAIToolCallerWithPolicy(baseURL, model, apiKey, false)
}

// NewTrustedOpenAIToolCaller constructs a planner client for an operator-declared
// environment endpoint that may resolve to RFC1918 private container networks over HTTPS.
func NewTrustedOpenAIToolCaller(baseURL, model, apiKey string) (ToolCaller, error) {
	return newOpenAIToolCallerWithPolicy(baseURL, model, apiKey, true)
}

func newOpenAIToolCaller(baseURL, model, apiKey string) (*openAIToolCaller, error) {
	return newOpenAIToolCallerWithPolicy(baseURL, model, apiKey, false)
}

func newOpenAIToolCallerWithPolicy(baseURL, model, apiKey string, allowTrustedPrivate bool) (*openAIToolCaller, error) {
	endpoint, ok := openAIEndpointWithPolicy(baseURL, allowTrustedPrivate, "chat", "completions")
	if !ok || !validValue(model, 256) ||
		(apiKey == "" && !IsLocalModelHost(endpoint.Hostname())) ||
		(apiKey != "" && (!validValue(apiKey, 4096) || strings.IndexFunc(apiKey, unicode.IsSpace) >= 0)) {
		return nil, errPlannerConfig
	}
	if endpoint.Scheme == "http" && strings.EqualFold(endpoint.Hostname(), "localhost") {
		port := endpoint.Port()
		endpoint.Host = "127.0.0.1"
		if port != "" {
			endpoint.Host = net.JoinHostPort(endpoint.Host, port)
		}
	}
	deepSeek := strings.EqualFold(endpoint.Hostname(), "api.deepseek.com")
	if deepSeek && strings.EqualFold(strings.TrimRight(baseURL, "/"), "https://api.deepseek.com") {
		endpoint.Path = "/chat/completions"
	}
	return &openAIToolCaller{
		endpoint: endpoint.String(),
		model:    model,
		apiKey:   apiKey,
		deepSeek: deepSeek,
		client: &http.Client{
			Transport: modelTransport(allowTrustedPrivate),
			Timeout:   openAITimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *openAIToolCaller) Call(ctx context.Context, messages []ToolMessage, tools []ToolDefinition) (ToolReply, error) {
	payload := struct {
		Model             string            `json:"model"`
		Messages          []ToolMessage     `json:"messages"`
		Tools             []ToolDefinition  `json:"tools"`
		ToolChoice        string            `json:"tool_choice"`
		ParallelToolCalls bool              `json:"parallel_tool_calls"`
		MaxTokens         int               `json:"max_tokens"`
		Thinking          map[string]string `json:"thinking,omitempty"`
	}{Model: c.model, Messages: messages, Tools: tools, ToolChoice: "required", MaxTokens: 1024}
	if c.deepSeek {
		// DeepSeek rejects required tool selection in its default thinking mode.
		payload.Thinking = map[string]string{"type": "disabled"}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return ToolReply{}, decodeFailure("invalid_json")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return ToolReply{}, transportFailure("network_error", errModelUnavailable)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	res, err := c.client.Do(req)
	if err != nil {
		return ToolReply{}, modelTransportError(ctx, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return ToolReply{}, transportFailure("http_non_200", errModelUnavailable)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxProviderResponse+1))
	if err != nil {
		return ToolReply{}, modelTransportError(ctx, err)
	}
	if len(raw) > maxProviderResponse {
		return ToolReply{}, decodeFailure("invalid_json")
	}
	return decodeToolReply(raw)
}

func modelTransportError(ctx context.Context, err error) error {
	var netErr net.Error
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return transportFailure("network_error", context.Canceled)
	case errors.Is(ctx.Err(), context.DeadlineExceeded),
		errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return transportFailure("timeout", context.DeadlineExceeded)
	default:
		// Transport errors can include deployment URLs and credential details.
		return transportFailure("network_error", errModelUnavailable)
	}
}

func decodeToolReply(raw []byte) (ToolReply, error) {
	if !utf8.Valid(raw) || !json.Valid(raw) || !validJSONKeys(json.NewDecoder(bytes.NewReader(raw)), 0) {
		return ToolReply{}, decodeFailure("invalid_json")
	}
	var body struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Role      string     `json:"role"`
				Content   *string    `json:"content"`
				Refusal   *string    `json:"refusal"`
				ToolCalls []ToolCall `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage *TokenUsage `json:"usage"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || len(body.Choices) != 1 || body.Usage != nil && !validUsage(*body.Usage) {
		return ToolReply{}, decodeFailure("invalid_json")
	}
	choice := body.Choices[0]
	msg := choice.Message
	var reply ToolReply
	if body.Usage != nil {
		reply.Usage, reply.UsageReported = *body.Usage, true
	}
	switch {
	case msg.Refusal != nil && strings.TrimSpace(*msg.Refusal) != "":
		return reply, decodeFailure("refusal")
	case len(msg.ToolCalls) > 1:
		return reply, decodeFailure("multi_tool_call")
	case choice.FinishReason != "tool_calls" || msg.Role != "assistant":
		return reply, decodeFailure("finish_reason")
	case len(msg.ToolCalls) == 0 || !validToolCall(msg.ToolCalls[0]):
		return reply, decodeFailure("missing_tool_call")
	default:
		// An accompanying content field has no effect on the plan.
		reply.Call = msg.ToolCalls[0]
		return reply, nil
	}
}
