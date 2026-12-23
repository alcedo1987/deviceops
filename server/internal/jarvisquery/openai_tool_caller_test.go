package jarvisquery

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

type modelRoundTrip func(*http.Request) (*http.Response, error)

func (f modelRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestOpenAICompatibleToolRequestAndResponse(t *testing.T) {
	const apiKey = "synthetic-provider-token"
	t.Setenv("DEVICEOPS_JARVIS_PLANNER_ENABLED", "1")
	t.Setenv("DEVICEOPS_JARVIS_PLANNER_BASE_URL", "https://planner.invalid/proxy/v1")
	t.Setenv("DEVICEOPS_JARVIS_PLANNER_MODEL", "synthetic-model")
	t.Setenv("DEVICEOPS_JARVIS_PLANNER_API_KEY", apiKey)
	caller, err := OpenAIToolCallerFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	c := caller.(*openAIToolCaller)
	if c.client.Timeout != openAITimeout || c.client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("model client must bound calls and prohibit redirects")
	}
	c.client.Transport = modelRoundTrip(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodPost || req.URL.String() != "https://planner.invalid/proxy/v1/chat/completions" ||
			req.Header.Get("Authorization") != "Bearer "+apiKey || req.Header.Get("Content-Type") != "application/json" {
			t.Fatal("unexpected wire request")
		}
		raw, err := io.ReadAll(req.Body)
		if err != nil || strings.Contains(string(raw), apiKey) {
			t.Fatal("failed to read request or token leaked into body")
		}
		var body struct {
			Model             string           `json:"model"`
			Messages          []ToolMessage    `json:"messages"`
			Tools             []ToolDefinition `json:"tools"`
			ToolChoice        string           `json:"tool_choice"`
			ParallelToolCalls bool             `json:"parallel_tool_calls"`
			MaxTokens         int              `json:"max_tokens"`
			Thinking          json.RawMessage  `json:"thinking"`
		}
		if err := json.Unmarshal(raw, &body); err != nil || body.Model != "synthetic-model" || body.ToolChoice != "required" ||
			body.ParallelToolCalls || body.MaxTokens <= 0 || len(body.Thinking) != 0 || len(body.Tools) != 2 || body.Tools[1].Function.Name != rejectQueryTool ||
			len(body.Messages) != 2 || body.Messages[1].Content != "有多少在线设备" {
			t.Fatalf("wrong body: %+v, %v", body, err)
		}
		return modelResponse(200, providerToolJSON(`{"action":"aggregate","status":"online"}`)), nil
	})
	got, err := NewConsolePlanner(c).Plan(t.Context(), PlanInput{Input: "有多少在线设备", Scope: Scope{Global: true}})
	if err != nil || got.Source != "model" || got.Query.DatasetID != DatasetDevices || got.Usage.TotalTokens != 5 {
		t.Fatalf("wrong plan: %+v, %v", got, err)
	}
}

func TestDeepSeekToolRequestDisablesThinking(t *testing.T) {
	c, err := newOpenAIToolCaller("https://api.deepseek.com", "deepseek-flash", "synthetic-provider-token")
	if err != nil {
		t.Fatal(err)
	}
	c.client.Transport = modelRoundTrip(func(req *http.Request) (*http.Response, error) {
		var body struct {
			ToolChoice string `json:"tool_choice"`
			Thinking   struct {
				Type string `json:"type"`
			} `json:"thinking"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil || req.URL.Path != "/chat/completions" ||
			body.ToolChoice != "required" || body.Thinking.Type != "disabled" {
			t.Fatalf("wrong DeepSeek request path or required tool options: %s, %+v, %v", req.URL.Path, body, err)
		}
		return modelResponse(http.StatusOK, providerToolJSON(`{"action":"aggregate"}`)), nil
	})
	if _, err := c.Call(t.Context(), nil, consoleToolDefinitions(false, false, false, false, false)); err != nil {
		t.Fatal(err)
	}
}

func TestDecodeToolReplyAllowsContentWithSingleTool(t *testing.T) {
	valid := providerToolJSON(`{"action":"aggregate","platform":"android"}`)
	valid = strings.Replace(valid, `"content":null`, `"content":"我先查询设备数量。"`, 1)
	reply, err := decodeToolReply([]byte(valid))
	if err != nil || reply.Call.Function.Name != queryDevicesTool || reply.Usage.TotalTokens != 5 {
		t.Fatalf("valid tool response: %+v, %v", reply, err)
	}
}

func TestOpenAICompatibleClientFailsClosedWithoutRawOutput(t *testing.T) {
	const privatePayload = "synthetic provider private detail"
	valid := providerToolJSON(`{"action":"aggregate"}`)
	tests := []struct {
		name, body  string
		status      int
		want        error
		stage, code string
	}{
		{"non-text content", strings.Replace(valid, `"content":null`, `"content":{"text":"unexpected"}`, 1), 200, errInvalidToolReply, "decode", "invalid_json"},
		{"refusal", strings.Replace(valid, `"content":null`, `"refusal":"`+privatePayload+`"`, 1), 200, errInvalidToolReply, "decode", "refusal"},
		{"duplicate transport field", strings.Replace(valid, `"content":null`, `"content":"`+privatePayload+`","content":null`, 1), 200, errInvalidToolReply, "decode", "invalid_json"},
		{"truncated choice", strings.Replace(valid, `"finish_reason":"tool_calls"`, `"finish_reason":"length"`, 1), 200, errInvalidToolReply, "decode", "finish_reason"},
		{"over response limit", strings.Repeat(" ", maxProviderResponse) + valid, 200, errInvalidToolReply, "decode", "invalid_json"},
		{"trailing JSON", valid + `{}`, 200, errInvalidToolReply, "decode", "invalid_json"},
		{"missing tool", `{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","tool_calls":[]}}]}`, 200, errInvalidToolReply, "decode", "missing_tool_call"},
		{"multiple tools", `{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","tool_calls":[{},{}]}}]}`, 200, errInvalidToolReply, "decode", "multi_tool_call"},
		{"private error response", privatePayload, 403, errModelUnavailable, "transport", "http_non_200"},
		{"redirect", privatePayload, 302, errModelUnavailable, "transport", "http_non_200"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, err := newOpenAIToolCaller("https://planner.invalid/v1/chat/completions", "synthetic", "key")
			if err != nil {
				t.Fatal(err)
			}
			client.client.Transport = modelRoundTrip(func(*http.Request) (*http.Response, error) {
				r := modelResponse(tt.status, tt.body)
				r.Header.Set("Location", "https://unsafe-redirect.invalid/")
				return r, nil
			})
			_, err = client.Call(t.Context(), nil, nil)
			var failure *plannerToolError
			if !errors.Is(err, tt.want) || !errors.As(err, &failure) || failure.stage != tt.stage || failure.code != tt.code ||
				strings.Contains(fmt.Sprint(err), privatePayload) {
				t.Fatalf("expected sanitized %s/%s error %v, got %v", tt.stage, tt.code, tt.want, err)
			}
		})
	}
}

func TestOpenAICompatibleClientRequiresOptInAndSafeEndpoint(t *testing.T) {
	t.Setenv("DEVICEOPS_JARVIS_PLANNER_ENABLED", "")
	t.Setenv("DEVICEOPS_JARVIS_PLANNER_API_KEY", "synthetic-key")
	if caller, err := OpenAIToolCallerFromEnv(); caller != nil || err != nil {
		t.Fatalf("model unexpectedly enabled: %v", err)
	}
	for _, endpoint := range []string{
		"http://planner.invalid/v1",
		"https://secret@planner.invalid/v1",
		"https://planner.invalid/v1?key=secret",
		"https://planner.invalid/v1#secret",
	} {
		if _, err := newOpenAIToolCaller(endpoint, "synthetic", "key"); !errors.Is(err, errPlannerConfig) {
			t.Fatalf("invalid endpoint accepted: %v", err)
		}
	}
	if c, err := newOpenAIToolCaller("http://127.0.0.1:9000", "synthetic", "key"); err != nil ||
		c.endpoint != "http://127.0.0.1:9000/v1/chat/completions" {
		t.Fatalf("loopback fixture configuration: %v", err)
	}
}

func providerToolJSON(args string) string {
	return fmt.Sprintf(`{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"fixture-call","type":"function","function":{"name":"query_devices_current","arguments":%q}}]}}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}`, args)
}

func modelResponse(status int, raw string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw))}
}
