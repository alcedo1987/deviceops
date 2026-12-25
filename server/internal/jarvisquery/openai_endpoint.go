package jarvisquery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	probeTimeout       = 8 * time.Second
	maxProbeRespBytes  = 64 << 10
	dockerHostInternal = "host.docker.internal"
)

var (
	errBlockedEndpoint = errors.New("endpoint address is blocked by SSRF policy")
	cgnatPrefix        = netip.MustParsePrefix("100.64.0.0/10")
	linkLocalV4Prefix  = netip.MustParsePrefix("169.254.0.0/16")
	linkLocalV6Prefix  = netip.MustParsePrefix("fe80::/10")
	thisNetV4Prefix    = netip.MustParsePrefix("0.0.0.0/8")
)

// ProbeResult carries a sanitized connectivity check outcome for admin UI feedback.
type ProbeResult struct {
	OK         bool   `json:"ok"`
	LatencyMS  int64  `json:"latency_ms"`
	StatusCode int    `json:"status_code,omitempty"`
	Dimensions int    `json:"dimensions,omitempty"`
	ErrorCode  string `json:"error_code,omitempty"`
	Message    string `json:"message"`
}

func loopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

// IsLocalModelHost reports whether host is an explicitly allowed local model
// target (loopback or Docker host-gateway).
func IsLocalModelHost(host string) bool {
	return loopbackHost(host) || strings.EqualFold(host, dockerHostInternal)
}

// openAIEndpoint validates an OpenAI-compatible base URL under A3 SSRF policy:
//   - Remote endpoints require https:// and reject literal private/link-local/metadata/CGNAT IPs.
//   - Local model hosts (127.0.0.1, ::1, localhost, host.docker.internal) allow http:// or https://.
func openAIEndpoint(baseURL string, routes ...string) (*url.URL, bool) {
	return openAIEndpointWithPolicy(baseURL, false, routes...)
}

func openAIEndpointWithPolicy(baseURL string, allowTrustedPrivate bool, routes ...string) (*url.URL, bool) {
	endpoint, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" ||
		endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Opaque != "" {
		return nil, false
	}
	host := endpoint.Hostname()
	if port := endpoint.Port(); port != "" {
		n, convErr := strconv.Atoi(port)
		if convErr != nil || n < 1 || n > 65535 {
			return nil, false
		}
	}
	local := IsLocalModelHost(host)
	if endpoint.Scheme != "https" && (endpoint.Scheme != "http" || !local) {
		return nil, false
	}
	// Reject literal blocked IPs immediately (before any dial attempt).
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		if !allowedDialIPWithPolicy(host, addr, allowTrustedPrivate) {
			return nil, false
		}
	}
	currentPath := strings.TrimRight(endpoint.Path, "/")
	joined := strings.Join(routes, "/")
	switch {
	case strings.HasSuffix(currentPath, "/"+joined):
		endpoint.Path = currentPath
	case strings.HasSuffix(currentPath, "/v1"),
		strings.HasSuffix(currentPath, "/v2"),
		strings.HasSuffix(currentPath, "/v3"),
		strings.HasSuffix(currentPath, "/v4"):
		endpoint = endpoint.JoinPath(routes...)
	default:
		endpoint = endpoint.JoinPath(append([]string{"v1"}, routes...)...)
	}
	return endpoint, true
}

func allowedDialIP(host string, addr netip.Addr) bool {
	return allowedDialIPWithPolicy(host, addr, false)
}

func allowedDialIPWithPolicy(host string, addr netip.Addr, allowTrustedPrivate bool) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	// Always block cloud metadata / link-local / CGNAT (includes 169.254.169.254 and 100.100.100.200).
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		linkLocalV4Prefix.Contains(addr) || linkLocalV6Prefix.Contains(addr) || cgnatPrefix.Contains(addr) {
		return false
	}
	if loopbackHost(host) {
		return addr.IsLoopback()
	}
	if strings.EqualFold(host, dockerHostInternal) {
		// Container runtimes resolve host.docker.internal to private or virtual
		// gateway ranges (e.g. 192.168.65.254, 172.17.0.1, 0.250.250.254 on OrbStack).
		// Cloud metadata / link-local / CGNAT / unspecified / multicast are already rejected above.
		return true
	}
	if allowTrustedPrivate && addr.IsPrivate() {
		// Operator-declared environment endpoints (e.g. internal HTTPS sidecar
		// https://embedder:8444/v1) may resolve to RFC1918 container networks,
		// while cloud metadata / link-local / CGNAT / loopback remain blocked.
		return true
	}
	// Remote HTTPS endpoints must resolve strictly to public routable IPs.
	return !addr.IsLoopback() && !addr.IsPrivate() && !thisNetV4Prefix.Contains(addr)
}

func safeModelTransport() *http.Transport {
	return modelTransport(false)
}

func modelTransport(allowTrustedPrivate bool) *http.Transport {
	transport := &http.Transport{ForceAttemptHTTP2: true}
	if baseline, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = baseline.Clone()
	}
	transport.Proxy = nil
	transport.MaxResponseHeaderBytes = 32 << 10
	dialer := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, errBlockedEndpoint
		}
		if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
			if !allowedDialIPWithPolicy(host, addr, allowTrustedPrivate) {
				return nil, errBlockedEndpoint
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(addr.Unmap().String(), port))
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, err
		}
		var verified []string
		for _, ip := range ips {
			addr, ok := netip.AddrFromSlice(ip.IP)
			if !ok || !allowedDialIPWithPolicy(host, addr, allowTrustedPrivate) {
				return nil, errBlockedEndpoint
			}
			verified = append(verified, addr.Unmap().String())
		}
		var lastErr error
		for _, ipStr := range verified {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ipStr, port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
	return transport
}

// ValidateOpenAIConfig validates a planner or embedding configuration without making network calls.
func ValidateOpenAIConfig(kind, baseURL, model, apiKey string) error {
	return validateOpenAIConfigWithPolicy(kind, baseURL, model, apiKey, false)
}

// ValidateTrustedOpenAIConfig validates an operator-declared environment endpoint
// that is permitted to target RFC1918 private sidecars over HTTPS.
func ValidateTrustedOpenAIConfig(kind, baseURL, model, apiKey string) error {
	return validateOpenAIConfigWithPolicy(kind, baseURL, model, apiKey, true)
}

func validateOpenAIConfigWithPolicy(kind, baseURL, model, apiKey string, allowTrustedPrivate bool) error {
	switch kind {
	case "planner":
		_, err := newOpenAIToolCallerWithPolicy(baseURL, model, apiKey, allowTrustedPrivate)
		return err
	case "embedding":
		_, err := newOpenAIEmbedderWithPolicy(baseURL, model, apiKey, allowTrustedPrivate)
		return err
	default:
		return errPlannerConfig
	}
}

// ProbeOpenAIChat tests connectivity and credentials against an OpenAI-compatible chat endpoint.
func ProbeOpenAIChat(ctx context.Context, baseURL, model, apiKey string) ProbeResult {
	return probeOpenAIChatWithPolicy(ctx, baseURL, model, apiKey, false)
}

// ProbeTrustedOpenAIChat probes an operator-declared environment chat endpoint.
func ProbeTrustedOpenAIChat(ctx context.Context, baseURL, model, apiKey string) ProbeResult {
	return probeOpenAIChatWithPolicy(ctx, baseURL, model, apiKey, true)
}

func probeOpenAIChatWithPolicy(ctx context.Context, baseURL, model, apiKey string, allowTrustedPrivate bool) ProbeResult {
	caller, err := newOpenAIToolCallerWithPolicy(baseURL, model, apiKey, allowTrustedPrivate)
	if err != nil {
		return ProbeResult{OK: false, ErrorCode: "INVALID_CONFIG", Message: "模型配置无效：远程地址须为 https:// 且必填 API Key；本地模型仅支持 127.0.0.1 / localhost / host.docker.internal。"}
	}
	return probeOpenAIChatClient(ctx, caller)
}

func probeOpenAIChatClient(ctx context.Context, caller *openAIToolCaller) ProbeResult {
	started := time.Now()
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	payload := struct {
		Model       string        `json:"model"`
		Messages    []ToolMessage `json:"messages"`
		MaxTokens   int           `json:"max_tokens"`
		Temperature float64       `json:"temperature"`
	}{
		Model:       caller.model,
		Messages:    []ToolMessage{{Role: "user", Content: "ping"}},
		MaxTokens:   8,
		Temperature: 0,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return ProbeResult{OK: false, ErrorCode: "INVALID_CONFIG", Message: "无法构造探测请求。"}
	}
	req, err := http.NewRequestWithContext(probeCtx, http.MethodPost, caller.endpoint, bytes.NewReader(body))
	if err != nil {
		return ProbeResult{OK: false, ErrorCode: "INVALID_CONFIG", Message: "无法构造探测请求。"}
	}
	req.Header.Set("Content-Type", "application/json")
	if caller.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+caller.apiKey)
	}
	client := *caller.client
	client.Timeout = probeTimeout
	res, err := client.Do(req)
	latency := time.Since(started).Milliseconds()
	if err != nil {
		return classifyProbeTransportError(probeCtx, err, latency)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		return classifyProbeHTTPStatus(res.StatusCode, latency)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxProbeRespBytes+1))
	if err != nil {
		return classifyProbeTransportError(probeCtx, err, latency)
	}
	if len(raw) > maxProbeRespBytes || !json.Valid(raw) {
		return ProbeResult{OK: false, LatencyMS: latency, StatusCode: res.StatusCode, ErrorCode: "INVALID_RESPONSE", Message: "模型接口返回非预期响应格式，请确认 Base URL 为 OpenAI 兼容端点。"}
	}
	var parsed struct {
		Choices []json.RawMessage `json:"choices"`
	}
	if json.Unmarshal(raw, &parsed) != nil || len(parsed.Choices) == 0 {
		return ProbeResult{OK: false, LatencyMS: latency, StatusCode: res.StatusCode, ErrorCode: "INVALID_RESPONSE", Message: "接口返回缺少 choices 字段，请确认端点支持 Chat Completions。"}
	}
	return ProbeResult{OK: true, LatencyMS: latency, StatusCode: res.StatusCode, Message: "连接测试成功，模型响应正常。"}
}

// ProbeOpenAIEmbedding tests connectivity and vector output against an OpenAI-compatible embedding endpoint.
func ProbeOpenAIEmbedding(ctx context.Context, baseURL, model, apiKey string) ProbeResult {
	return probeOpenAIEmbeddingWithPolicy(ctx, baseURL, model, apiKey, false)
}

// ProbeTrustedOpenAIEmbedding probes an operator-declared environment embedding endpoint.
func ProbeTrustedOpenAIEmbedding(ctx context.Context, baseURL, model, apiKey string) ProbeResult {
	return probeOpenAIEmbeddingWithPolicy(ctx, baseURL, model, apiKey, true)
}

func probeOpenAIEmbeddingWithPolicy(ctx context.Context, baseURL, model, apiKey string, allowTrustedPrivate bool) ProbeResult {
	embedder, err := newOpenAIEmbedderWithPolicy(baseURL, model, apiKey, allowTrustedPrivate)
	if err != nil {
		return ProbeResult{OK: false, ErrorCode: "INVALID_CONFIG", Message: "Embedding 配置无效：远程地址须为 https:// 且必填 API Key；本地服务仅支持 127.0.0.1 / localhost / host.docker.internal。"}
	}
	return probeOpenAIEmbeddingClient(ctx, embedder)
}

func probeOpenAIEmbeddingClient(ctx context.Context, embedder *openAIEmbedder) ProbeResult {
	started := time.Now()
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	body, err := json.Marshal(struct {
		Model string   `json:"model"`
		Input []string `json:"input"`
	}{embedder.model, []string{"deviceops connectivity check"}})
	if err != nil {
		return ProbeResult{OK: false, ErrorCode: "INVALID_CONFIG", Message: "无法构造 Embedding 探测请求。"}
	}
	req, err := http.NewRequestWithContext(probeCtx, http.MethodPost, embedder.endpoint, bytes.NewReader(body))
	if err != nil {
		return ProbeResult{OK: false, ErrorCode: "INVALID_CONFIG", Message: "无法构造 Embedding 探测请求。"}
	}
	req.Header.Set("Content-Type", "application/json")
	if embedder.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+embedder.apiKey)
	}
	client := *embedder.client
	client.Timeout = probeTimeout
	res, err := client.Do(req)
	latency := time.Since(started).Milliseconds()
	if err != nil {
		return classifyProbeTransportError(probeCtx, err, latency)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		return classifyProbeHTTPStatus(res.StatusCode, latency)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxEmbeddingResponse+1))
	if err != nil {
		return classifyProbeTransportError(probeCtx, err, latency)
	}
	vectors, err := decodeEmbeddings(raw, 1)
	if err != nil || len(vectors) != 1 {
		return ProbeResult{OK: false, LatencyMS: latency, StatusCode: res.StatusCode, ErrorCode: "INVALID_RESPONSE", Message: "接口返回非标准 Embedding 向量格式。"}
	}
	return ProbeResult{
		OK:         true,
		LatencyMS:  latency,
		StatusCode: res.StatusCode,
		Dimensions: len(vectors[0]),
		Message:    "Embedding 连接测试成功。",
	}
}

func classifyProbeTransportError(ctx context.Context, err error, latency int64) ProbeResult {
	var netErr net.Error
	switch {
	case errors.Is(err, errBlockedEndpoint):
		return ProbeResult{OK: false, LatencyMS: latency, ErrorCode: "BLOCKED_ENDPOINT", Message: "目标地址被安全策略拦截（禁止访问私网、云元数据及未授权内网地址）。"}
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		return ProbeResult{OK: false, LatencyMS: latency, ErrorCode: "TIMEOUT", Message: "连接模型服务超时，请检查网络或端点地址。"}
	default:
		return ProbeResult{OK: false, LatencyMS: latency, ErrorCode: "NETWORK_ERROR", Message: "无法连接到模型服务，请检查域名、端口与 TLS 证书。"}
	}
}

func classifyProbeHTTPStatus(code int, latency int64) ProbeResult {
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return ProbeResult{OK: false, LatencyMS: latency, StatusCode: code, ErrorCode: "AUTH_FAILED", Message: "鉴权失败（HTTP " + strconv.Itoa(code) + "），请核对 API Key 是否正确或有权限访问该模型。"}
	case code == http.StatusNotFound:
		return ProbeResult{OK: false, LatencyMS: latency, StatusCode: code, ErrorCode: "NOT_FOUND", Message: "接口或模型不存在（HTTP 404），请核对 Base URL 与模型 ID。"}
	case code == http.StatusTooManyRequests:
		return ProbeResult{OK: false, LatencyMS: latency, StatusCode: code, ErrorCode: "RATE_LIMITED", Message: "模型服务触发限流或配额不足（HTTP 429）。"}
	case code >= 300 && code < 400:
		return ProbeResult{OK: false, LatencyMS: latency, StatusCode: code, ErrorCode: "REDIRECT_BLOCKED", Message: "安全策略拒绝跟随重定向（HTTP " + strconv.Itoa(code) + "），请填写最终端点 URL。"}
	default:
		return ProbeResult{OK: false, LatencyMS: latency, StatusCode: code, ErrorCode: "HTTP_ERROR", Message: "模型服务返回异常状态（HTTP " + strconv.Itoa(code) + "），请核对模型名称与参数。"}
	}
}
