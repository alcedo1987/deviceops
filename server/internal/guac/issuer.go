// ============================================================
// issuer.go - Guacamole authToken 签发（S2a-2 · ADR-20260614-04 D4）
// ============================================================
// 把 JSON-auth 的 data 串经 POST <guac>/api/tokens 换成一次性 opaque authToken;
// 前端只取得不透明的 Guacamole 会话 token。
// ============================================================

package guac

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Issuer：用 data 串换 Guacamole authToken。
type Issuer interface {
	IssueToken(ctx context.Context, data string) (authToken string, err error)
}

// HTTPIssuer：向 guacamole web(Tomcat)POST /api/tokens。
type HTTPIssuer struct {
	BaseURL string
	Client  *http.Client
}

// NewHTTPIssuer：baseURL 形如 http://guac:8080/guacamole。
func NewHTTPIssuer(baseURL string) *HTTPIssuer {
	return &HTTPIssuer{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Client:  &http.Client{Timeout: 10 * time.Second},
	}
}

func (h *HTTPIssuer) IssueToken(ctx context.Context, data string) (string, error) {
	form := url.Values{"data": {data}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.BaseURL+"/api/tokens",
		strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := h.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("guac: /api/tokens 返回 %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		AuthToken string `json:"authToken"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("guac: 解析 token 响应失败: %w", err)
	}
	if out.AuthToken == "" {
		return "", fmt.Errorf("guac: 响应缺 authToken")
	}
	return out.AuthToken, nil
}
