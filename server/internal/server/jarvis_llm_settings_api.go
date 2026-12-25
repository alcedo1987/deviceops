package server

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

const (
	jarvisAISettingsPath     = "/api/v1/ops/ai/settings"
	jarvisAISettingsTestPath = "/api/v1/ops/ai/settings/test"
	jarvisAISettingsMaxBody  = 16 << 10
)

// LLMProviderPreset describes a curated OpenAI-compatible provider option for the console UI.
type LLMProviderPreset struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	BaseURL     string `json:"base_url"`
	Model       string `json:"model"`
	KeyOptional bool   `json:"key_optional,omitempty"`
	Hint        string `json:"hint,omitempty"`
}

var plannerProviderPresets = []LLMProviderPreset{
	{ID: "deepseek", Label: "DeepSeek", BaseURL: "https://api.deepseek.com/v1", Model: "deepseek-chat", Hint: "国内直连友好，性价比高"},
	{ID: "openrouter", Label: "OpenRouter", BaseURL: "https://openrouter.ai/api/v1", Model: "openai/gpt-4o-mini", Hint: "聚合 OpenAI / Claude / Gemini 等多厂商模型"},
	{ID: "openai", Label: "OpenAI", BaseURL: "https://api.openai.com/v1", Model: "gpt-4o-mini", Hint: "官方 OpenAI Chat Completions"},
	{ID: "dashscope", Label: "通义千问 (DashScope)", BaseURL: "https://dashscope.aliyuncs.com/compatible-mode/v1", Model: "qwen-plus", Hint: "阿里云百炼 OpenAI 兼容模式"},
	{ID: "zhipu", Label: "智谱 GLM", BaseURL: "https://open.bigmodel.cn/api/paas/v4", Model: "glm-4-flash", Hint: "智谱开放平台 v4 接口"},
	{ID: "moonshot", Label: "Moonshot (Kimi)", BaseURL: "https://api.moonshot.cn/v1", Model: "moonshot-v1-8k", Hint: "月之暗面 Kimi API"},
	{ID: "ollama", Label: "Ollama（本地模型）", BaseURL: "http://host.docker.internal:11434/v1", Model: "qwen2.5:7b", KeyOptional: true, Hint: "Docker 容器访问宿主机 Ollama 用 host.docker.internal；本机直接运行请填 http://127.0.0.1:11434/v1"},
	{ID: "custom", Label: "自定义 OpenAI 兼容", BaseURL: "", Model: "", Hint: "支持任何 HTTPS 远程或本地 OpenAI 兼容接口"},
}

var embeddingProviderPresets = []LLMProviderPreset{
	{ID: "openai", Label: "OpenAI", BaseURL: "https://api.openai.com/v1", Model: "text-embedding-3-small"},
	{ID: "dashscope", Label: "通义千问 (DashScope)", BaseURL: "https://dashscope.aliyuncs.com/compatible-mode/v1", Model: "text-embedding-v3"},
	{ID: "ollama", Label: "Ollama（本地模型）", BaseURL: "http://host.docker.internal:11434/v1", Model: "nomic-embed-text", KeyOptional: true},
	{ID: "custom", Label: "自定义 OpenAI 兼容", BaseURL: "", Model: ""},
}

type jarvisLLMEffective struct {
	Source string // "console" | "env" | "none"

	PlannerEnabled    bool
	PlannerProvider   string
	PlannerBaseURL    string
	PlannerModel      string
	PlannerAPIKey     string
	PlannerAPIKeyHint string

	EmbeddingEnabled    bool
	EmbeddingProvider   string
	EmbeddingBaseURL    string
	EmbeddingModel      string
	EmbeddingAPIKey     string
	EmbeddingAPIKeyHint string

	Revision  int64
	UpdatedBy string
	UpdatedAt time.Time
}

type jarvisLLMRuntimeStatus struct {
	Source          string
	PlannerActive   bool
	PlannerMode     string // "llm" | "rule_fallback"
	EmbeddingActive bool
	EmbeddingMode   string // "hybrid" | "bm25_fallback"
}

// JarvisLLMManager coordinates console-managed and environment-configured LLM
// settings and atomically hot-reloads Planner, DraftPlanner, and Retriever.
type JarvisLLMManager struct {
	server    *Server
	pg        *store.PGStore
	masterKey []byte
	draftKey  *[32]byte
	locked    bool
	envSeed   jarvisLLMEffective

	mu     sync.RWMutex
	active jarvisLLMEffective
	status jarvisLLMRuntimeStatus
}

// NewJarvisLLMManager constructs a manager backed by pg (optional) and env vars.
func NewJarvisLLMManager(srv *Server, pg *store.PGStore, masterKey []byte, draftKey *[32]byte, locked bool) *JarvisLLMManager {
	envSeed := readJarvisLLMEnv()
	return &JarvisLLMManager{
		server:    srv,
		pg:        pg,
		masterKey: masterKey,
		draftKey:  draftKey,
		locked:    locked,
		envSeed:   envSeed,
		status: jarvisLLMRuntimeStatus{
			Source:        "none",
			PlannerMode:   "rule_fallback",
			EmbeddingMode: "bm25_fallback",
		},
	}
}

func readJarvisLLMEnv() jarvisLLMEffective {
	plannerEnabled := os.Getenv("DEVICEOPS_JARVIS_PLANNER_ENABLED") == "1"
	plannerBaseURL := strings.TrimSpace(os.Getenv("DEVICEOPS_JARVIS_PLANNER_BASE_URL"))
	plannerModel := strings.TrimSpace(os.Getenv("DEVICEOPS_JARVIS_PLANNER_MODEL"))
	plannerKey := strings.TrimSpace(os.Getenv("DEVICEOPS_JARVIS_PLANNER_API_KEY"))

	embeddingEnabled := os.Getenv("DEVICEOPS_JARVIS_EMBEDDING_ENABLED") == "1"
	embeddingBaseURL := strings.TrimSpace(os.Getenv("DEVICEOPS_JARVIS_EMBEDDING_BASE_URL"))
	embeddingModel := strings.TrimSpace(os.Getenv("DEVICEOPS_JARVIS_EMBEDDING_MODEL"))
	embeddingKey := strings.TrimSpace(os.Getenv("DEVICEOPS_JARVIS_EMBEDDING_API_KEY"))

	src := "none"
	if plannerEnabled || embeddingEnabled {
		src = "env"
	}
	return jarvisLLMEffective{
		Source:              src,
		PlannerEnabled:      plannerEnabled,
		PlannerProvider:     inferProviderID(plannerBaseURL, plannerProviderPresets),
		PlannerBaseURL:      plannerBaseURL,
		PlannerModel:        plannerModel,
		PlannerAPIKey:       plannerKey,
		PlannerAPIKeyHint:   store.MaskLLMAPIKey(plannerKey),
		EmbeddingEnabled:    embeddingEnabled,
		EmbeddingProvider:   inferProviderID(embeddingBaseURL, embeddingProviderPresets),
		EmbeddingBaseURL:    embeddingBaseURL,
		EmbeddingModel:      embeddingModel,
		EmbeddingAPIKey:     embeddingKey,
		EmbeddingAPIKeyHint: store.MaskLLMAPIKey(embeddingKey),
		Revision:            1,
	}
}

func inferProviderID(baseURL string, presets []LLMProviderPreset) string {
	lower := strings.ToLower(strings.TrimSpace(baseURL))
	if lower == "" {
		return ""
	}
	for _, p := range presets {
		if p.BaseURL == "" {
			continue
		}
		if strings.HasPrefix(lower, strings.ToLower(strings.TrimSuffix(p.BaseURL, "/v1"))) {
			return p.ID
		}
	}
	if strings.Contains(lower, "127.0.0.1:11434") || strings.Contains(lower, "localhost:11434") || strings.Contains(lower, "host.docker.internal:11434") {
		return "ollama"
	}
	return "custom"
}

// ConfigureJarvisLLMManager attaches the manager to the server before routing.
func (srv *Server) ConfigureJarvisLLMManager(mgr *JarvisLLMManager) {
	srv.jarvisRuntimeMu.Lock()
	srv.jarvisLLM = mgr
	srv.jarvisRuntimeMu.Unlock()
}

func (srv *Server) jarvisLLMManager() *JarvisLLMManager {
	srv.jarvisRuntimeMu.RLock()
	mgr := srv.jarvisLLM
	srv.jarvisRuntimeMu.RUnlock()
	return mgr
}

// HasJarvisLLMManager reports whether a console-managed LLM manager is attached.
func (srv *Server) HasJarvisLLMManager() bool {
	return srv.jarvisLLMManager() != nil
}

func (srv *Server) jarvisPlannerMode() string {
	if mgr := srv.jarvisLLMManager(); mgr != nil {
		return mgr.Status().PlannerMode
	}
	return "rule_fallback"
}

func (srv *Server) jarvisEmbeddingMode() string {
	if mgr := srv.jarvisLLMManager(); mgr != nil {
		return mgr.Status().EmbeddingMode
	}
	return "bm25_fallback"
}

// Status returns the current thread-safe runtime AI status snapshot.
func (m *JarvisLLMManager) Status() jarvisLLMRuntimeStatus {
	m.mu.RLock()
	st := m.status
	m.mu.RUnlock()
	return st
}

// Bootstrap loads effective settings (respecting lock & env defaults) and applies them.
func (m *JarvisLLMManager) Bootstrap(ctx context.Context) {
	if m.locked {
		m.applyEffective(ctx, m.envSeed)
		return
	}
	if m.pg != nil {
		rec, err := m.pg.GetJarvisLLMSettings(ctx, m.masterKey)
		if err == nil && (rec.Revision > 1 || rec.UpdatedBy != "" || rec.PlannerEnabled || rec.EmbeddingEnabled) {
			m.applyEffective(ctx, effectiveFromRecord(rec))
			return
		}
		if err != nil {
			log.Printf("JARVIS_LLM_SETTINGS_LOAD_DEGRADED: %v", err)
		}
	}
	m.applyEffective(ctx, m.envSeed)
}

func effectiveFromRecord(rec store.JarvisLLMSettingsRecord) jarvisLLMEffective {
	return jarvisLLMEffective{
		Source:              "console",
		PlannerEnabled:      rec.PlannerEnabled,
		PlannerProvider:     rec.PlannerProvider,
		PlannerBaseURL:      rec.PlannerBaseURL,
		PlannerModel:        rec.PlannerModel,
		PlannerAPIKey:       rec.PlannerAPIKey,
		PlannerAPIKeyHint:   rec.PlannerAPIKeyHint,
		EmbeddingEnabled:    rec.EmbeddingEnabled,
		EmbeddingProvider:   rec.EmbeddingProvider,
		EmbeddingBaseURL:    rec.EmbeddingBaseURL,
		EmbeddingModel:      rec.EmbeddingModel,
		EmbeddingAPIKey:     rec.EmbeddingAPIKey,
		EmbeddingAPIKeyHint: rec.EmbeddingAPIKeyHint,
		Revision:            rec.Revision,
		UpdatedBy:           rec.UpdatedBy,
		UpdatedAt:           rec.UpdatedAt,
	}
}

func normalizedBaseURL(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

func sameOriginBaseURL(a, b string) bool {
	ua, errA := url.Parse(strings.TrimSpace(a))
	ub, errB := url.Parse(strings.TrimSpace(b))
	if errA != nil || errB != nil || ua.Hostname() == "" || ub.Hostname() == "" {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) &&
		strings.EqualFold(ua.Hostname(), ub.Hostname()) &&
		ua.Port() == ub.Port()
}

func (m *JarvisLLMManager) isTrustedEnvBaseURL(target, baseURL string) bool {
	want := normalizedBaseURL(baseURL)
	if want == "" {
		return false
	}
	var seed string
	if target == "embedding" {
		seed = normalizedBaseURL(m.envSeed.EmbeddingBaseURL)
	} else {
		seed = normalizedBaseURL(m.envSeed.PlannerBaseURL)
	}
	return seed != "" && strings.EqualFold(want, seed)
}

func (m *JarvisLLMManager) applyEffective(ctx context.Context, cfg jarvisLLMEffective) (warnings []string) {
	// 1. Update Retriever first so ConsolePlanner binds the freshest retriever.
	embeddingActive := false
	embeddingMode := "bm25_fallback"
	if cfg.EmbeddingEnabled {
		var (
			embedder jarvisquery.Embedder
			err      error
		)
		if m.isTrustedEnvBaseURL("embedding", cfg.EmbeddingBaseURL) {
			embedder, err = jarvisquery.NewTrustedOpenAIEmbedder(cfg.EmbeddingBaseURL, cfg.EmbeddingModel, cfg.EmbeddingAPIKey)
		} else {
			embedder, err = jarvisquery.NewOpenAIEmbedder(cfg.EmbeddingBaseURL, cfg.EmbeddingModel, cfg.EmbeddingAPIKey)
		}
		if err != nil {
			log.Print("JARVIS_EMBEDDING_CONFIGURATION_UNAVAILABLE")
			m.server.EnableJarvisRetriever(jarvisquery.NewBM25FallbackRetriever("configuration_failed"))
			warnings = append(warnings, "Embedding 配置校验未通过，已自动回退为内置 BM25 检索。")
		} else {
			initCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
			retriever, idxErr := buildJarvisHybridRetriever(initCtx, embedder)
			cancel()
			if idxErr != nil {
				log.Print("JARVIS_EMBEDDING_INDEX_UNAVAILABLE")
				m.server.EnableJarvisRetriever(jarvisquery.NewBM25FallbackRetriever("configuration_failed"))
				warnings = append(warnings, "Embedding 索引初始化失败，已自动回退为内置 BM25 检索；可先点击「测试连接」排查。")
			} else {
				m.server.EnableJarvisRetriever(retriever)
				embeddingActive = true
				embeddingMode = "hybrid"
			}
		}
	} else {
		m.server.EnableJarvisRetriever(jarvisquery.NewBM25FallbackRetriever("embedding_disabled"))
	}

	// 2. Update ConsolePlanner & optional DraftPlanner.
	var caller jarvisquery.ToolCaller
	plannerActive := false
	plannerMode := "rule_fallback"
	if cfg.PlannerEnabled {
		var (
			c   jarvisquery.ToolCaller
			err error
		)
		if m.isTrustedEnvBaseURL("planner", cfg.PlannerBaseURL) {
			c, err = jarvisquery.NewTrustedOpenAIToolCaller(cfg.PlannerBaseURL, cfg.PlannerModel, cfg.PlannerAPIKey)
		} else {
			c, err = jarvisquery.NewOpenAIToolCaller(cfg.PlannerBaseURL, cfg.PlannerModel, cfg.PlannerAPIKey)
		}
		if err != nil {
			log.Print("JARVIS_CONSOLE_PLANNER_CONFIGURATION_UNAVAILABLE")
			warnings = append(warnings, "对话与规划模型配置未生效，已保持内置规则模式。")
		} else {
			caller = c
			plannerActive = true
			plannerMode = "llm"
		}
	}
	m.server.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(caller, m.server.JarvisRetriever()))
	if m.draftKey != nil {
		if caller != nil {
			_ = m.server.EnableJarvisActionDraftPreview(jarvisquery.NewDraftPlanner(caller), *m.draftKey)
		} else {
			m.server.DisableJarvisActionDraftPreview()
		}
	}

	m.mu.Lock()
	m.active = cfg
	m.status = jarvisLLMRuntimeStatus{
		Source:          cfg.Source,
		PlannerActive:   plannerActive,
		PlannerMode:     plannerMode,
		EmbeddingActive: embeddingActive,
		EmbeddingMode:   embeddingMode,
	}
	m.mu.Unlock()
	return warnings
}

func buildJarvisHybridRetriever(ctx context.Context, embedder jarvisquery.Embedder) (jarvisquery.Retriever, error) {
	scope := jarvisquery.Scope{Global: true}
	catalog := jarvisquery.AuthorizedCatalog(scope, true, true)
	for _, entry := range jarvisquery.ConsoleCatalog(scope, false, true, true) {
		if entry.ID != jarvisquery.DatasetDevices {
			catalog = append(catalog, entry)
		}
	}
	return jarvisquery.NewHybridRetriever(ctx, embedder, catalog)
}

func isJarvisAISettingsPath(rawPath string) bool {
	return rawPath == jarvisAISettingsPath || rawPath == jarvisAISettingsTestPath
}

func (srv *Server) registerJarvisAISettings(mux *http.ServeMux) {
	mux.HandleFunc("GET "+jarvisAISettingsPath, srv.handleGetJarvisAISettings)
	mux.HandleFunc("PUT "+jarvisAISettingsPath, srv.handlePutJarvisAISettings)
	mux.HandleFunc("POST "+jarvisAISettingsTestPath, srv.handleTestJarvisAISettings)
}

func (srv *Server) authorizeJarvisAISettings(w http.ResponseWriter, r *http.Request, write bool) (*store.User, *JarvisLLMManager, bool) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.RawPath != "" || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return nil, nil, false
	}
	if !srv.unifiedDashboard || srv.recovery != nil {
		http.NotFound(w, r)
		return nil, nil, false
	}
	mgr := srv.jarvisLLMManager()
	if mgr == nil {
		http.NotFound(w, r)
		return nil, nil, false
	}
	if write && !sameOriginDashboardWrite(r) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "Same-origin dashboard write required")
		return nil, nil, false
	}
	c, err := r.Cookie(dashboardAuthCookieName)
	if err != nil || c.Value == "" || bearerToken(r) != "" {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Dashboard browser session required")
		return nil, nil, false
	}
	digest := hashDashboardAuthToken(c.Value)
	if srv.store == nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "AI settings service unavailable")
		return nil, nil, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var u *store.User
	var view store.RBACAuthorityView
	var authErr error
	if pg, ok := srv.store.(*store.PGStore); ok {
		authErr = withRequestScope(ctx, pg, false, func(held context.Context) {
			u, authErr = pg.GetUserByTokenContext(held, digest)
			if authErr != nil || u == nil || u.PrincipalKind != store.PrincipalHuman || u.ShareScope != nil {
				return
			}
			view, authErr = pg.ReadRBACHumanAuthorityView(held, u.ID, digest, srv.consoleAuthorityOptions(r))
		})
	} else {
		u, authErr = srv.store.GetUserByToken(digest)
	}
	if authErr != nil || u == nil || u.PrincipalKind != store.PrincipalHuman || u.ShareScope != nil {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Dashboard browser session required")
		return nil, nil, false
	}
	if _, ok := srv.store.(*store.PGStore); ok {
		if !view.Scopes["role.manage"].Global || !view.Scopes["membership.manage"].Global {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "需要全局管理员权限才能查看或修改 AI 模型配置。")
			return nil, nil, false
		}
	} else if u.Role != "admin" {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "需要全局管理员权限才能查看或修改 AI 模型配置。")
		return nil, nil, false
	}
	return u, mgr, true
}

type aiModelEndpointView struct {
	Enabled          bool   `json:"enabled"`
	Active           bool   `json:"active"`
	Mode             string `json:"mode"`
	Provider         string `json:"provider"`
	BaseURL          string `json:"base_url"`
	Model            string `json:"model"`
	APIKeyConfigured bool   `json:"api_key_configured"`
	APIKeyHint       string `json:"api_key_hint"`
}

type aiSettingsResponse struct {
	Locked          bool                `json:"locked"`
	Source          string              `json:"source"`
	Revision        int64               `json:"revision"`
	EncryptionReady bool                `json:"encryption_ready"`
	WorkerEnabled   bool                `json:"worker_enabled"`
	UpdatedBy       string              `json:"updated_by,omitempty"`
	UpdatedAt       string              `json:"updated_at,omitempty"`
	Planner         aiModelEndpointView `json:"planner"`
	Embedding       aiModelEndpointView `json:"embedding"`
	Presets         struct {
		Planner   []LLMProviderPreset `json:"planner"`
		Embedding []LLMProviderPreset `json:"embedding"`
	} `json:"presets"`
	Warnings []string `json:"warnings,omitempty"`
}

func (m *JarvisLLMManager) viewResponse(warnings []string) aiSettingsResponse {
	m.mu.RLock()
	cfg := m.active
	st := m.status
	m.mu.RUnlock()

	resp := aiSettingsResponse{
		Locked:          m.locked,
		Source:          st.Source,
		Revision:        cfg.Revision,
		EncryptionReady: len(m.masterKey) == 32 && m.pg != nil,
		WorkerEnabled:   m.server.jarvisWorkerEnabled.Load(),
		UpdatedBy:       cfg.UpdatedBy,
		Planner: aiModelEndpointView{
			Enabled:          cfg.PlannerEnabled,
			Active:           st.PlannerActive,
			Mode:             st.PlannerMode,
			Provider:         cfg.PlannerProvider,
			BaseURL:          cfg.PlannerBaseURL,
			Model:            cfg.PlannerModel,
			APIKeyConfigured: cfg.PlannerAPIKey != "" || cfg.PlannerAPIKeyHint != "",
			APIKeyHint:       cfg.PlannerAPIKeyHint,
		},
		Embedding: aiModelEndpointView{
			Enabled:          cfg.EmbeddingEnabled,
			Active:           st.EmbeddingActive,
			Mode:             st.EmbeddingMode,
			Provider:         cfg.EmbeddingProvider,
			BaseURL:          cfg.EmbeddingBaseURL,
			Model:            cfg.EmbeddingModel,
			APIKeyConfigured: cfg.EmbeddingAPIKey != "" || cfg.EmbeddingAPIKeyHint != "",
			APIKeyHint:       cfg.EmbeddingAPIKeyHint,
		},
		Warnings: warnings,
	}
	if !cfg.UpdatedAt.IsZero() {
		resp.UpdatedAt = cfg.UpdatedAt.UTC().Format(time.RFC3339)
	}
	resp.Presets.Planner = plannerProviderPresets
	resp.Presets.Embedding = embeddingProviderPresets
	return resp
}

func (srv *Server) handleGetJarvisAISettings(w http.ResponseWriter, r *http.Request) {
	_, mgr, ok := srv.authorizeJarvisAISettings(w, r, false)
	if !ok {
		return
	}
	// Refresh from DB if unlocked so multi-instance or external edits reflect cleanly.
	if !mgr.locked && mgr.pg != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		rec, err := mgr.pg.GetJarvisLLMSettings(ctx, mgr.masterKey)
		cancel()
		if err == nil && (rec.Revision > 1 || rec.UpdatedBy != "" || rec.PlannerEnabled || rec.EmbeddingEnabled) {
			mgr.mu.Lock()
			if rec.Revision != mgr.active.Revision {
				mgr.active = effectiveFromRecord(rec)
			}
			mgr.mu.Unlock()
		}
	}
	writeJSON(w, http.StatusOK, mgr.viewResponse(nil))
}

type aiModelEndpointUpdate struct {
	Enabled     bool   `json:"enabled"`
	Provider    string `json:"provider"`
	BaseURL     string `json:"base_url"`
	Model       string `json:"model"`
	APIKey      string `json:"api_key"`
	ClearAPIKey bool   `json:"clear_api_key"`
}

type aiSettingsUpdateRequest struct {
	ExpectedRevision int64                 `json:"expected_revision"`
	Planner          aiModelEndpointUpdate `json:"planner"`
	Embedding        aiModelEndpointUpdate `json:"embedding"`
}

func (srv *Server) handlePutJarvisAISettings(w http.ResponseWriter, r *http.Request) {
	u, mgr, ok := srv.authorizeJarvisAISettings(w, r, true)
	if !ok {
		return
	}
	if mgr.locked {
		writeError(w, http.StatusForbidden, "CONFIG_LOCKED", "AI 模型配置已由环境变量 DEVICEOPS_LLM_CONFIG_LOCKED=1 锁定为只读。")
		return
	}
	if mgr.pg == nil || len(mgr.masterKey) != 32 {
		writeError(w, http.StatusServiceUnavailable, "ENCRYPTION_KEY_MISSING", "服务端未配置 32 字节主加密密钥（DEVICEOPS_CONFIG_ENCRYPTION_KEY），暂不支持在控制台保存 API Key。")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, jarvisAISettingsMaxBody+1))
	if err != nil || len(raw) > jarvisAISettingsMaxBody {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体无效或超出大小限制。")
		return
	}
	var req aiSettingsUpdateRequest
	if !configJSON(raw, &req) {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求 JSON 格式无效。")
		return
	}

	req.Planner.Provider = strings.TrimSpace(req.Planner.Provider)
	req.Planner.BaseURL = strings.TrimSpace(req.Planner.BaseURL)
	req.Planner.Model = strings.TrimSpace(req.Planner.Model)
	req.Planner.APIKey = strings.TrimSpace(req.Planner.APIKey)
	req.Embedding.Provider = strings.TrimSpace(req.Embedding.Provider)
	req.Embedding.BaseURL = strings.TrimSpace(req.Embedding.BaseURL)
	req.Embedding.Model = strings.TrimSpace(req.Embedding.Model)
	req.Embedding.APIKey = strings.TrimSpace(req.Embedding.APIKey)

	if len(req.Planner.Provider) > 64 || len(req.Planner.BaseURL) > 512 || len(req.Planner.Model) > 256 || len(req.Planner.APIKey) > 4096 ||
		len(req.Embedding.Provider) > 64 || len(req.Embedding.BaseURL) > 512 || len(req.Embedding.Model) > 256 || len(req.Embedding.APIKey) > 4096 {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "配置字段超出允许长度。")
		return
	}

	// Read current stored record to resolve effective keys for validation before saving.
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	curRec, err := mgr.pg.GetJarvisLLMSettings(ctx, mgr.masterKey)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "无法读取当前模型配置。")
		return
	}

	writePlannerKey := req.Planner.APIKey
	keepPlannerKey := req.Planner.APIKey == "" && !req.Planner.ClearAPIKey
	effPlannerKey := req.Planner.APIKey
	if effPlannerKey == "" && !req.Planner.ClearAPIKey {
		if curRec.PlannerAPIKey != "" {
			if sameOriginBaseURL(req.Planner.BaseURL, curRec.PlannerBaseURL) {
				effPlannerKey = curRec.PlannerAPIKey
			} else {
				keepPlannerKey = false
			}
		} else if mgr.envSeed.PlannerAPIKey != "" && mgr.isTrustedEnvBaseURL("planner", req.Planner.BaseURL) {
			effPlannerKey = mgr.envSeed.PlannerAPIKey
			writePlannerKey = mgr.envSeed.PlannerAPIKey
			keepPlannerKey = false
		}
	}
	writeEmbeddingKey := req.Embedding.APIKey
	keepEmbeddingKey := req.Embedding.APIKey == "" && !req.Embedding.ClearAPIKey
	effEmbeddingKey := req.Embedding.APIKey
	if effEmbeddingKey == "" && !req.Embedding.ClearAPIKey {
		if curRec.EmbeddingAPIKey != "" {
			if sameOriginBaseURL(req.Embedding.BaseURL, curRec.EmbeddingBaseURL) {
				effEmbeddingKey = curRec.EmbeddingAPIKey
			} else {
				keepEmbeddingKey = false
			}
		} else if mgr.envSeed.EmbeddingAPIKey != "" && mgr.isTrustedEnvBaseURL("embedding", req.Embedding.BaseURL) {
			effEmbeddingKey = mgr.envSeed.EmbeddingAPIKey
			writeEmbeddingKey = mgr.envSeed.EmbeddingAPIKey
			keepEmbeddingKey = false
		}
	}

	if req.Planner.Enabled {
		var valErr error
		if mgr.isTrustedEnvBaseURL("planner", req.Planner.BaseURL) {
			valErr = jarvisquery.ValidateTrustedOpenAIConfig("planner", req.Planner.BaseURL, req.Planner.Model, effPlannerKey)
		} else {
			valErr = jarvisquery.ValidateOpenAIConfig("planner", req.Planner.BaseURL, req.Planner.Model, effPlannerKey)
		}
		if valErr != nil {
			writeError(w, http.StatusBadRequest, "INVALID_PLANNER_CONFIG", "对话与规划模型配置无效：远程地址须为 https:// 且必填 API Key；切换供应商时请重新填写 API Key；本地模型支持 http://127.0.0.1 或 http://host.docker.internal。")
			return
		}
	}
	if req.Embedding.Enabled {
		var valErr error
		if mgr.isTrustedEnvBaseURL("embedding", req.Embedding.BaseURL) {
			valErr = jarvisquery.ValidateTrustedOpenAIConfig("embedding", req.Embedding.BaseURL, req.Embedding.Model, effEmbeddingKey)
		} else {
			valErr = jarvisquery.ValidateOpenAIConfig("embedding", req.Embedding.BaseURL, req.Embedding.Model, effEmbeddingKey)
		}
		if valErr != nil {
			writeError(w, http.StatusBadRequest, "INVALID_EMBEDDING_CONFIG", "Embedding 配置无效：远程地址须为 https:// 且必填 API Key；切换供应商时请重新填写 API Key；本地模型支持 http://127.0.0.1 或 http://host.docker.internal。")
			return
		}
	}

	saved, err := mgr.pg.SaveJarvisLLMSettings(ctx, mgr.masterKey, store.JarvisLLMSettingsWrite{
		ExpectedRevision:  req.ExpectedRevision,
		PlannerEnabled:    req.Planner.Enabled,
		PlannerProvider:   req.Planner.Provider,
		PlannerBaseURL:    req.Planner.BaseURL,
		PlannerModel:      req.Planner.Model,
		PlannerAPIKey:     writePlannerKey,
		KeepPlannerKey:    keepPlannerKey,
		ClearPlannerKey:   req.Planner.ClearAPIKey,
		EmbeddingEnabled:  req.Embedding.Enabled,
		EmbeddingProvider: req.Embedding.Provider,
		EmbeddingBaseURL:  req.Embedding.BaseURL,
		EmbeddingModel:    req.Embedding.Model,
		EmbeddingAPIKey:   writeEmbeddingKey,
		KeepEmbeddingKey:  keepEmbeddingKey,
		ClearEmbeddingKey: req.Embedding.ClearAPIKey,
		ActorID:           u.ID,
		ActorUsername:     u.Username,
	})
	if err != nil {
		if errors.Is(err, store.ErrLLMSettingsConflict) {
			writeError(w, http.StatusConflict, "CONFLICT", "配置已被其他管理员修改，请刷新后重试。")
			return
		}
		writeError(w, http.StatusInternalServerError, "SAVE_FAILED", "保存模型配置失败。")
		return
	}

	warnings := mgr.applyEffective(ctx, effectiveFromRecord(saved))
	writeJSON(w, http.StatusOK, mgr.viewResponse(warnings))
}

type aiSettingsTestRequest struct {
	Target      string `json:"target"` // "planner" | "embedding"
	BaseURL     string `json:"base_url"`
	Model       string `json:"model"`
	APIKey      string `json:"api_key"`
	UseSavedKey bool   `json:"use_saved_key"`
}

func (srv *Server) handleTestJarvisAISettings(w http.ResponseWriter, r *http.Request) {
	u, mgr, ok := srv.authorizeJarvisAISettings(w, r, true)
	if !ok {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, jarvisAISettingsMaxBody+1))
	if err != nil || len(raw) > jarvisAISettingsMaxBody {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体无效或超出大小限制。")
		return
	}
	var req aiSettingsTestRequest
	if !configJSON(raw, &req) {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求 JSON 格式无效。")
		return
	}
	req.Target = strings.TrimSpace(req.Target)
	req.BaseURL = strings.TrimSpace(req.BaseURL)
	req.Model = strings.TrimSpace(req.Model)
	req.APIKey = strings.TrimSpace(req.APIKey)
	if req.Target != "planner" && req.Target != "embedding" {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "target 必须为 planner 或 embedding。")
		return
	}

	apiKey := req.APIKey
	if apiKey == "" && req.UseSavedKey {
		mgr.mu.RLock()
		if req.Target == "planner" {
			if sameOriginBaseURL(req.BaseURL, mgr.active.PlannerBaseURL) {
				apiKey = mgr.active.PlannerAPIKey
			}
		} else {
			if sameOriginBaseURL(req.BaseURL, mgr.active.EmbeddingBaseURL) {
				apiKey = mgr.active.EmbeddingAPIKey
			}
		}
		mgr.mu.RUnlock()
		if apiKey == "" && mgr.pg != nil && len(mgr.masterKey) == 32 {
			ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			rec, recErr := mgr.pg.GetJarvisLLMSettings(ctx, mgr.masterKey)
			cancel()
			if recErr == nil {
				if req.Target == "planner" && sameOriginBaseURL(req.BaseURL, rec.PlannerBaseURL) {
					apiKey = rec.PlannerAPIKey
				} else if req.Target == "embedding" && sameOriginBaseURL(req.BaseURL, rec.EmbeddingBaseURL) {
					apiKey = rec.EmbeddingAPIKey
				}
			}
		}
	}

	var result jarvisquery.ProbeResult
	var auditAction string
	trustedEnv := mgr.isTrustedEnvBaseURL(req.Target, req.BaseURL)
	if req.Target == "planner" {
		auditAction = "test_planner"
		if trustedEnv {
			result = jarvisquery.ProbeTrustedOpenAIChat(r.Context(), req.BaseURL, req.Model, apiKey)
		} else {
			result = jarvisquery.ProbeOpenAIChat(r.Context(), req.BaseURL, req.Model, apiKey)
		}
	} else {
		auditAction = "test_embedding"
		if trustedEnv {
			result = jarvisquery.ProbeTrustedOpenAIEmbedding(r.Context(), req.BaseURL, req.Model, apiKey)
		} else {
			result = jarvisquery.ProbeOpenAIEmbedding(r.Context(), req.BaseURL, req.Model, apiKey)
		}
	}

	if mgr.pg != nil {
		auditCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = mgr.pg.AppendJarvisLLMSettingsAudit(auditCtx, u.ID, u.Username, auditAction, map[string]any{
			"base_url":   req.BaseURL,
			"model":      req.Model,
			"ok":         result.OK,
			"error_code": result.ErrorCode,
			"latency_ms": result.LatencyMS,
		})
		cancel()
	}

	writeJSON(w, http.StatusOK, result)
}
