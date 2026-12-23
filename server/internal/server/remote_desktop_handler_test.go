package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

// ============================================================
// remote_desktop_handler_test.go - 远程桌面 S1 越权测试套件（D8 硬门禁）
// ============================================================
// ADR-20260614-03 D8 七条 + D9 并发 + D4 续期。每条带【反转 guard】：
// 既证"越权被拒"，也证"合法路径放行"，避免空跑（误把全拒当通过）。
// ============================================================

// rdTestEnv：建带 AuthMiddleware 的测试服务器 + 一台在线设备 + 各角色 token。
type rdTestEnv struct {
	ts          *httptest.Server
	mock        *store.MockStore
	deviceID    string
	region      string
	otherRegion string
	viewerTok   string
	opInTok     string // operator，scope 命中设备区域
	opOutTok    string // operator，scope 不含设备区域
	adminTok    string
	capStore    *rdCapabilityStore
}

type rdCapabilityStore struct {
	*store.MockStore
	platform   string
	receivedAt *time.Time
}

func TestRemoteDesktopGrantHubRejectsMissingOrIllegalProtocol(t *testing.T) {
	now := time.Now()
	for _, protocol := range []string{"", "ssh"} {
		hub := newRemoteDesktopGrantHub()
		hub.issueChallenge("challenge", "session", "device", "caller", protocol, now)
		if got, ok := hub.consumeChallenge("challenge", "session", "caller", now); ok || got != "" {
			t.Fatalf("protocol %q challenge accepted: got=%q ok=%v", protocol, got, ok)
		}
		if hub.issueSessionGrant("nonce", "raw", "hash", "session", "device", protocol, now, now.Add(time.Minute)) {
			t.Fatalf("protocol %q grant accepted", protocol)
		}
	}
	for _, protocol := range []string{guacProtocolVNC} {
		hub := newRemoteDesktopGrantHub()
		hub.issueChallenge("challenge", "session", "device", "caller", protocol, now)
		if got, ok := hub.consumeChallenge("challenge", "session", "caller", now); !ok || got != protocol {
			t.Fatalf("protocol %q challenge result: got=%q ok=%v", protocol, got, ok)
		}
	}
}

func TestRemoteDesktopConnectBridgeReturnsToConsole(t *testing.T) {
	srv := &Server{}
	now := time.Now()
	nonce, err := generateRawToken()
	if err != nil {
		t.Fatal(err)
	}
	token, err := generateRawToken()
	if err != nil {
		t.Fatal(err)
	}
	const sessionID = "remote-desktop-bridge-fixture"
	if !remoteDesktopGrants.issueSessionGrant(nonce, token, hashToken(token), sessionID, "fixture", guacProtocolVNC, now, now.Add(time.Minute)) {
		t.Fatal("could not issue the test grant")
	}
	t.Cleanup(func() { remoteDesktopGrants.revokeSession(sessionID) })
	const deniedTarget = "https://external.example.test/"
	target := "/remote-desktop/connect?grant=" + nonce + "&return_to=" + url.QueryEscape(deniedTarget)

	for _, want := range []int{http.StatusOK, http.StatusUnauthorized} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("Accept", "text/html")
		out := httptest.NewRecorder()
		srv.handleRemoteDesktopConnect(out, req)
		if want == http.StatusOK {
			path := out.Header().Get("Location")
			if out.Code != http.StatusSeeOther || path != "/remote-desktop/sessions/"+sessionID+"/bridge" || out.Body.Len() != 0 {
				t.Fatal("expected grant-free bridge redirect")
			}
			cookies := out.Result().Cookies()
			if len(cookies) != 1 || !cookies[0].HttpOnly {
				t.Fatal("expected private cookie")
			}
			req = httptest.NewRequest(http.MethodGet, path, nil)
			req.SetPathValue("session_id", "other")
			req.AddCookie(cookies[0])
			out = httptest.NewRecorder()
			srv.handleRemoteDesktopBridge(out, req)
			if out.Code != 401 {
				t.Fatal("accepted wrong bridge")
			}
			req.SetPathValue("session_id", sessionID)
			out = httptest.NewRecorder()
			srv.handleRemoteDesktopBridge(out, req)
		}
		body := out.Body.String()
		if out.Code != want || out.Header().Get("Content-Type") != "text/html; charset=utf-8" ||
			out.Header().Get("Cache-Control") != "no-store" || out.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("unexpected bridge response: status=%d headers=%v", out.Code, out.Header())
		}
		if !strings.Contains(body, `<a href="/dashboard/">返回控制台</a>`) ||
			!strings.Contains(body, "关闭此标签页返回原控制台") ||
			strings.Contains(body, token) || strings.Contains(body, nonce) || strings.Contains(body, deniedTarget) {
			t.Fatal("bridge page must offer the fixed console return and omit grant values or arbitrary targets")
		}
		if want == http.StatusOK && !strings.Contains(body, "/ui/portal.js") {
			t.Fatal("bridge lost the same-origin connection check")
		}
		if want == http.StatusUnauthorized && (!strings.Contains(body, "连接凭据无效或已过期") || out.Header().Get("Set-Cookie") != "") {
			t.Fatal("consumed grant must show the expired page without issuing a cookie")
		}
	}

	api := httptest.NewRecorder()
	srv.handleRemoteDesktopConnect(api, httptest.NewRequest(http.MethodGet, target, nil))
	if api.Code != http.StatusUnauthorized || !strings.Contains(api.Body.String(), "GRANT_INVALID") {
		t.Fatal("non-HTML calls must retain the JSON error contract")
	}
}

func (s *rdCapabilityStore) GetDevice(id string) (*device.Device, error) {
	dev, err := s.MockStore.GetDevice(id)
	if err != nil {
		return nil, err
	}
	copy := *dev
	if s.platform != "" {
		copy.Platform = s.platform
	}
	if s.receivedAt != nil {
		copy.CapabilitiesReceivedAt = s.receivedAt
	}
	return &copy, nil
}

func markRDVNCReady(t *testing.T, store *rdCapabilityStore, deviceID string) {
	t.Helper()
	now := time.Now()
	store.receivedAt = &now
	if err := store.MockStore.UpdateDeviceCapabilities(deviceID, device.DeviceCapability{
		ProtoVersion:      1,
		SupportedFeatures: []string{string(capability.FeatureManifestV1), string(capability.FeatureRemoteDesktopVNC)},
	}); err != nil {
		t.Fatal(err)
	}
}

func newRDTestEnv(t *testing.T) *rdTestEnv {
	t.Helper()
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	mock := store.NewMockStore()
	capStore := &rdCapabilityStore{MockStore: mock, platform: "android"}
	deviceID, region := forceFirstOnline(t, mock)
	markRDVNCReady(t, capStore, deviceID)
	otherRegion := "华南"
	if region == otherRegion {
		otherRegion = "华北"
	}
	env := &rdTestEnv{
		mock:        mock,
		deviceID:    deviceID,
		region:      region,
		otherRegion: otherRegion,
		viewerTok:   makeUserToken(t, mock, "rdv", "viewer", nil),
		opInTok:     makeUserToken(t, mock, "rdop-in", "operator", []string{region}),
		opOutTok:    makeUserToken(t, mock, "rdop-out", "operator", []string{otherRegion}),
		adminTok:    makeUserToken(t, mock, "rdadmin", "admin", nil),
		capStore:    capStore,
	}
	env.ts = httptest.NewServer(AuthMiddleware(SetupRouter(NewServer(capStore, nil, "")), mock))
	t.Cleanup(env.ts.Close)
	return env
}

func TestRDVNCInitiateCapabilityGate(t *testing.T) {
	t.Run("Linux with fresh VNC requires no pilot setting", func(t *testing.T) {
		const linuxFlag = "RD_LINUX_X11_ASSISTANCE_ENABLED"
		t.Setenv(linuxFlag, "")
		if err := os.Unsetenv(linuxFlag); err != nil {
			t.Fatal(err)
		}
		env := newRDTestEnv(t)
		env.capStore.platform = "linux"
		code, _, out := rdDo(t, rdJarClient(t), http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions", env.opInTok,
			map[string]any{"device_id": env.deviceID, "entry": "dashboard"})
		if code != http.StatusOK || out["status"] != "pending" {
			t.Fatalf("Linux VNC default preflight=%d %+v", code, out)
		}
	})

	t.Run("Linux without runtime authorization explains how to reauthorize", func(t *testing.T) {
		env := newRDTestEnv(t)
		t.Setenv("RD_LINUX_X11_ASSISTANCE_ENABLED", "1")
		env.capStore.platform = "linux"
		fresh := time.Now()
		env.capStore.receivedAt = &fresh
		if err := env.mock.UpdateDeviceCapabilities(env.deviceID, device.DeviceCapability{
			SupportedFeatures: []string{string(capability.FeatureManifestV1)},
		}); err != nil {
			t.Fatal(err)
		}
		code, _, out := rdDo(t, rdJarClient(t), http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions", env.opInTok,
			map[string]any{"device_id": env.deviceID, "entry": "dashboard"})
		message, _ := out["message"].(string)
		if code != http.StatusConflict || out["error"] != "COMMAND_UNSUPPORTED" ||
			out["reason"] != capability.ReasonFeatureMissing || !strings.Contains(message, "在 Linux 本机的远程协助窗口") ||
			strings.Contains(message, "Start remote assistance") {
			t.Fatalf("missing actionable Linux remote-assistance prompt: %d %+v", code, out)
		}
	})

	t.Run("stale VNC denied after authorization", func(t *testing.T) {
		t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
		env := newRDTestEnv(t)
		t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
		if err := env.mock.UpdateDeviceCapabilities(env.deviceID, device.DeviceCapability{
			SupportedFeatures: []string{string(capability.FeatureManifestV1), string(capability.FeatureRemoteDesktopVNC)},
		}); err != nil {
			t.Fatal(err)
		}
		stale := time.Now().Add(-capability.DefaultMaxAge - time.Second)
		env.capStore.receivedAt = &stale
		code, _, out := rdDo(t, rdJarClient(t), http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions", env.opInTok,
			map[string]any{"device_id": env.deviceID, "entry": "dashboard"})
		if code != http.StatusConflict || out["error"] != "COMMAND_UNSUPPORTED" || out["reason"] != capability.ReasonManifestStale {
			t.Fatalf("VNC stale preflight=%d %+v", code, out)
		}
	})

	t.Run("Windows without VNC is rejected even in audit mode", func(t *testing.T) {
		env := newRDTestEnv(t)
		env.capStore.platform = "win"
		if err := env.mock.UpdateDeviceCapabilities(env.deviceID, device.DeviceCapability{
			SupportedFeatures: []string{string(capability.FeatureManifestV1)},
		}); err != nil {
			t.Fatal(err)
		}
		code, _, out := rdDo(t, rdJarClient(t), http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions", env.opInTok,
			map[string]any{"device_id": env.deviceID, "entry": "dashboard"})
		if code != http.StatusConflict || out["reason"] != capability.ReasonFeatureMissing || out["session_id"] != nil {
			t.Fatalf("Windows without VNC received a session: %d %+v", code, out)
		}
	})
	t.Run("retired credential API is unavailable", func(t *testing.T) {
		env := newRDTestEnv(t)
		code, _, _ := rdDo(t, rdJarClient(t), http.MethodPost,
			env.ts.URL+"/api/v1/remote-desktop/devices/"+env.deviceID+"/rdp-credential", env.adminTok, nil)
		if code != http.StatusNotFound {
			t.Fatalf("retired API status=%d, want 404", code)
		}
	})
}

// rdDo：带 token 发请求，返回 status + 原始 body + 解析后的 map。
func rdDo(t *testing.T, client *http.Client, method, urlStr, token string, body interface{}) (int, string, map[string]interface{}) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(method, urlStr, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, urlStr, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]interface{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return resp.StatusCode, string(raw), out
}

func rdJarClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	// 不自动跟随重定向，便于断言。
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// initiate：发起一步，返回 session_id + challenge_id（要求 200）。
func (env *rdTestEnv) initiate(t *testing.T, client *http.Client, token string) (sessionID, challengeID string) {
	t.Helper()
	code, _, out := rdDo(t, client, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions", token,
		map[string]any{"device_id": env.deviceID, "entry": "dashboard"})
	if code != http.StatusOK {
		t.Fatalf("initiate 应 200, got %d (%v)", code, out)
	}
	sid, _ := out["session_id"].(string)
	cid, _ := out["challenge_id"].(string)
	if sid == "" || cid == "" {
		t.Fatalf("initiate 缺 session_id/challenge_id: %v", out)
	}
	return sid, cid
}

// ─── D8① viewer 发起 → 403（反转 guard：operator 发起 → 200）────────────
func TestRD_D8_1_ViewerInitiateForbidden(t *testing.T) {
	env := newRDTestEnv(t)
	c := rdJarClient(t)

	code, _, _ := rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions", env.viewerTok,
		map[string]any{"device_id": env.deviceID})
	if code != http.StatusForbidden {
		t.Fatalf("viewer 发起应 403, got %d", code)
	}
	// 反转 guard：operator(in-scope) 同请求 → 200
	if code, _, _ := rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions", env.opInTok,
		map[string]any{"device_id": env.deviceID}); code != http.StatusOK {
		t.Fatalf("guard: operator 发起应 200, got %d", code)
	}
}

// ─── D8② scope 外设备 → 403（反转 guard：scope 内 → 200）──────────────
func TestRD_D8_2_OutOfScopeForbidden(t *testing.T) {
	env := newRDTestEnv(t)
	c := rdJarClient(t)

	code, _, _ := rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions", env.opOutTok,
		map[string]any{"device_id": env.deviceID})
	if code != http.StatusForbidden {
		t.Fatalf("scope 外 operator 发起应 403, got %d", code)
	}
	// 反转 guard：scope 内 operator → 200
	if code, _, _ := rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions", env.opInTok,
		map[string]any{"device_id": env.deviceID}); code != http.StatusOK {
		t.Fatalf("guard: scope 内 operator 应 200, got %d", code)
	}
}

// ─── D8③ 未 confirm 直接索要会话 → 拒（反转 guard：有效 challenge → 签发）──
func TestRD_D8_3_NoConfirmNoSession(t *testing.T) {
	env := newRDTestEnv(t)
	c := rdJarClient(t)
	sid, cid := env.initiate(t, c, env.opInTok)

	// 无 cookie（从未 confirm）→ connection 401
	if code, _, _ := rdDo(t, c, http.MethodGet, env.ts.URL+"/remote-desktop/sessions/"+sid+"/connection", "", nil); code != http.StatusUnauthorized {
		t.Fatalf("未 confirm 取连接应 401, got %d", code)
	}
	// confirm 带错误 challenge → 403，不签发
	if code, _, _ := rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid+"/confirm", env.opInTok,
		map[string]any{"challenge_id": "bogus"}); code != http.StatusForbidden {
		t.Fatalf("错误 challenge confirm 应 403, got %d", code)
	}
	// 反转 guard：正确 challenge → 200 active
	code, _, out := rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid+"/confirm", env.opInTok,
		map[string]any{"challenge_id": cid})
	if code != http.StatusOK || out["status"] != store.RemoteDesktopStatusActive {
		t.Fatalf("guard: 正确 challenge confirm 应 200 active, got %d (%v)", code, out)
	}
}

// ─── D8④ 过期会话 token → 断开/401（反转 guard：未过期 → 200）────────────
func TestRD_D8_4_ExpiredTokenDisconnect(t *testing.T) {
	env := newRDTestEnv(t)
	c := rdJarClient(t)
	sid, cid := env.initiate(t, c, env.opInTok)

	// confirm → 拿 connect_url，走 nonce→cookie 交接
	_, _, out := rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid+"/confirm", env.opInTok,
		map[string]any{"challenge_id": cid})
	connectURL, _ := out["connect_url"].(string)
	if connectURL == "" {
		t.Fatalf("confirm 缺 connect_url: %v", out)
	}
	if code, _, _ := rdDo(t, c, http.MethodGet, env.ts.URL+connectURL, "", nil); code != http.StatusOK {
		t.Fatalf("connect 交接应 200, got %d", code)
	}
	// 反转 guard：未过期 → connection 200
	if code, _, _ := rdDo(t, c, http.MethodGet, env.ts.URL+"/remote-desktop/sessions/"+sid+"/connection", "", nil); code != http.StatusOK {
		t.Fatalf("guard: 未过期 connection 应 200, got %d", code)
	}
	// 强制把内存 grant 拨到过去（同包可直接改 grant hub），模拟 token 过期
	forceExpireRDGrant(sid)
	if code, _, _ := rdDo(t, c, http.MethodGet, env.ts.URL+"/remote-desktop/sessions/"+sid+"/connection", "", nil); code != http.StatusUnauthorized {
		t.Fatalf("过期 token connection 应 401, got %d", code)
	}
	// 过期应落 expired 审计
	got, _ := env.mock.GetRemoteDesktopSession(nil, sid)
	if got == nil || got.Status != store.RemoteDesktopStatusExpired {
		t.Fatalf("过期会话应置 expired 审计, got %+v", got)
	}
}

// ─── D8⑤ 会话 token 不入响应体/URL（反转 guard：cookie 确有 token）──────
func TestRD_D8_5_TokenNotInBodyOrURL(t *testing.T) {
	env := newRDTestEnv(t)
	c := rdJarClient(t)
	sid, cid := env.initiate(t, c, env.opInTok)

	_, confirmRaw, out := rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid+"/confirm", env.opInTok,
		map[string]any{"challenge_id": cid})
	connectURL, _ := out["connect_url"].(string)

	code, connectRaw, _ := rdDo(t, c, http.MethodGet, env.ts.URL+connectURL, "", nil)
	if code != http.StatusOK {
		t.Fatalf("connect 应 200, got %d", code)
	}
	// 从 cookie jar 取出真实会话 token
	u, _ := url.Parse(env.ts.URL + "/remote-desktop")
	var tokenVal string
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == rdSessionCookieName {
			tokenVal = ck.Value
		}
	}
	// 反转 guard：cookie 里【确实】有 token（证明 token 被签发，只是不走 body）
	if tokenVal == "" {
		t.Fatal("guard: 会话 token 应经 HttpOnly cookie 下发")
	}
	// token 明文不得出现在 confirm 响应体、connect 响应体、connect_url
	if strings.Contains(confirmRaw, tokenVal) {
		t.Fatal("会话 token 明文泄漏进 confirm 响应体")
	}
	if strings.Contains(connectRaw, tokenVal) {
		t.Fatal("会话 token 明文泄漏进 connect 响应体")
	}
	if strings.Contains(connectURL, tokenVal) {
		t.Fatal("会话 token 明文泄漏进 connect_url")
	}
	// connect_url 只含一次性 nonce（grant=），不含 token
	if !strings.Contains(connectURL, "grant=") {
		t.Fatalf("connect_url 应为 nonce 深链: %s", connectURL)
	}
}

// ─── D8⑦ 审计 append-only 不可篡改（发起者不可改删；身份字段生命周期内不变）──
func TestRD_D8_7_AuditAppendOnly(t *testing.T) {
	env := newRDTestEnv(t)
	c := rdJarClient(t)

	// 越权尝试也必须留痕（D5）：viewer 发起 + scope 外发起各落一条 denied
	rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions", env.viewerTok, map[string]any{"device_id": env.deviceID})
	rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions", env.opOutTok, map[string]any{"device_id": env.deviceID})
	deniedCount := 0
	for _, s := range env.mock.AllRemoteDesktopSessionsForTest() {
		if s.Status == store.RemoteDesktopStatusDenied {
			deniedCount++
		}
	}
	if deniedCount < 2 {
		t.Fatalf("越权尝试应留 denied 审计 >=2, got %d", deniedCount)
	}

	// 正常生命周期：发起 → confirm → end。身份字段(发起者/设备/started_at)不变，仅状态推进。
	sid, cid := env.initiate(t, c, env.opInTok)
	before, _ := env.mock.GetRemoteDesktopSession(nil, sid)
	rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid+"/confirm", env.opInTok, map[string]any{"challenge_id": cid})
	rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid+"/end", env.opInTok, nil)
	after, _ := env.mock.GetRemoteDesktopSession(nil, sid)

	if after.InitiatorUserID != before.InitiatorUserID || after.DeviceID != before.DeviceID || !after.StartedAt.Equal(before.StartedAt) {
		t.Fatal("审计身份字段(发起者/设备/started_at)不应被篡改")
	}
	// 反转 guard：系统可推进生命周期（pending→ended），证明非冻结表、状态确有流转
	if before.Status != store.RemoteDesktopStatusPending || after.Status != store.RemoteDesktopStatusEnded {
		t.Fatalf("guard: 状态应 pending→ended, got %s→%s", before.Status, after.Status)
	}
	// 无任何"改/删审计"端点：路由仅暴露 sessions(POST)/confirm/end/extend + connect/connection，
	// 不存在 DELETE/PUT 审计端点（编译期由 router.go 保证；此处断言 DELETE 不被接受）。
	if code, _, _ := rdDo(t, c, http.MethodDelete, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid, env.adminTok, nil); code == http.StatusOK {
		t.Fatal("不应存在删除审计的端点")
	}
}

// ─── D9 并发：单活跃 + 第二发起者忙 + 仅 admin 接管 ─────────────────────
func TestRD_D9_SingleActiveAndTakeover(t *testing.T) {
	env := newRDTestEnv(t)
	c1 := rdJarClient(t)
	// 第一会话 active
	sid1, cid1 := env.initiate(t, c1, env.opInTok)
	if code, _, _ := rdDo(t, c1, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid1+"/confirm", env.opInTok,
		map[string]any{"challenge_id": cid1}); code != http.StatusOK {
		t.Fatalf("首会话 confirm 应 200, got %d", code)
	}

	// 第二 operator 发起 → 忙 409
	c2 := rdJarClient(t)
	if code, _, _ := rdDo(t, c2, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions", env.opInTok,
		map[string]any{"device_id": env.deviceID}); code != http.StatusConflict {
		t.Fatalf("第二发起者应 409 忙, got %d", code)
	}

	// admin 发起放行（takeover_available=true），但 confirm 不带 takeover → 仍忙
	c3 := rdJarClient(t)
	sid3, cid3 := env.initiate(t, c3, env.adminTok)
	if code, _, _ := rdDo(t, c3, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid3+"/confirm", env.adminTok,
		map[string]any{"challenge_id": cid3, "takeover": false}); code != http.StatusConflict {
		t.Fatalf("admin 不接管 confirm 应 409 忙, got %d", code)
	}
	// admin confirm 带 takeover=true → 接管成功，旧会话置 ended-by-takeover
	c4 := rdJarClient(t)
	sid4, cid4 := env.initiate(t, c4, env.adminTok)
	if code, _, out := rdDo(t, c4, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid4+"/confirm", env.adminTok,
		map[string]any{"challenge_id": cid4, "takeover": true}); code != http.StatusOK || out["status"] != store.RemoteDesktopStatusActive {
		t.Fatalf("admin 接管 confirm 应 200 active, got %d (%v)", code, out)
	}
	old, _ := env.mock.GetRemoteDesktopSession(nil, sid1)
	if old.Status != store.RemoteDesktopStatusEnded || old.EndReason != store.RemoteDesktopReasonTakeover || old.TakeoverBySession != sid4 {
		t.Fatalf("被踢会话应 ended-by-takeover 且记录接管方, got %+v", old)
	}
}

// ─── D4 续期 = 轻量再确认（不重走两步）+ 续期入审计 ─────────────────────
func TestRD_D4_ExtendLightReconfirm(t *testing.T) {
	env := newRDTestEnv(t)
	c := rdJarClient(t)
	sid, cid := env.initiate(t, c, env.opInTok)
	rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid+"/confirm", env.opInTok, map[string]any{"challenge_id": cid})

	// 不带 confirm → 400（需轻量再确认）
	if code, _, _ := rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid+"/extend", env.opInTok, map[string]any{}); code != http.StatusBadRequest {
		t.Fatalf("无再确认续期应 400, got %d", code)
	}
	// 轻量再确认 confirm=true → 200，renew_count++
	if code, _, _ := rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions/"+sid+"/extend", env.opInTok, map[string]any{"confirm": true}); code != http.StatusOK {
		t.Fatalf("轻量再确认续期应 200, got %d", code)
	}
	got, _ := env.mock.GetRemoteDesktopSession(nil, sid)
	if got.RenewCount != 1 || got.LastRenewedAt == nil {
		t.Fatalf("续期应入审计(renew_count=1 + last_renewed_at), got renew=%d", got.RenewCount)
	}
}

// ─── 未认证 → 401（既有鉴权未被破坏）─────────────────────────────────
func TestRD_UnauthenticatedRejected(t *testing.T) {
	env := newRDTestEnv(t)
	c := rdJarClient(t)
	if code, _, _ := rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions", "", map[string]any{"device_id": env.deviceID}); code != http.StatusUnauthorized {
		t.Fatalf("无 token 发起应 401, got %d", code)
	}
}

// ─── RV-20260614-RD-01：离线发起 → 409 且落 denied:offline 审计（反转 guard：在线不落 offline）──
func TestRD_RVRD01_OfflineAudited(t *testing.T) {
	env := newRDTestEnv(t)
	c := rdJarClient(t)

	// 置目标设备离线
	if err := env.mock.UpdateDeviceStatus(env.deviceID, device.StatusOffline); err != nil {
		t.Fatalf("置离线失败: %v", err)
	}
	code, _, _ := rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions", env.opInTok,
		map[string]any{"device_id": env.deviceID})
	if code != http.StatusConflict {
		t.Fatalf("离线发起应 409, got %d", code)
	}
	offlineDenied := 0
	for _, s := range env.mock.AllRemoteDesktopSessionsForTest() {
		if s.Status == store.RemoteDesktopStatusDenied && s.EndReason == store.RemoteDesktopReasonDenyOffline {
			offlineDenied++
		}
	}
	if offlineDenied != 1 {
		t.Fatalf("离线发起应落 1 条 denied:offline 审计, got %d", offlineDenied)
	}

	// 反转 guard：恢复在线 → 发起 200，且不再新增 offline denied
	if err := env.mock.UpdateDeviceStatus(env.deviceID, device.StatusOnline); err != nil {
		t.Fatalf("置在线失败: %v", err)
	}
	if code, _, _ := rdDo(t, c, http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions", env.opInTok,
		map[string]any{"device_id": env.deviceID}); code != http.StatusOK {
		t.Fatalf("guard: 在线发起应 200, got %d", code)
	}
	offlineDenied = 0
	for _, s := range env.mock.AllRemoteDesktopSessionsForTest() {
		if s.Status == store.RemoteDesktopStatusDenied && s.EndReason == store.RemoteDesktopReasonDenyOffline {
			offlineDenied++
		}
	}
	if offlineDenied != 1 {
		t.Fatalf("在线发起不应新增 offline denied, 仍应为 1, got %d", offlineDenied)
	}
}

// forceExpireRDGrant：测试用，把某会话的内存 grant 过期时刻拨到过去（同包访问私有字段）。
func forceExpireRDGrant(sessionID string) {
	remoteDesktopGrants.mu.Lock()
	defer remoteDesktopGrants.mu.Unlock()
	for k, g := range remoteDesktopGrants.sessions {
		if g.sessionID == sessionID {
			g.expiresAt = time.Now().Add(-time.Minute)
			remoteDesktopGrants.sessions[k] = g
		}
	}
}
