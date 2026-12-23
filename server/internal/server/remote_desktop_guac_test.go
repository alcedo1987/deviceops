package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/guac"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/QF1987/terminal-agent-go/internal/tunnel"
)

// ============================================================
// remote_desktop_guac_test.go - S2a-2 越权/编排测试（ADR-20260614-04 D4/D6）
// ============================================================
// 硬门禁:连接绑定本会话，且过期后不可用。
//        ④ provision admin-only。每条带反转 guard。
// ============================================================

type fakeGuacIssuer struct{ token, lastData string }

func (f *fakeGuacIssuer) IssueToken(_ context.Context, data string) (string, error) {
	f.lastData = data
	return f.token, nil
}

type rdGuacEnv struct {
	ts       *httptest.Server
	mock     *store.MockStore
	srv      *Server // 暴露供连接状态断言
	gkey     []byte  // guac JSON-auth 密钥,测试解密注入连接断言参数
	deviceID string
	opTok    string
	adminTok string
	issuer   *fakeGuacIssuer
	capStore *rdCapabilityStore
}

func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// newRDGuacEnv：建带 relay + guacd 编排的服务器。withHelper=true 时起一个 device helper。
// 可选 screen=[w,h]:helper 随 HELLO 上报终端分辨率(RV-RD-09;不传则不报)。
func newRDGuacEnv(t *testing.T, withHelper bool, screen ...int) *rdGuacEnv {
	t.Helper()
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	mock := store.NewMockStore()
	capStore := &rdCapabilityStore{MockStore: mock, platform: "android"}
	deviceID, region := forceFirstOnline(t, mock)
	markRDVNCReady(t, capStore, deviceID)
	srv := NewServer(capStore, nil, "")

	dtoken := "dev-tunnel-tok"
	relay := tunnel.NewRelay(tunnel.NewStaticAuthenticator(map[string]string{deviceID: dtoken}), nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("relay listen: %v", err)
	}
	go relay.Serve(ln)
	t.Cleanup(func() { ln.Close(); relay.Close() })
	srv.SetTunnelRelay(relay)

	if withHelper {
		echo := startEchoServer(t)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		var sw, sh int
		if len(screen) >= 2 {
			sw, sh = screen[0], screen[1]
		}
		cli := tunnel.NewClient(tunnel.ClientConfig{
			DeviceID: deviceID, Token: dtoken, LocalVNCAddr: echo,
			ScreenW: sw, ScreenH: sh,
			HeartbeatInterval: 200 * time.Millisecond,
			Dial:              func(context.Context) (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) },
		})
		go cli.Run(ctx)
		// 等 helper 连上
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && !relay.DeviceConnected(deviceID) {
			time.Sleep(10 * time.Millisecond)
		}
		if !relay.DeviceConnected(deviceID) {
			t.Fatal("helper 未连上 relay")
		}
	}

	gkey := make([]byte, 16)
	rand.Read(gkey)
	enc, _ := guac.NewEncoder(gkey)
	issuer := &fakeGuacIssuer{token: "AUTH-XYZ-123"}
	srv.SetRemoteDesktopGuac(enc, issuer, "http://guac.example/guacamole")

	ts := httptest.NewServer(AuthMiddleware(SetupRouter(srv), mock))
	t.Cleanup(ts.Close)

	return &rdGuacEnv{
		ts: ts, mock: mock, srv: srv, gkey: gkey, deviceID: deviceID, issuer: issuer, capStore: capStore,
		opTok:    makeUserToken(t, mock, "gop", "operator", []string{region}),
		adminTok: makeUserToken(t, mock, "gadmin", "admin", nil),
	}
}

// activateSession：跑完 initiate→confirm→connect(cookie),返回 sessionID。
func (e *rdGuacEnv) activateSession(t *testing.T, c *http.Client) string {
	t.Helper()
	_, _, out := rdDo(t, c, http.MethodPost, e.ts.URL+"/api/v1/remote-desktop/sessions", e.opTok,
		map[string]any{"device_id": e.deviceID})
	sid, _ := out["session_id"].(string)
	cid, _ := out["challenge_id"].(string)
	if sid == "" || cid == "" {
		t.Fatalf("initiate 异常: %v", out)
	}
	_, _, cout := rdDo(t, c, http.MethodPost, e.ts.URL+"/api/v1/remote-desktop/sessions/"+sid+"/confirm", e.opTok,
		map[string]any{"challenge_id": cid})
	connectURL, _ := cout["connect_url"].(string)
	if connectURL == "" {
		t.Fatalf("confirm 缺 connect_url: %v", cout)
	}
	if code, _, _ := rdDo(t, c, http.MethodGet, e.ts.URL+connectURL, "", nil); code != http.StatusOK {
		t.Fatalf("connect 交接应 200, got %d", code)
	}
	return sid
}

func (e *rdGuacEnv) decodeLastGuacPayload(t *testing.T) guac.AuthPayload {
	t.Helper()
	var payload guac.AuthPayload
	jsonBytes, err := decodeGuacDataForTest(e.gkey, e.issuer.lastData)
	if err != nil {
		t.Fatalf("解密 guac data: %v", err)
	}
	if err := json.Unmarshal(jsonBytes, &payload); err != nil {
		t.Fatalf("解析 guac payload: %v", err)
	}
	return payload
}

func decodeGuacDataForTest(key []byte, data string) ([]byte, error) {
	ct, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(ct) == 0 || len(ct)%block.BlockSize() != 0 {
		return nil, errors.New("密文长度非法")
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, make([]byte, block.BlockSize())).CryptBlocks(pt, ct)
	pt, err = pkcs7UnpadForTest(pt, block.BlockSize())
	if err != nil {
		return nil, err
	}
	if len(pt) < sha256.Size {
		return nil, errors.New("解出内容过短")
	}
	sig, jsonBytes := pt[:sha256.Size], pt[sha256.Size:]
	mac := hmac.New(sha256.New, key)
	mac.Write(jsonBytes)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return nil, errors.New("HMAC 校验失败")
	}
	return jsonBytes, nil
}

func pkcs7UnpadForTest(b []byte, blockSize int) ([]byte, error) {
	if len(b) == 0 || len(b)%blockSize != 0 {
		return nil, errors.New("填充非法")
	}
	n := int(b[len(b)-1])
	if n == 0 || n > blockSize || n > len(b) {
		return nil, errors.New("填充值非法")
	}
	return b[:len(b)-n], nil
}

// ─── 端到端 + 连接绑会话 scope + 过期不可用 ─────────────
func TestRDGuac_ConnectionFullPath(t *testing.T) {
	env := newRDGuacEnv(t, true)
	c := rdJarClient(t)
	sid := env.activateSession(t, c)

	// connection → 200，返回 guac 客户端 URL（含 opaque authToken）
	code, raw, out := rdDo(t, c, http.MethodGet, env.ts.URL+"/remote-desktop/sessions/"+sid+"/connection", "", nil)
	if code != http.StatusOK {
		t.Fatalf("connection 应 200, got %d (%s)", code, raw)
	}
	url, _ := out["url"].(string)
	if !strings.Contains(url, "AUTH-XYZ-123") || !strings.Contains(url, "/#/client/") {
		t.Fatalf("应返回 guac 客户端 URL(含 authToken), got %q", url)
	}
	conn := env.decodeLastGuacPayload(t).Connections["rd-"+sid]
	if conn.Protocol != guacProtocolVNC || len(conn.Parameters) != 2 ||
		conn.Parameters["hostname"] == "" || conn.Parameters["port"] == "" {
		t.Fatalf("expected a VNC connection containing only a relay endpoint: %+v", conn)
	}

	// ② 连接绑本会话 scope:拿本 cookie 去别的 session → 403
	if code, _, _ := rdDo(t, c, http.MethodGet, env.ts.URL+"/remote-desktop/sessions/other-sess/connection", "", nil); code != http.StatusForbidden {
		t.Fatalf("跨会话连接应 403, got %d", code)
	}

	// ③ 会话过期 → 连接不可用(401)
	forceExpireRDGrant(sid)
	if code, _, _ := rdDo(t, c, http.MethodGet, env.ts.URL+"/remote-desktop/sessions/"+sid+"/connection", "", nil); code != http.StatusUnauthorized {
		t.Fatalf("过期会话连接应 401, got %d", code)
	}
}

// ─── VNC 断开释放设备会话 ───────────────────────
func TestRDGuac_DisconnectedSessionReleasesDevice(t *testing.T) {
	env := newRDGuacEnv(t, true)
	client := rdJarClient(t)
	sid := env.activateSession(t, client)
	endpoint := env.ts.URL + "/remote-desktop/sessions/" + sid + "/connection"
	if code, _, _ := rdDo(t, client, http.MethodGet, endpoint, "", nil); code != http.StatusOK {
		t.Fatalf("connection status = %d", code)
	}
	params := env.decodeLastGuacPayload(t).Connections["rd-"+sid].Parameters
	address := net.JoinHostPort(params["hostname"], params["port"])
	dial := func() net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("tcp", address, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	verifyStream := func(conn net.Conn) {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("stream response %q, %v", buf, err)
		}
	}
	first, second := dial(), dial()
	verifyStream(first)
	verifyStream(second)
	_ = first.Close()
	verifyStream(second)
	row, err := env.mock.GetRemoteDesktopSession(t.Context(), sid)
	if err != nil || row.Status != store.RemoteDesktopStatusActive {
		t.Fatalf("closing one of two streams ended the session: %+v, %v", row, err)
	}

	// Reconnect while the old stream is still closing, as a browser tab can
	// disappear before guacd finishes teardown.
	closeStream := time.AfterFunc(1250*time.Millisecond, func() { _ = second.Close() })
	t.Cleanup(func() { closeStream.Stop() })
	next := env.activateSession(t, rdJarClient(t))
	if next == sid {
		t.Fatal("reconnect reused an ended session")
	}
	row, err = env.mock.GetRemoteDesktopSession(t.Context(), sid)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != store.RemoteDesktopStatusEnded || row.EndReason != store.RemoteDesktopReasonDisconnect || row.ConfirmedAt == nil ||
		row.EndedAt == nil || row.EndedAt.Before(*row.ConfirmedAt) || row.DurationMs == nil {
		t.Fatalf("invalid disconnect audit: %+v", row)
	}
	if code, _, _ := rdDo(t, client, http.MethodGet, endpoint, "", nil); code != http.StatusUnauthorized {
		t.Fatalf("old session cookie returned %d after disconnect", code)
	}
}

func TestRDGuac_ReclaimsUnopenedConfirmation(t *testing.T) {
	env := newRDGuacEnv(t, true)
	operator, err := env.mock.GetUserByUsername("gop")
	if err != nil || operator == nil {
		t.Fatalf("operator lookup: %v", err)
	}
	previous := store.RemoteDesktopSession{
		ID: "confirmed-without-viewer", DeviceID: env.deviceID, InitiatorUserID: operator.ID,
		Status: store.RemoteDesktopStatusPending, Entry: "dashboard",
	}
	ctx := t.Context()
	if err := env.mock.CreateRemoteDesktopSession(ctx, previous); err != nil {
		t.Fatal(err)
	}
	confirmed := time.Now().Add(-rdReconnectWait - time.Second)
	expires := confirmed.Add(rdSessionTTL)
	if err := env.mock.ActivateRemoteDesktopSession(ctx, previous.ID, confirmed, expires); err != nil {
		t.Fatal(err)
	}
	nonce, raw := "unused-rd-nonce", "unused-rd-token"
	if !remoteDesktopGrants.issueSessionGrant(nonce, raw, hashToken(raw), previous.ID,
		env.deviceID, guacProtocolVNC, confirmed, expires) {
		t.Fatal("could not issue original grant")
	}
	t.Cleanup(func() { remoteDesktopGrants.revokeSession(previous.ID) })

	// An unused confirmation is still reserved for its owner during the ticket window.
	code, _, out := rdDo(t, rdJarClient(t), http.MethodPost, env.ts.URL+"/api/v1/remote-desktop/sessions",
		env.adminTok, map[string]any{"device_id": env.deviceID})
	if code != http.StatusOK || out["takeover_available"] != true {
		t.Fatalf("another operator could discard an unexpired confirmation: %d %v", code, out)
	}

	next := env.activateSession(t, rdJarClient(t))
	if next == previous.ID {
		t.Fatal("retry returned the abandoned session")
	}
	row, err := env.mock.GetRemoteDesktopSession(ctx, previous.ID)
	if err != nil || row.Status != store.RemoteDesktopStatusEnded ||
		row.EndReason != store.RemoteDesktopReasonNoClient || row.EndedAt == nil {
		t.Fatalf("abandoned confirmation was not retired: %+v %v", row, err)
	}
	if code, _, _ := rdDo(t, rdJarClient(t), http.MethodGet, env.ts.URL+"/remote-desktop/connect?grant="+nonce,
		"", nil); code != http.StatusUnauthorized {
		t.Fatalf("abandoned confirmation can still exchange its grant: %d", code)
	}
}

func TestRDGuac_VNCConnectionNoCredential(t *testing.T) {
	env := newRDGuacEnv(t, true, 1280, 720)
	if err := env.mock.UpdateDeviceCapabilities(env.deviceID, device.DeviceCapability{
		FirmwareVersion:   "vnc-test",
		ProtoVersion:      1,
		SupportedFeatures: []string{"capability_manifest_v1", "remote_desktop_vnc"},
	}); err != nil {
		t.Fatalf("标记 VNC 能力: %v", err)
	}
	c := rdJarClient(t)
	sid := env.activateSession(t, c)

	code, raw, out := rdDo(t, c, http.MethodGet, env.ts.URL+"/remote-desktop/sessions/"+sid+"/connection", "", nil)
	if code != http.StatusOK {
		t.Fatalf("VNC connection 应 200, got %d (%s)", code, raw)
	}
	if url, _ := out["url"].(string); !strings.Contains(url, "AUTH-XYZ-123") ||
		strings.Contains(url, "deviceops_android_controls") {
		t.Fatalf("应返回 guac 客户端 URL, got %q", url)
	}
	payload := env.decodeLastGuacPayload(t)
	conn := payload.Connections["rd-"+sid]
	if conn.Protocol != "vnc" {
		t.Fatalf("VNC 设备应签 protocol=vnc, got %q", conn.Protocol)
	}
	if conn.Parameters["hostname"] == "" || conn.Parameters["port"] == "" {
		t.Fatalf("VNC 连接应指向 relay 会话端口, params=%v", conn.Parameters)
	}
	if _, ok := conn.Parameters["password"]; ok {
		t.Fatalf("VNC 连接不应注入口令, params=%v", conn.Parameters)
	}
	if _, ok := conn.Parameters["username"]; ok {
		t.Fatalf("VNC 连接不应注入 username, params=%v", conn.Parameters)
	}
}

func TestRDGuac_AndroidNavigationTargetsIssuedConnection(t *testing.T) {
	t.Setenv("RD_ANDROID_ASSISTANCE_ENABLED", "1")
	env := newRDGuacEnv(t, true, 720, 1280)
	if err := env.mock.UpdateDeviceCapabilities(env.deviceID, device.DeviceCapability{
		ProtoVersion: 1,
		SupportedFeatures: []string{
			"capability_manifest_v1", "remote_desktop_vnc", "android_remote_assistance",
		},
	}); err != nil {
		t.Fatal(err)
	}
	client := rdJarClient(t)
	sid := env.activateSession(t, client)
	code, raw, out := rdDo(t, client, http.MethodGet, env.ts.URL+"/remote-desktop/sessions/"+sid+"/connection", "", nil)
	if code != http.StatusOK {
		t.Fatalf("Android VNC connection returned %d (%s)", code, raw)
	}
	link, _ := out["url"].(string)
	_, query, _ := strings.Cut(link, "?")
	params, err := url.ParseQuery(query)
	if err != nil || params.Get("deviceops_android_controls") != guac.ClientID("rd-"+sid) {
		t.Fatalf("Android navigation is not scoped to the issued client: %q (%v)", link, err)
	}
}

func TestRDGuac_VNCFinalRecheckDeniesBeforeTunnelAllocation(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	env := newRDGuacEnv(t, true)
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	if err := env.mock.UpdateDeviceCapabilities(env.deviceID, device.DeviceCapability{
		SupportedFeatures: []string{string(capability.FeatureManifestV1), string(capability.FeatureRemoteDesktopVNC)},
	}); err != nil {
		t.Fatal(err)
	}
	c := rdJarClient(t)
	sid := env.activateSession(t, c)
	stale := time.Now().Add(-capability.DefaultMaxAge - time.Second)
	env.capStore.receivedAt = &stale

	code, _, out := rdDo(t, c, http.MethodGet, env.ts.URL+"/remote-desktop/sessions/"+sid+"/connection", "", nil)
	if code != http.StatusConflict || out["error"] != "COMMAND_UNSUPPORTED" || out["reason"] != capability.ReasonManifestStale {
		t.Fatalf("VNC final recheck=%d %+v", code, out)
	}
	env.srv.rdTunnelsMu.Lock()
	tunnelCount := len(env.srv.rdTunnels)
	env.srv.rdTunnelsMu.Unlock()
	if tunnelCount != 0 {
		t.Fatalf("denied VNC allocated %d tunnels, want 0", tunnelCount)
	}
	sess, err := env.mock.GetRemoteDesktopSession(context.Background(), sid)
	if err != nil || sess.Status != store.RemoteDesktopStatusDenied {
		t.Fatalf("session=%+v err=%v, want denied", sess, err)
	}
}

func TestRDGuac_VNCRevocationKeepsFixedProtocolAndDenies(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	env := newRDGuacEnv(t, true)
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	if err := env.mock.UpdateDeviceCapabilities(env.deviceID, device.DeviceCapability{
		SupportedFeatures: []string{string(capability.FeatureManifestV1), string(capability.FeatureRemoteDesktopVNC)},
	}); err != nil {
		t.Fatal(err)
	}
	c := rdJarClient(t)
	sid := env.activateSession(t, c)
	if err := env.mock.UpdateDeviceCapabilities(env.deviceID, device.DeviceCapability{
		SupportedFeatures: []string{string(capability.FeatureManifestV1)},
	}); err != nil {
		t.Fatal(err)
	}

	code, _, out := rdDo(t, c, http.MethodGet, env.ts.URL+"/remote-desktop/sessions/"+sid+"/connection", "", nil)
	if code != http.StatusConflict || out["reason"] != capability.ReasonFeatureMissing {
		t.Fatalf("revoked VNC = %d %+v", code, out)
	}
	env.srv.rdTunnelsMu.Lock()
	tunnelCount := len(env.srv.rdTunnels)
	env.srv.rdTunnelsMu.Unlock()
	if tunnelCount != 0 {
		t.Fatalf("revoked VNC allocated %d tunnels", tunnelCount)
	}
	sess, err := env.mock.GetRemoteDesktopSession(context.Background(), sid)
	if err != nil || sess.Status != store.RemoteDesktopStatusDenied {
		t.Fatalf("session=%+v err=%v, want denied", sess, err)
	}
}

func TestRDGuac_InvalidGrantProtocolFailsClosed(t *testing.T) {
	env := newRDGuacEnv(t, true)
	c := rdJarClient(t)
	sid := env.activateSession(t, c)
	cookies := c.Jar.Cookies(mustParseURL(t, env.ts.URL+"/remote-desktop/sessions/"+sid+"/connection"))
	var raw string
	for _, cookie := range cookies {
		if cookie.Name == rdSessionCookieName {
			raw = cookie.Value
		}
	}
	if raw == "" {
		t.Fatal("missing session cookie")
	}
	remoteDesktopGrants.mu.Lock()
	grant := remoteDesktopGrants.sessions[hashToken(raw)]
	grant.protocol = ""
	remoteDesktopGrants.sessions[hashToken(raw)] = grant
	remoteDesktopGrants.mu.Unlock()

	code, _, out := rdDo(t, c, http.MethodGet, env.ts.URL+"/remote-desktop/sessions/"+sid+"/connection", "", nil)
	if code != http.StatusForbidden || out["error"] != "SESSION_PROTOCOL_INVALID" {
		t.Fatalf("invalid protocol = %d %+v", code, out)
	}
	env.srv.rdTunnelsMu.Lock()
	tunnelCount := len(env.srv.rdTunnels)
	env.srv.rdTunnelsMu.Unlock()
	if tunnelCount != 0 {
		t.Fatalf("invalid protocol allocated %d tunnels", tunnelCount)
	}
}

type rdDenyAuditFailureStore struct{ *rdCapabilityStore }

func (s *rdDenyAuditFailureStore) EndRemoteDesktopSession(context.Context, string, string, string, string, time.Time, int64) error {
	return errors.New("injected denied audit failure")
}

func TestRDGuac_VNCDenyAuditFailureRevokesGrantWithoutAllocation(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	env := newRDGuacEnv(t, true)
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	if err := env.mock.UpdateDeviceCapabilities(env.deviceID, device.DeviceCapability{
		SupportedFeatures: []string{string(capability.FeatureManifestV1), string(capability.FeatureRemoteDesktopVNC)},
	}); err != nil {
		t.Fatal(err)
	}
	c := rdJarClient(t)
	sid := env.activateSession(t, c)
	if err := env.mock.UpdateDeviceCapabilities(env.deviceID, device.DeviceCapability{
		SupportedFeatures: []string{string(capability.FeatureManifestV1)},
	}); err != nil {
		t.Fatal(err)
	}
	env.srv.store = &rdDenyAuditFailureStore{rdCapabilityStore: env.capStore}

	code, _, out := rdDo(t, c, http.MethodGet, env.ts.URL+"/remote-desktop/sessions/"+sid+"/connection", "", nil)
	if code != http.StatusInternalServerError || out["error"] != "DB_ERROR" {
		t.Fatalf("audit failure = %d %+v", code, out)
	}
	env.srv.rdTunnelsMu.Lock()
	tunnelCount := len(env.srv.rdTunnels)
	env.srv.rdTunnelsMu.Unlock()
	if tunnelCount != 0 {
		t.Fatalf("audit failure allocated %d tunnels", tunnelCount)
	}
	if code, _, _ := rdDo(t, c, http.MethodGet, env.ts.URL+"/remote-desktop/sessions/"+sid+"/connection", "", nil); code != http.StatusUnauthorized {
		t.Fatalf("revoked grant remained usable: %d", code)
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// ─── 设备隧道未在线 → 503（反转 guard:在线时 200 见上一测试）──────────
func TestRDGuac_DeviceTunnelDown(t *testing.T) {
	env := newRDGuacEnv(t, false) // 不起 helper
	c := rdJarClient(t)
	sid := env.activateSession(t, c)
	if code, _, _ := rdDo(t, c, http.MethodGet, env.ts.URL+"/remote-desktop/sessions/"+sid+"/connection", "", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("设备隧道未在线应 503, got %d", code)
	}
}

// ─── 未 provision 凭证 → 503（反转 guard:provision 后 200 见 FullPath）──
