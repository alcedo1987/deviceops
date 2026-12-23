package tunnel

import (
	"bufio"
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// ============================================================
// relay_test.go - 反向隧道越权/隔离测试（S2a · ADR-04 D2 / ADR-03 D8⑥）
// ============================================================
// 硬门禁:① device-X 隧道/会话监听不可被 device-Y 复用(开放中继拒);
//        ② relay 拒未认证 / 伪造 device_id 拨入。每条带反转 guard。
// ============================================================

func testAuth() *StaticAuthenticator {
	return NewStaticAuthenticator(map[string]string{"dev-X": "tok-X", "dev-Y": "tok-Y"})
}

func newTestRelay(t *testing.T) (*Relay, string) {
	t.Helper()
	r := NewRelay(testAuth(), nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go r.Serve(ln)
	t.Cleanup(func() { ln.Close(); r.Close() })
	return r, ln.Addr().String()
}

// startEcho:模拟终端本机 VNC，回送 "<prefix><输入>"，便于区分数据到底通到哪台设备。
func startEcho(t *testing.T, prefix string) string {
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
				buf := make([]byte, 1024)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						_, _ = c.Write(append([]byte(prefix), buf[:n]...))
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

// startHelper:用真实 Client 起一个终端 helper（明文拨号，TLS 属边缘不在本测试范围）。
func startHelper(ctx context.Context, relayAddr, deviceID, token, localVNC string, badge Badge) {
	cli := NewClient(ClientConfig{
		DeviceID: deviceID, Token: token, LocalVNCAddr: localVNC, Badge: badge,
		HeartbeatInterval: 200 * time.Millisecond,
		Dial:              func(context.Context) (net.Conn, error) { return net.Dial("tcp", relayAddr) },
	})
	go cli.Run(ctx)
}

func waitConnected(t *testing.T, r *Relay, deviceID string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if r.DeviceConnected(deviceID) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("设备 %s 未在期限内连上 relay", deviceID)
}

type fakeBadge struct {
	mu           sync.Mutex
	shown        bool
	shows, hides int
}

func (b *fakeBadge) Show() { b.mu.Lock(); b.shown = true; b.shows++; b.mu.Unlock() }
func (b *fakeBadge) Hide() { b.mu.Lock(); b.shown = false; b.hides++; b.mu.Unlock() }
func (b *fakeBadge) state() (bool, int, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.shown, b.shows, b.hides
}

// roundtrip:把自己当 guacd 连接会话本地监听，发一段、收回送。
func roundtrip(t *testing.T, localAddr, msg string) string {
	t.Helper()
	c, err := net.Dial("tcp", localAddr)
	if err != nil {
		t.Fatalf("dial session local: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 1024)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return string(buf[:n])
}

// ─── happy path：端到端透传 + badge 显隐（D6）────────────────
func TestRelay_EndToEndAndBadge(t *testing.T) {
	r, addr := newTestRelay(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoX := startEcho(t, "X:")
	badge := &fakeBadge{}
	startHelper(ctx, addr, "dev-X", "tok-X", echoX, badge)
	waitConnected(t, r, "dev-X")

	sess, err := r.AllocateSession("sess-1", "dev-X")
	if err != nil {
		t.Fatalf("AllocateSession: %v", err)
	}
	// badge on（会话 active）
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s, _, _ := badge.state(); s {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s, shows, _ := badge.state(); !s || shows < 1 {
		t.Fatalf("会话 active 应 BADGE on, got shown=%v shows=%d", s, shows)
	}

	if resp := roundtrip(t, sess.LocalAddr(), "hello"); resp != "X:hello" {
		t.Fatalf("透传应到 dev-X 本机 VNC, got %q", resp)
	}

	sess.Close()
	// badge off（会话结束）
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s, _, _ := badge.state(); !s {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s, _, hides := badge.state(); s || hides < 1 {
		t.Fatalf("会话结束应 BADGE off, got shown=%v hides=%d", s, hides)
	}
}

// ─── D8⑥ 单设备隔离:device-X 监听只通向 device-X（反转 guard：dev-Y 自己的会话通向 Y）──
func TestRelay_SingleDeviceIsolation(t *testing.T) {
	r, addr := newTestRelay(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	startHelper(ctx, addr, "dev-X", "tok-X", startEcho(t, "X:"), &fakeBadge{})
	startHelper(ctx, addr, "dev-Y", "tok-Y", startEcho(t, "Y:"), &fakeBadge{})
	waitConnected(t, r, "dev-X")
	waitConnected(t, r, "dev-Y")

	sx, err := r.AllocateSession("s-x", "dev-X")
	if err != nil {
		t.Fatalf("alloc X: %v", err)
	}
	defer sx.Close()
	// 连 device-X 的会话监听，数据【只能】到 X，绝不到 Y
	if resp := roundtrip(t, sx.LocalAddr(), "ping"); !strings.HasPrefix(resp, "X:") {
		t.Fatalf("dev-X 会话监听必须只通向 dev-X, got %q", resp)
	}

	// 反转 guard：dev-Y 自己的会话通向 Y
	sy, err := r.AllocateSession("s-y", "dev-Y")
	if err != nil {
		t.Fatalf("alloc Y: %v", err)
	}
	defer sy.Close()
	if resp := roundtrip(t, sy.LocalAddr(), "ping"); !strings.HasPrefix(resp, "Y:") {
		t.Fatalf("guard: dev-Y 会话应通向 dev-Y, got %q", resp)
	}
}

// ─── D8⑥ 冒领:device-Y 不能认领 device-X 的 stream（反转 guard：X 本人可认领）──
func TestRelay_StreamHijackRejected(t *testing.T) {
	r, addr := newTestRelay(t)

	// 用手工控制连接连 dev-X,以便读到 OPEN 拿 stream_id
	ctrl, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial ctrl: %v", err)
	}
	defer ctrl.Close()
	cbr := bufio.NewReader(ctrl)
	mustWriteFrame(t, ctrl, verbHello, "dev-X", "tok-X")
	if ack, _ := readFrame(cbr); len(ack) == 0 || ack[0] != verbOK {
		t.Fatalf("control 认证应 OK, got %v", ack)
	}
	waitConnected(t, r, "dev-X")

	sess, err := r.AllocateSession("s", "dev-X")
	if err != nil {
		t.Fatalf("alloc: %v", err)
	}
	defer sess.Close()

	// 触发一个 stream:连会话监听（不读响应，仅为产生 OPEN）
	guac, err := net.Dial("tcp", sess.LocalAddr())
	if err != nil {
		t.Fatalf("dial guac: %v", err)
	}
	defer guac.Close()

	// 读 OPEN 拿 stream_id
	_ = ctrl.SetReadDeadline(time.Now().Add(3 * time.Second))
	var streamID string
	for {
		f, err := readFrame(cbr)
		if err != nil {
			t.Fatalf("等 OPEN 失败: %v", err)
		}
		if len(f) == 2 && f[0] == verbOpen {
			streamID = f[1]
			break
		}
	}

	// dev-Y 冒领该 stream → 必拒
	d1, _ := net.Dial("tcp", addr)
	defer d1.Close()
	dbr1 := bufio.NewReader(d1)
	mustWriteFrame(t, d1, verbData, streamID, "dev-Y", "tok-Y")
	if ack, _ := readFrame(dbr1); len(ack) == 0 || ack[0] != verbErr {
		t.Fatalf("dev-Y 冒领 dev-X 的 stream 应被拒(ERR), got %v", ack)
	}

	// 反转 guard：dev-X 本人认领同一 stream → OK（证明拒的是冒领而非全拒）
	d2, _ := net.Dial("tcp", addr)
	defer d2.Close()
	dbr2 := bufio.NewReader(d2)
	mustWriteFrame(t, d2, verbData, streamID, "dev-X", "tok-X")
	if ack, _ := readFrame(dbr2); len(ack) == 0 || ack[0] != verbOK {
		t.Fatalf("guard: dev-X 本人认领应 OK, got %v", ack)
	}
}

// ─── relay 拒未认证 / 伪造 device_id（反转 guard：合法 → OK）────
func TestRelay_AuthRejected(t *testing.T) {
	r, addr := newTestRelay(t)

	check := func(name, deviceID, token, wantVerb string) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("%s dial: %v", name, err)
		}
		defer c.Close()
		br := bufio.NewReader(c)
		mustWriteFrame(t, c, verbHello, deviceID, token)
		ack, _ := readFrame(br)
		if len(ack) == 0 || ack[0] != wantVerb {
			t.Fatalf("%s: 期望首帧 %s, got %v", name, wantVerb, ack)
		}
	}
	// 未认证：未知设备
	check("未知设备", "ghost", "whatever", verbErr)
	// 伪造 device_id：声明 dev-X 却用 dev-Y 的 token
	check("伪造 device_id", "dev-X", "tok-Y", verbErr)
	// 反转 guard：合法
	check("合法", "dev-X", "tok-X", verbOK)
	_ = r
}

// ─── 数据连接也须认证（反转 guard 隐含于上：合法 token 才能进 stream 校验）──
func TestRelay_DataConnAuthRejected(t *testing.T) {
	_, addr := newTestRelay(t)
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	br := bufio.NewReader(c)
	mustWriteFrame(t, c, verbData, "any-stream", "dev-X", "wrong-token")
	if ack, _ := readFrame(br); len(ack) == 0 || ack[0] != verbErr {
		t.Fatalf("数据连接错误 token 应 ERR, got %v", ack)
	}
}

// ─── 设备未连 → AllocateSession 报错 ────────────────────────
func TestRelay_ClientConnectTimeout(t *testing.T) {
	r, addr := newTestRelay(t)
	startHelper(t.Context(), addr, "dev-X", "tok-X", startEcho(t, "X:"), nil)
	waitConnected(t, r, "dev-X")
	sess, err := r.AllocateSession("unused", "dev-X")
	if err != nil {
		t.Fatal(err)
	}
	if endedAt, hadClient := sess.WaitForClientExit(10 * time.Millisecond); endedAt.IsZero() || hadClient {
		t.Fatalf("abandoned session result = %v, %v", endedAt, hadClient)
	}
}

func TestRelay_AllocateSessionNoDevice(t *testing.T) {
	r, _ := newTestRelay(t)
	if _, err := r.AllocateSession("s", "dev-X"); err != ErrDeviceNotConnected {
		t.Fatalf("无在线设备应 ErrDeviceNotConnected, got %v", err)
	}
}

// ─── RV-20260616-RD-13:控制连接已建立时,ctx 取消应让 Run 秒级返回 ──────────
// 回归点:取消 ctx 必须立即关连接唤醒阻塞中的 readFrame,而非等心跳超时/服务端断开
// (Win7 真机表现为 Stop-Service 挂起约 90s)。这里用长心跳放大该阻塞,证明取消即返回。
func TestClient_RunReturnsPromptlyOnCancel(t *testing.T) {
	r, addr := newTestRelay(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cli := NewClient(ClientConfig{
		DeviceID: "dev-X", Token: "tok-X", LocalVNCAddr: startEcho(t, "X:"), Badge: &fakeBadge{},
		HeartbeatInterval: time.Hour, // 放大:若取消不关连接,readFrame 将长阻塞
		Dial:              func(context.Context) (net.Conn, error) { return net.Dial("tcp", addr) },
	})
	done := make(chan struct{})
	go func() { _ = cli.Run(ctx); close(done) }()
	waitConnected(t, r, "dev-X")

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ctx 取消后 Run 应秒级返回,疑似阻塞在 readFrame(RV-20260616-RD-13 回归)")
	}
}

func TestClient_RunDialTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cli := NewClient(ClientConfig{
		DeviceID: "dev-X", Token: "tok-X", LocalVNCAddr: startEcho(t, "X:"),
		DialTimeout: 50 * time.Millisecond,
		MinBackoff:  10 * time.Millisecond,
		MaxBackoff:  10 * time.Millisecond,
		Dial: func(ctx context.Context) (net.Conn, error) {
			<-ctx.Done()
			cancel()
			return nil, ctx.Err()
		},
	})
	done := make(chan struct{})
	go func() { _ = cli.Run(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("dial 应受 DialTimeout 约束,不能无限阻塞")
	}
}

func mustWriteFrame(t *testing.T, w net.Conn, fields ...string) {
	t.Helper()
	if err := writeFrame(w, fields...); err != nil {
		t.Fatalf("writeFrame: %v", err)
	}
}

// dialControlHello：手工建一条已认证的控制连接(HELLO 字段自定),返回连接(测试结束自关)。
func dialControlHello(t *testing.T, addr string, fields ...string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	br := bufio.NewReader(c)
	mustWriteFrame(t, c, fields...)
	ack, _ := readFrame(br)
	if len(ack) == 0 || ack[0] != verbOK {
		t.Fatalf("控制认证应 OK, got %v", ack)
	}
	return c
}

// ─── RV-RD-09 设备分辨率上报:HELLO 带 w/h → DeviceResolution(w,h)(反转 guard:旧/非法 → 0,0)──
func TestRelay_DeviceResolutionReported(t *testing.T) {
	r, addr := newTestRelay(t)
	// HELLO 带 \t<w>\t<h>
	dialControlHello(t, addr, verbHello, "dev-X", "tok-X", "1920", "1080")
	waitConnected(t, r, "dev-X")
	if w, h := r.DeviceResolution("dev-X"); w != 1920 || h != 1080 {
		t.Fatalf("上报分辨率应 1920x1080, got %dx%d", w, h)
	}

	// 反转 guard:旧 helper(HELLO 不带 w/h)→ (0,0) 向后兼容
	dialControlHello(t, addr, verbHello, "dev-Y", "tok-Y")
	waitConnected(t, r, "dev-Y")
	if w, h := r.DeviceResolution("dev-Y"); w != 0 || h != 0 {
		t.Fatalf("旧 helper 应回退 (0,0), got %dx%d", w, h)
	}
}

func TestRelay_DeviceResolutionInvalid(t *testing.T) {
	// 非数字 → (0,0)
	r1, a1 := newTestRelay(t)
	dialControlHello(t, a1, verbHello, "dev-X", "tok-X", "abc", "1080")
	waitConnected(t, r1, "dev-X")
	if w, h := r1.DeviceResolution("dev-X"); w != 0 || h != 0 {
		t.Fatalf("非法宽应回退 (0,0), got %dx%d", w, h)
	}

	// 0 值 → (0,0)
	r2, a2 := newTestRelay(t)
	dialControlHello(t, a2, verbHello, "dev-Y", "tok-Y", "0", "0")
	waitConnected(t, r2, "dev-Y")
	if w, h := r2.DeviceResolution("dev-Y"); w != 0 || h != 0 {
		t.Fatalf("0 分辨率应回退 (0,0), got %dx%d", w, h)
	}

	// 反转 guard:同一 relay 上合法上报仍正确(证明回退不是因为永远返回 0)
	dialControlHello(t, a2, verbHello, "dev-X", "tok-X", "1366", "768")
	waitConnected(t, r2, "dev-X")
	if w, h := r2.DeviceResolution("dev-X"); w != 1366 || h != 768 {
		t.Fatalf("guard: 合法上报应 1366x768, got %dx%d", w, h)
	}

	// 未连设备 → (0,0)
	if w, h := r2.DeviceResolution("ghost"); w != 0 || h != 0 {
		t.Fatalf("未连设备应 (0,0), got %dx%d", w, h)
	}
}
