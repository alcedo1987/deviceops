package server

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const testInfoHashRaw = "01234567890123456789" // 20 字节

func testInfoHashHex() string {
	out := make([]byte, 0, 40)
	const hexd = "0123456789abcdef"
	for i := 0; i < len(testInfoHashRaw); i++ {
		out = append(out, hexd[testInfoHashRaw[i]>>4], hexd[testInfoHashRaw[i]&0xf])
	}
	return string(out)
}

func announceURL(port string, extra map[string]string) string {
	q := url.Values{}
	q.Set("info_hash", testInfoHashRaw)
	q.Set("peer_id", "abcdefghij0123456789")
	q.Set("port", port)
	q.Set("compact", "1")
	for k, v := range extra {
		q.Set(k, v)
	}
	return "/api/v1/tracker/announce?" + q.Encode()
}

func doAnnounce(t *testing.T, srv *Server, remoteAddr, target string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.RemoteAddr = remoteAddr
	rr := httptest.NewRecorder()
	srv.handleTrackerAnnounce(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("announce status = %d, body=%s", rr.Code, rr.Body.String())
	}
	return rr.Body.String()
}

// 解析 compact peers(6字节/peer)→ "ip:port" 列表。
func parseCompactPeers(t *testing.T, body string) []string {
	t.Helper()
	i := strings.Index(body, "5:peers")
	if i < 0 {
		t.Fatalf("响应缺 peers: %q", body)
	}
	rest := body[i+len("5:peers"):]
	colon := strings.IndexByte(rest, ':')
	if colon < 0 {
		t.Fatalf("peers 长度前缀缺失: %q", body)
	}
	raw := rest[colon+1:]
	var out []string
	for len(raw) >= 6 {
		ip := net.IPv4(raw[0], raw[1], raw[2], raw[3])
		port := int(raw[4])<<8 | int(raw[5])
		out = append(out, ip.String()+":"+itoa(port))
		raw = raw[6:]
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func newTrackerTestServer(t *testing.T) (*Server, *store.MockStore) {
	t.Helper()
	ms := store.NewMockStore()
	ms.SetKnownInfoHashForTest(testInfoHashHex())
	return NewServer(ms, nil, "http://server"), ms
}

// 两 peer 注册同 swarm,互相能发现对方;排除自身。
func TestTrackerAnnounceSwarmDiscovery(t *testing.T) {
	srv, _ := newTrackerTestServer(t)

	// peer A 注册:swarm 内只有自己 → 返回空
	bodyA := doAnnounce(t, srv, "10.0.0.1:5000", announceURL("6881", nil))
	if peers := parseCompactPeers(t, bodyA); len(peers) != 0 {
		t.Fatalf("首个 peer 应得空列表, got %v", peers)
	}
	if !strings.Contains(bodyA, "8:intervali1800e") {
		t.Fatalf("响应缺 interval: %q", bodyA)
	}

	// peer B 注册:应看到 A(10.0.0.1:6881)
	bodyB := doAnnounce(t, srv, "10.0.0.2:5000", announceURL("6882", nil))
	peersB := parseCompactPeers(t, bodyB)
	if len(peersB) != 1 || peersB[0] != "10.0.0.1:6881" {
		t.Fatalf("peer B 应发现 A=10.0.0.1:6881, got %v", peersB)
	}

	// peer A 再 announce:应看到 B(10.0.0.2:6882),且不含自身
	bodyA2 := doAnnounce(t, srv, "10.0.0.1:5000", announceURL("6881", nil))
	peersA := parseCompactPeers(t, bodyA2)
	if len(peersA) != 1 || peersA[0] != "10.0.0.2:6882" {
		t.Fatalf("peer A 应发现 B=10.0.0.2:6882 且排除自身, got %v", peersA)
	}
}

// event=stopped 移除 peer。
func TestTrackerAnnounceStoppedRemovesPeer(t *testing.T) {
	srv, _ := newTrackerTestServer(t)
	doAnnounce(t, srv, "10.0.0.1:5000", announceURL("6881", nil))
	doAnnounce(t, srv, "10.0.0.2:5000", announceURL("6882", nil))
	// A 停止
	doAnnounce(t, srv, "10.0.0.1:5000", announceURL("6881", map[string]string{"event": "stopped"}))
	// B 再 announce:A 已移除 → 空
	body := doAnnounce(t, srv, "10.0.0.2:5000", announceURL("6882", nil))
	if peers := parseCompactPeers(t, body); len(peers) != 0 {
		t.Fatalf("stopped 后应移除 A, got %v", peers)
	}
}

// 过期 peer 被剔除。
func TestTrackerAnnounceExpiresStalePeers(t *testing.T) {
	srv, _ := newTrackerTestServer(t)
	clock := time.Now()
	srv.tracker.now = func() time.Time { return clock }

	doAnnounce(t, srv, "10.0.0.1:5000", announceURL("6881", nil))
	clock = clock.Add(trackerPeerTTL + time.Minute) // A 过期
	body := doAnnounce(t, srv, "10.0.0.2:5000", announceURL("6882", nil))
	if peers := parseCompactPeers(t, body); len(peers) != 0 {
		t.Fatalf("过期 peer 应剔除, got %v", peers)
	}
}

// 白名单:未知 info_hash → 空 peers(不当开放 tracker)。
func TestTrackerAnnounceUnknownInfoHashEmpty(t *testing.T) {
	ms := store.NewMockStore() // 不 SetKnownInfoHashForTest → info_hash 未知
	srv := NewServer(ms, nil, "http://server")
	body := doAnnounce(t, srv, "10.0.0.1:5000", announceURL("6881", nil))
	if peers := parseCompactPeers(t, body); len(peers) != 0 {
		t.Fatalf("未知 info_hash 应得空 peers, got %v", peers)
	}
	// 且未注册进 swarm:第二个已知 swarm peer 看不到它(此处直接验 swarm 空)。
	if len(srv.tracker.swarms) != 0 {
		t.Fatalf("未知 info_hash 不应注册进 swarm, got %v", srv.tracker.swarms)
	}
}

// 越权矩阵:仅 GET + 精确路径放行;POST / 其它方法 / 多段路径不在例外内。
func TestTrackerAnnounceExceptionHardened(t *testing.T) {
	if !isTrackerAnnounceException(http.MethodGet, "/api/v1/tracker/announce") {
		t.Fatal("GET 精确路径应命中例外")
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/tracker/announce"},
		{http.MethodPut, "/api/v1/tracker/announce"},
		{http.MethodGet, "/api/v1/tracker/announce/x"},
		{http.MethodGet, "/api/v1/tracker/announce/../files/x/download"},
		{http.MethodGet, "/api/v1/tracker"},
	} {
		if isTrackerAnnounceException(c.method, c.path) {
			t.Fatalf("不应命中例外: %s %s", c.method, c.path)
		}
	}
}
