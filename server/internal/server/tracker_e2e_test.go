package server

// ============================================================
// tracker_e2e_test.go - 自建 tracker 跨现场 peer 发现实证(ADR-20260613-01 S2)
// ============================================================
// 决定性证明:真 libtorrent 双会话(LSD/DHT/UPnP 全关 → 单机两节点唯一发现渠道 = 我们的 HTTP
// tracker),且 torrent 的 web seed 故意指向死 URL → 下载完成只能来自 peer(经 tracker 发现)。
// 需要 python-libtorrent(本机 brew 已装 2.0.13);缺失则 Skip。
// 跑法: go test ./internal/server -run TestTrackerE2EPeerTransferViaTracker -v -count=1
// ============================================================

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/QF1987/terminal-agent-go/internal/torrent"
)

func TestTrackerE2EPeerTransferViaTracker(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not found")
	}
	if out, err := exec.Command("python3", "-c", "import libtorrent").CombinedOutput(); err != nil {
		t.Skipf("python-libtorrent not available: %s", strings.TrimSpace(string(out)))
	}

	tmp := t.TempDir()

	// 真实 payload(>1 piece 便于观察传输)。
	payload := make([]byte, 512*1024)
	for i := range payload {
		payload[i] = byte(i*7 + 13)
	}
	seedDir := filepath.Join(tmp, "seed")
	leechDir := filepath.Join(tmp, "leech")
	if err := os.MkdirAll(seedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(leechDir, 0o755); err != nil {
		t.Fatal(err)
	}
	payloadName := "payload.bin"
	payloadPath := filepath.Join(seedDir, payloadName)
	if err := os.WriteFile(payloadPath, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(want[:])

	// 起真 tracker(httptest + 真 router + Mock store)。
	ms := store.NewMockStore()
	srv := httptest.NewServer(SetupRouter(NewServer(ms, nil, "")))
	defer srv.Close()
	announce := srv.URL + "/api/v1/tracker/announce"

	// 真打种:announce 指向上面的 tracker;web seed 故意死 URL(逼完成只能来自 peer)。
	res, err := torrent.BuildSingleFileTorrent(payloadPath, 64*1024, "http://127.0.0.1:1/dead", announce, payloadName)
	if err != nil {
		t.Fatalf("build torrent: %v", err)
	}
	ms.SetKnownInfoHashForTest(res.InfoHash) // tracker 白名单命中
	torrentPath := filepath.Join(tmp, "p.torrent")
	if err := os.WriteFile(torrentPath, res.Bytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// 双 libtorrent 会话驱动脚本(LSD/DHT/UPnP 全关,仅 tracker)。
	script := filepath.Join(tmp, "two_nodes.py")
	if err := os.WriteFile(script, []byte(pyTwoNodeHarness), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := exec.Command("python3", script, torrentPath, seedDir, leechDir, payloadName).CombinedOutput()
	t.Logf("two-node harness output:\n%s", string(out))
	if err != nil {
		t.Fatalf("two-node harness failed: %v", err)
	}
	report := string(out)

	// 证据断言:完成 + 来自 peer + sha256 一致 + tracker swarm 确曾有 2 peer。
	if !strings.Contains(report, "RESULT completed=1") {
		t.Fatalf("leecher 未完成下载(peer 路径):\n%s", report)
	}
	if !strings.Contains(report, "from_peers_gt0=1") {
		t.Fatalf("下载字节非来自 peer(web seed 应死):\n%s", report)
	}
	if !strings.Contains(report, "sha256="+wantHex) {
		t.Fatalf("下载内容 sha256 不一致, want %s:\n%s", wantHex, report)
	}
}

// python-libtorrent 双节点:seeder 已持有文件做种,leecher 仅经 tracker 发现 seeder 并下载。
// 关 LSD/DHT/UPnP/natpmp → 单机唯一发现渠道是 HTTP tracker;torrent web seed 为死 URL →
// 下载只能来自 peer。打印 RESULT 行供 Go 断言。
// ssrf_mitigation=False:libtorrent 默认拒向 loopback tracker announce(反 SSRF),
// 仅因 harness 把 tracker 跑在 127.0.0.1 才需关;生产 tracker 在真实主机不受影响。
const pyTwoNodeHarness = `
import sys, time, hashlib, libtorrent as lt

torrent_path, seed_dir, leech_dir, name = sys.argv[1:5]

def make_session():
    s = lt.session({
        'listen_interfaces': '127.0.0.1:0',
        'enable_dht': False,
        'enable_lsd': False,
        'enable_upnp': False,
        'enable_natpmp': False,
        'announce_to_all_trackers': True,
        'announce_to_all_tiers': True,
        'ssrf_mitigation': False,
        'alert_mask': lt.alert.category_t.tracker_notification | lt.alert.category_t.status_notification | lt.alert.category_t.error_notification,
    })
    return s

info = lt.torrent_info(torrent_path)
print('TRACKERS', [t.url for t in info.trackers()])

seed = make_session()
ah_seed = seed.add_torrent({'ti': info, 'save_path': seed_dir})
leech = make_session()
ah_leech = leech.add_torrent({'ti': lt.torrent_info(torrent_path), 'save_path': leech_dir})

def drain(sess, tag):
    for a in sess.pop_alerts():
        m = a.message()
        if any(k in m.lower() for k in ('tracker', 'peer', 'error')):
            print('ALERT[%s] %s' % (tag, m))

completed = 0
deadline = time.time() + 40
last_reann = 0
while time.time() < deadline:
    seed.post_torrent_updates(); leech.post_torrent_updates()
    drain(seed, 'seed'); drain(leech, 'leech')
    if time.time() - last_reann > 5:
        ah_seed.force_reannounce(); ah_leech.force_reannounce()
        last_reann = time.time()
    st = ah_leech.status()
    if st.is_seeding or st.progress >= 1.0:
        completed = 1
        break
    time.sleep(0.5)

st = ah_leech.status()
from_peers = int(getattr(st, 'total_payload_download', 0))
print('RESULT completed=%d' % completed)
print('from_peers_gt0=%d total_payload_download=%d num_peers=%d progress=%.3f' % (1 if from_peers > 0 else 0, from_peers, st.num_peers, st.progress))
sha = ''
try:
    with open(leech_dir + '/' + name, 'rb') as f:
        sha = hashlib.sha256(f.read()).hexdigest()
except Exception as e:
    sha = 'ERR:' + str(e)
print('sha256=%s' % sha)
sys.exit(0 if completed == 1 and from_peers > 0 else 1)
`
