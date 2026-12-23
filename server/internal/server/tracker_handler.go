package server

// ============================================================
// tracker_handler.go - 自建轻量 BEP-3 HTTP Tracker(ADR-20260613-01)
// ============================================================
// 跨现场 peer 发现:torrent 自带 announce → device libtorrent 周期 GET /announce →
// 本 tracker 记录 swarm(按 info_hash 聚合 peer)并返回同 swarm 其它 peer。
// 状态进程内存(peer 本就 ephemeral);info_hash 白名单(只接受我们打过种的文件,
// 防被当通用开放 tracker 滥用);auth 例外为精确 GET 路径(无路径段拼接,无遍历面)。
// device 零改动、零 proto。
// ============================================================

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"
)

const (
	trackerAnnounceInterval = 1800 * time.Second // device 周期 announce 间隔(返回给 client)
	trackerPeerTTL          = 2 * trackerAnnounceInterval
	trackerDefaultNumWant   = 50
)

// trackerPeer:swarm 内一个 peer 的可连接地址 + 最近活跃时间。
type trackerPeer struct {
	ip       net.IP
	port     uint16
	lastSeen time.Time
}

// peerRegistry:进程内 swarm 注册表,info_hash → (ip:port → peer)。
type peerRegistry struct {
	mu     sync.Mutex
	swarms map[string]map[string]*trackerPeer
	now    func() time.Time // 测试可注入
}

func newPeerRegistry() *peerRegistry {
	return &peerRegistry{swarms: map[string]map[string]*trackerPeer{}, now: time.Now}
}

func peerKey(ip net.IP, port uint16) string {
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
}

// announce:更新/移除 peer,返回 swarm 内其它新鲜 peer(排除自身,最多 numWant)。
func (r *peerRegistry) announce(infoHash string, ip net.IP, port uint16, event string, numWant int) []trackerPeer {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	swarm := r.swarms[infoHash]
	if swarm == nil {
		swarm = map[string]*trackerPeer{}
		r.swarms[infoHash] = swarm
	}
	self := peerKey(ip, port)
	if event == "stopped" {
		delete(swarm, self)
	} else if port > 0 {
		swarm[self] = &trackerPeer{ip: ip, port: port, lastSeen: now}
	}

	// 收集其它新鲜 peer,顺手剔除过期。
	out := make([]trackerPeer, 0, len(swarm))
	for key, p := range swarm {
		if now.Sub(p.lastSeen) > trackerPeerTTL {
			delete(swarm, key)
			continue
		}
		if key == self {
			continue
		}
		out = append(out, *p)
	}
	if len(swarm) == 0 {
		delete(r.swarms, infoHash)
	}
	sort.Slice(out, func(i, j int) bool { return peerKey(out[i].ip, out[i].port) < peerKey(out[j].ip, out[j].port) })
	if numWant > 0 && len(out) > numWant {
		out = out[:numWant]
	}
	return out
}

// handleTrackerAnnounce - GET /api/v1/tracker/announce(BEP-3)。
func (srv *Server) handleTrackerAnnounce(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	infoHashRaw := q.Get("info_hash") // 20 原始字节(net/url 已解码)
	if len(infoHashRaw) != 20 {
		writeTrackerFailure(w, "invalid info_hash")
		return
	}
	infoHashHex := fmt.Sprintf("%x", infoHashRaw)

	portStr := q.Get("port")
	port64, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		writeTrackerFailure(w, "invalid port")
		return
	}
	port := uint16(port64)

	// peer IP:优先显式 ip 参数,否则请求源地址。
	ip := parseTrackerClientIP(q.Get("ip"), r.RemoteAddr)
	if ip == nil {
		writeTrackerFailure(w, "cannot determine peer ip")
		return
	}

	numWant := trackerDefaultNumWant
	if n, err := strconv.Atoi(q.Get("numwant")); err == nil && n >= 0 {
		numWant = n
	}

	// info_hash 白名单(D4):非我方打种的文件 → 空 peers,不当开放 tracker。
	known, err := srv.store.TorrentInfoHashExists(r.Context(), infoHashHex)
	if err != nil {
		writeTrackerFailure(w, "tracker unavailable")
		return
	}
	var peers []trackerPeer
	if known {
		peers = srv.tracker.announce(infoHashHex, ip, port, q.Get("event"), numWant)
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write(encodeTrackerResponse(peers, q.Get("compact") != "0"))
}

// parseTrackerClientIP:解析 ip 参数(若给)否则取 RemoteAddr 的 host。
func parseTrackerClientIP(ipParam, remoteAddr string) net.IP {
	if ipParam != "" {
		if ip := net.ParseIP(ipParam); ip != nil {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	return net.ParseIP(host)
}

// encodeTrackerResponse:bencode {interval, peers}。compact=1 时 peers=6字节/peer(仅 IPv4)。
func encodeTrackerResponse(peers []trackerPeer, compact bool) []byte {
	var buf bytes.Buffer
	buf.WriteString("d8:intervali")
	buf.WriteString(strconv.Itoa(int(trackerAnnounceInterval / time.Second)))
	buf.WriteString("e5:peers")
	if compact {
		var raw bytes.Buffer
		for _, p := range peers {
			v4 := p.ip.To4()
			if v4 == nil {
				continue // compact 模式只编 IPv4
			}
			raw.Write(v4)
			var pb [2]byte
			binary.BigEndian.PutUint16(pb[:], p.port)
			raw.Write(pb[:])
		}
		buf.WriteString(strconv.Itoa(raw.Len()))
		buf.WriteByte(':')
		buf.Write(raw.Bytes())
	} else {
		buf.WriteByte('l')
		for _, p := range peers {
			ipStr := p.ip.String()
			buf.WriteString(fmt.Sprintf("d2:ip%d:%s4:porti%dee", len(ipStr), ipStr, p.port))
		}
		buf.WriteByte('e')
	}
	buf.WriteByte('e')
	return buf.Bytes()
}

func writeTrackerFailure(w http.ResponseWriter, reason string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK) // BEP-3:失败也 200,bencode failure reason
	fmt.Fprintf(w, "d14:failure reason%d:%se", len(reason), reason)
}
