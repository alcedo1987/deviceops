// ============================================================
// relay.go - 反向隧道 relay 服务端（S2a · ADR-20260614-04 D1/D2，落地 ADR-03 D8⑥ 开放中继红线）
// ============================================================
// 终端 helper 出站拨入（TLS 由调用方在 ingress listener 处包裹），按 device_id 认证；
// relay 维护 device_id→control 映射。为某会话目标 device-X 分配【只绑定 device-X 隧道】的
// 临时 127.0.0.1 本地监听：guacd 连此监听 → relay 经 device-X 的 control 通道令其另起数据连接
// → helper 把数据连接接到自身 本机 VNC。监听只服务该 device，绝不路由到 device-Y 或任意主机。
// 会话结束即拆监听、停发 badge。
//
// 单设备隔离的两道闸：
//   ① 监听 ↔ device 绑定：handleGuac 只向 s.DeviceID 的 control 发 OPEN；
//   ② 数据连接校验：数据帧声明的 device_id 必须 = 该 stream 归属设备 = 该连接认证的设备，
//      否则拒（device-Y 即使认证为 Y 也冒领不到 device-X 的 stream）。
// ============================================================

package tunnel

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
)

var (
	// ErrDeviceNotConnected：目标设备当前无在线 helper 控制连接。
	ErrDeviceNotConnected = errors.New("tunnel: 目标设备无在线隧道")
	// ErrRelayClosed：relay 已关闭。
	ErrRelayClosed = errors.New("tunnel: relay 已关闭")
)

// streamDialTimeout：发出 OPEN 后等待 helper 回拨数据连接的上限。
const streamDialTimeout = 10 * time.Second

// Relay：反向隧道中继。
type Relay struct {
	auth DeviceAuthenticator
	logf func(format string, args ...interface{})

	// listenHost：每会话本地监听绑定的主机(默认 127.0.0.1)。
	// 当 guacd 与 relay 不在同一网络命名空间(如 guacd 在 Docker 容器、relay 在宿主机)时,
	// guacd 无法连宿主机回环,需绑到容器可达的接口(RV-20260614-RD-05)。
	// 默认仍 127.0.0.1(行为不变);放宽绑定会缩小"仅本机可连"这层防御,
	// 单设备隔离仍由【按会话独立监听 + 数据帧 device 归属校验】在协议层兜底,与绑定地址无关。
	listenHost string

	mu       sync.Mutex
	controls map[string]*controlConn
	streams  map[string]*pendingStream
	sessions map[string]*Session
	closed   bool
}

// NewRelay：建 relay。logf 可为 nil（静默）。
func NewRelay(auth DeviceAuthenticator, logf func(string, ...interface{})) *Relay {
	if logf == nil {
		logf = func(string, ...interface{}) {}
	}
	return &Relay{
		auth:     auth,
		logf:     logf,
		controls: make(map[string]*controlConn),
		streams:  make(map[string]*pendingStream),
		sessions: make(map[string]*Session),
	}
}

// SetListenHost：设置每会话本地监听绑定的主机(默认 127.0.0.1)。
// 空字符串保持默认。仅在 guacd 跨网络命名空间(如 Docker)需访问 relay 监听时放宽。
func (r *Relay) SetListenHost(host string) { r.listenHost = host }

// DeviceResolution：取设备 helper 上报的物理分辨率(0,0=未在线/未上报;RV-RD-09)。
func (r *Relay) DeviceResolution(deviceID string) (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cc := r.controls[deviceID]; cc != nil {
		return cc.screenW, cc.screenH
	}
	return 0, 0
}

// controlConn：一台设备的持久控制连接。
type controlConn struct {
	deviceID  string
	conn      net.Conn
	w         *bufio.Writer
	wmu       sync.Mutex // 串行化对该连接的写（OPEN/BADGE/PONG 可能并发）
	closeOnce sync.Once
	screenW   int // helper 上报的终端物理分辨率（0=未报；RV-RD-09）
	screenH   int
}

func (c *controlConn) send(fields ...string) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := writeFrame(c.w, fields...); err != nil {
		return err
	}
	return c.w.Flush()
}

func (c *controlConn) close() {
	c.closeOnce.Do(func() { _ = c.conn.Close() })
}

// pendingStream：已发 OPEN、等待 helper 回拨数据连接配对的流。
type pendingStream struct {
	streamID  string
	sessionID string
	deviceID  string
	guac      net.Conn
	paired    chan net.Conn
	done      chan struct{}
}

// Serve：在 ingress 上接受 helper 连接（TLS 由调用方包裹 listener）。阻塞至 listener 关闭。
func (r *Relay) Serve(ingress net.Listener) error {
	for {
		c, err := ingress.Accept()
		if err != nil {
			return err
		}
		go r.handleIngress(c)
	}
}

// handleIngress：按首帧把连接分流到控制 / 数据处理。
func (r *Relay) handleIngress(conn net.Conn) {
	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second)) // 握手必须及时
	fields, err := readFrame(br)
	if err != nil || len(fields) == 0 {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	switch fields[0] {
	case verbHello:
		r.handleControl(conn, br, fields)
	case verbData:
		r.handleData(conn, br, fields)
	default:
		_ = conn.Close()
	}
}

// handleControl：HELLO\t<device_id>\t<token> → 认证 → 注册 → 心跳循环。
func (r *Relay) handleControl(conn net.Conn, br *bufio.Reader, fields []string) {
	// HELLO\t<device_id>\t<token>[\t<width>\t<height>]：分辨率为可选,向前兼容旧 helper。
	if len(fields) < 3 || !r.auth.AuthenticateDevice(fields[1], fields[2]) {
		_ = writeFrame(conn, verbErr, "auth")
		_ = conn.Close()
		return
	}
	deviceID := fields[1]
	cc := &controlConn{deviceID: deviceID, conn: conn, w: bufio.NewWriter(conn)}
	if len(fields) >= 5 { // 可选终端分辨率(RV-RD-09)
		if w, err := strconv.Atoi(fields[3]); err == nil && w > 0 {
			if h, err := strconv.Atoi(fields[4]); err == nil && h > 0 {
				cc.screenW, cc.screenH = w, h
			}
		}
	}
	if err := cc.send(verbOK); err != nil {
		cc.close()
		return
	}
	r.registerControl(cc)
	defer r.unregisterControl(cc)

	for {
		f, err := readFrame(br)
		if err != nil {
			return
		}
		if len(f) > 0 && f[0] == verbPing {
			if err := cc.send(verbPong); err != nil {
				return
			}
		}
		// 其它控制帧暂忽略（向前兼容）。
	}
}

// handleData：DATA\t<stream_id>\t<device_id>\t<token> → 校验归属 → 与 guacd 侧配对透传。
func (r *Relay) handleData(conn net.Conn, br *bufio.Reader, fields []string) {
	if len(fields) != 4 || !r.auth.AuthenticateDevice(fields[2], fields[3]) {
		_ = writeFrame(conn, verbErr, "auth")
		_ = conn.Close()
		return
	}
	streamID, deviceID := fields[1], fields[2]

	r.mu.Lock()
	ps, ok := r.streams[streamID]
	// 单设备隔离闸②：stream 归属设备必须 = 本数据连接认证的设备。
	if ok && ps.deviceID == deviceID {
		delete(r.streams, streamID)
	} else {
		ok = false
	}
	r.mu.Unlock()

	if !ok {
		_ = writeFrame(conn, verbErr, "stream") // 冒领 / 过期 / 不存在
		_ = conn.Close()
		return
	}
	if err := writeFrame(conn, verbOK); err != nil {
		_ = conn.Close()
		ps.guac.Close()
		return
	}
	// 数据连接可能已在 br 里缓冲了字节；用 br 作为读侧，保证不丢。
	select {
	case ps.paired <- dataConn{Conn: conn, r: br}:
	case <-ps.done:
		// acceptor 已不在等待（超时/会话关）→ 直接丢弃。
		_ = conn.Close()
		ps.guac.Close()
	}
}

// dataConn：把可能带缓冲的 bufio.Reader 与底层 conn 组合成一个 net.Conn 语义的读写体。
type dataConn struct {
	net.Conn
	r io.Reader
}

func (d dataConn) Read(p []byte) (int, error) { return d.r.Read(p) }

// ─── 会话 ────────────────────────────────────────────────

// Session：一次远程桌面会话在 relay 侧的本地监听 + 生命周期。
type Session struct {
	relay     *Relay
	ID        string
	DeviceID  string
	ln        net.Listener
	done      chan struct{}
	closeOnce sync.Once

	mu           sync.Mutex
	clients      map[net.Conn]struct{}
	firstClient  chan struct{}
	disconnected chan time.Time
	closing      bool
}

// LocalAddr：guacd 应连接的本地地址（127.0.0.1:<X>，仅通向本会话目标设备）。
func (s *Session) LocalAddr() string { return s.ln.Addr().String() }

// WaitForClientExit returns when the last guacd stream exits or no client
// arrives before connectTimeout. A zero time means the session was closed explicitly.
// hadClient distinguishes a disconnect from a connection timeout.
func (s *Session) WaitForClientExit(connectTimeout time.Duration) (endedAt time.Time, hadClient bool) {
	timer := time.NewTimer(connectTimeout)
	defer timer.Stop()
	select {
	case <-s.firstClient:
	case <-s.done:
		return time.Time{}, false
	case <-timer.C:
		s.mu.Lock()
		if len(s.clients) == 0 && !s.closing {
			s.closing = true
			s.mu.Unlock()
			return time.Now(), false
		}
		s.mu.Unlock()
	}
	select {
	case endedAt := <-s.disconnected:
		return endedAt, true
	case <-s.done:
		return time.Time{}, false
	}
}

// AllocateSession：为 sessionID/deviceID 分配只绑定该设备隧道的本地监听。
// 设备无在线 helper → ErrDeviceNotConnected。成功后向该设备 helper 发 BADGE on（D6 可见提示）。
func (r *Relay) AllocateSession(sessionID, deviceID string) (*Session, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, ErrRelayClosed
	}
	cc := r.controls[deviceID]
	r.mu.Unlock()
	if cc == nil {
		return nil, ErrDeviceNotConnected
	}
	host := r.listenHost
	if host == "" {
		host = "127.0.0.1"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0")) // 按会话独立端口；默认仅本机回环
	if err != nil {
		return nil, err
	}
	s := &Session{
		relay: r, ID: sessionID, DeviceID: deviceID, ln: ln, done: make(chan struct{}),
		clients: make(map[net.Conn]struct{}), firstClient: make(chan struct{}), disconnected: make(chan time.Time, 1),
	}
	r.mu.Lock()
	r.sessions[sessionID] = s
	r.mu.Unlock()
	go s.acceptLoop()
	_ = cc.send(verbBadge, badgeOn)
	return s, nil
}

// Close：拆监听、唤醒挂起流、发 BADGE off。幂等。
func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closing = true
		close(s.done)
		_ = s.ln.Close()
		for conn := range s.clients {
			_ = conn.Close()
		}
		s.mu.Unlock()
		s.relay.removeSession(s.ID)
		if cc := s.relay.controlFor(s.DeviceID); cc != nil {
			_ = cc.send(verbBadge, badgeOff)
		}
	})
	return nil
}

func (s *Session) acceptLoop() {
	for {
		guac, err := s.ln.Accept()
		if err != nil {
			return // 监听已关
		}
		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			_ = guac.Close()
			return
		}
		if len(s.clients) == 0 {
			close(s.firstClient)
		}
		s.clients[guac] = struct{}{}
		s.mu.Unlock()
		go s.handleGuac(guac)
	}
}

// handleGuac：每个 guacd 连接 → 生成 stream → 令目标设备 helper 回拨数据连接 → 透传。
func (s *Session) handleGuac(guac net.Conn) {
	defer func() {
		_ = guac.Close()
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.clients, guac)
		if len(s.clients) == 0 && !s.closing {
			s.closing = true
			s.disconnected <- time.Now()
		}
	}()
	r := s.relay
	streamID := uuid.NewString()
	ps := &pendingStream{
		streamID: streamID, sessionID: s.ID, deviceID: s.DeviceID, guac: guac,
		paired: make(chan net.Conn), done: make(chan struct{}),
	}
	defer close(ps.done)

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		guac.Close()
		return
	}
	r.streams[streamID] = ps
	r.mu.Unlock()

	// 单设备隔离闸①：只向本会话目标设备的 control 发 OPEN。
	cc := r.controlFor(s.DeviceID)
	if cc == nil || cc.send(verbOpen, streamID) != nil {
		r.dropStream(streamID)
		guac.Close()
		return
	}

	select {
	case data := <-ps.paired:
		splice(guac, data)
	case <-time.After(streamDialTimeout):
		r.dropStream(streamID)
		guac.Close()
	case <-s.done:
		r.dropStream(streamID)
		guac.Close()
	}
}

// ─── relay 内部状态 ──────────────────────────────────────

func (r *Relay) registerControl(cc *controlConn) {
	r.mu.Lock()
	old := r.controls[cc.deviceID]
	r.controls[cc.deviceID] = cc
	r.mu.Unlock()
	if old != nil && old != cc {
		old.close() // 同设备旧控制连接被替换
	}
}

func (r *Relay) unregisterControl(cc *controlConn) {
	r.mu.Lock()
	if r.controls[cc.deviceID] == cc {
		delete(r.controls, cc.deviceID)
	}
	r.mu.Unlock()
	cc.close()
}

func (r *Relay) controlFor(deviceID string) *controlConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.controls[deviceID]
}

func (r *Relay) dropStream(streamID string) {
	r.mu.Lock()
	delete(r.streams, streamID)
	r.mu.Unlock()
}

func (r *Relay) removeSession(sessionID string) {
	r.mu.Lock()
	delete(r.sessions, sessionID)
	r.mu.Unlock()
}

// DeviceConnected：目标设备是否有在线 helper（dashboard/发起前置检查可用）。
func (r *Relay) DeviceConnected(deviceID string) bool {
	return r.controlFor(deviceID) != nil
}

// Close：关闭 relay，拆所有会话与控制连接。
func (r *Relay) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	sessions := make([]*Session, 0, len(r.sessions))
	for _, s := range r.sessions {
		sessions = append(sessions, s)
	}
	controls := make([]*controlConn, 0, len(r.controls))
	for _, cc := range r.controls {
		controls = append(controls, cc)
	}
	r.mu.Unlock()
	for _, s := range sessions {
		s.Close()
	}
	for _, cc := range controls {
		cc.close()
	}
}

// splice：双向拷贝，任一方向结束即拆两端。
func splice(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}
