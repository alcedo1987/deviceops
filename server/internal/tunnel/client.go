// ============================================================
// client.go - 终端 helper 隧道客户端库（S2a · ADR-20260614-04 D3）
// ============================================================
// helper 出站拨号到 relay 的可复用逻辑（与平台无关，便于测试）：
//   - 控制连接：HELLO 认证 → 心跳 PING → 收 OPEN/BADGE；
//   - OPEN：另起数据连接（DATA 认证）→ 接到本机 VNC 探针 透传；
//   - BADGE：转交 Badge（Windows 桌面可见提示，D6）显隐；
//   - 断线重连：指数退避，OK 后复位。
// TLS 由调用方在 Dial 里包裹；本库不绑定证书来源，便于单测。
// ============================================================

package tunnel

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"
)

// Badge：桌面可见提示开关（D6）。会话 active 期间 Show，结束 Hide。
type Badge interface {
	Show()
	Hide()
}

// NopBadge：无操作 badge（非 Windows / 测试用）。
type NopBadge struct{}

func (NopBadge) Show() {}
func (NopBadge) Hide() {}

// ClientConfig：helper 客户端配置。
type ClientConfig struct {
	DeviceID string
	Token    string
	// Dial：拨到 relay ingress（TLS 由调用方包裹）。每次控制连接 / 数据连接各调一次。
	Dial func(ctx context.Context) (net.Conn, error)
	// LocalVNCAddr：LocalVNCAddr is the explicit local VNC probe listener.
	LocalVNCAddr string
	// Badge：可见提示；nil 视为 NopBadge。
	Badge Badge
	// ScreenW/ScreenH：终端物理分辨率，>0 时随 HELLO 上报供 server 可选用作会话尺寸（RV-RD-09）。
	ScreenW int
	ScreenH int
	// HeartbeatInterval：心跳间隔，默认 30s。
	HeartbeatInterval time.Duration
	// DialTimeout：单次控制/数据连接拨号超时，默认 10s。
	DialTimeout time.Duration
	// MinBackoff/MaxBackoff：重连退避，默认 1s / 30s。
	MinBackoff time.Duration
	MaxBackoff time.Duration
	Logf       func(format string, args ...interface{})
}

func (c *ClientConfig) badge() Badge {
	if c.Badge != nil {
		return c.Badge
	}
	return NopBadge{}
}

func (c *ClientConfig) heartbeat() time.Duration {
	if c.HeartbeatInterval > 0 {
		return c.HeartbeatInterval
	}
	return 30 * time.Second
}

func (c *ClientConfig) dialTimeout() time.Duration {
	if c.DialTimeout > 0 {
		return c.DialTimeout
	}
	return 10 * time.Second
}

func (c *ClientConfig) logf(format string, args ...interface{}) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

// Client：helper 隧道客户端。
type Client struct {
	cfg ClientConfig
}

func NewClient(cfg ClientConfig) *Client { return &Client{cfg: cfg} }

// Run：阻塞运行，断线自动重连，直至 ctx 取消。
func (c *Client) Run(ctx context.Context) error {
	min, max := c.cfg.MinBackoff, c.cfg.MaxBackoff
	if min <= 0 {
		min = time.Second
	}
	if max <= 0 {
		max = 30 * time.Second
	}
	backoff := min
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := c.runOnce(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			backoff = min // 正常断开，复位退避
		} else {
			c.cfg.logf("tunnel helper: 连接断开: %v（%s 后重连）", err, backoff)
		}
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return ctx.Err()
		}
		if err != nil {
			backoff *= 2
			if backoff > max {
				backoff = max
			}
		}
	}
}

// runOnce：一次完整控制连接会话（连接→认证→心跳+收帧→断开）。
func (c *Client) runOnce(ctx context.Context) error {
	dialCtx, dialCancel := context.WithTimeout(ctx, c.cfg.dialTimeout())
	defer dialCancel()
	conn, err := c.cfg.Dial(dialCtx)
	if err != nil {
		return err
	}
	defer conn.Close()

	// ctx 取消(svc.Stop / 信号)→ 立即关连接,唤醒下方阻塞中的 readFrame。
	// 否则控制连接建立后 helper 长阻塞在无 deadline 的读上,ctx 取消不会中断它,
	// 只能等服务端因收不到心跳(心跳 goroutine 随 ctx 取消而停发)主动断开——
	// Win7 真机上这一等约 90s,表现为 Stop-Service 长时间挂起(RV-20260616-RD-13)。
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close() // 唤醒 readFrame;defer 的二次 Close 幂等无害
		case <-watchDone:
		}
	}()

	br := bufio.NewReader(conn)
	var wmu sync.Mutex
	w := bufio.NewWriter(conn)
	send := func(fields ...string) error {
		wmu.Lock()
		defer wmu.Unlock()
		if err := writeFrame(w, fields...); err != nil {
			return err
		}
		return w.Flush()
	}

	hello := []string{verbHello, c.cfg.DeviceID, c.cfg.Token}
	if c.cfg.ScreenW > 0 && c.cfg.ScreenH > 0 { // 可选上报终端分辨率(RV-RD-09)
		hello = append(hello, strconv.Itoa(c.cfg.ScreenW), strconv.Itoa(c.cfg.ScreenH))
	}
	if err := send(hello...); err != nil {
		return err
	}
	ack, err := readFrame(br)
	if err != nil {
		return err
	}
	if len(ack) == 0 || ack[0] != verbOK {
		return errors.New("tunnel helper: 认证被拒")
	}
	c.cfg.logf("tunnel helper: 已连接 relay（device=%s）", c.cfg.DeviceID)

	// 心跳
	hbCtx, hbCancel := context.WithCancel(ctx)
	defer hbCancel()
	go func() {
		t := time.NewTicker(c.cfg.heartbeat())
		defer t.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-t.C:
				if send(verbPing) != nil {
					return
				}
			}
		}
	}()

	for {
		f, err := readFrame(br)
		if err != nil {
			return err
		}
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case verbOpen:
			if len(f) == 2 {
				go c.handleOpen(ctx, f[1])
			}
		case verbBadge:
			if len(f) == 2 {
				if f[1] == badgeOn {
					c.cfg.badge().Show()
				} else if f[1] == badgeOff {
					c.cfg.badge().Hide()
				}
			}
		case verbPong:
			// 忽略
		}
	}
}

// handleOpen：收到 OPEN → 另起数据连接 → 接本机 VNC 透传。
func (c *Client) handleOpen(ctx context.Context, streamID string) {
	data, err := c.cfg.Dial(ctx)
	if err != nil {
		c.cfg.logf("tunnel helper: 数据连接拨号失败: %v", err)
		return
	}
	br := bufio.NewReader(data)
	if err := writeFrame(data, verbData, streamID, c.cfg.DeviceID, c.cfg.Token); err != nil {
		data.Close()
		return
	}
	ack, err := readFrame(br)
	if err != nil || len(ack) == 0 || ack[0] != verbOK {
		data.Close()
		return
	}
	local, err := net.Dial("tcp", c.cfg.LocalVNCAddr)
	if err != nil {
		c.cfg.logf("tunnel helper: 连本机 VNC(%s) 失败: %v", c.cfg.LocalVNCAddr, err)
		data.Close()
		return
	}
	splice(dataConn{Conn: data, r: br}, local)
}
