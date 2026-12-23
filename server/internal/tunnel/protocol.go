// ============================================================
// protocol.go - 反向隧道线协议（S2a · ADR-20260614-04 D1/D2）
// ============================================================
// 终端 helper 出站拨入 relay 的最小帧协议。文本行帧（\t 分隔字段，\n 结尾），
// 控制连接与数据连接共用同一 relay ingress 端口，靠首帧类型区分：
//
//   控制连接（持久）:
//     helper→relay : HELLO\t<device_id>\t<token>      —— 拨入 + 设备认证
//     relay→helper : OK | ERR\t<reason>
//     relay→helper : OPEN\t<stream_id>                 —— 需要一条新 VNC 流
//     relay→helper : BADGE\ton | BADGE\toff            —— 桌面可见提示显隐（D6）
//     helper→relay : PING ; relay→helper : PONG        —— 心跳
//
//   数据连接（每条 VNC 流一条，helper 收到 OPEN 后另起）:
//     helper→relay : DATA\t<stream_id>\t<device_id>\t<token>
//     relay→helper : OK | ERR\t<reason>                —— OK 后裸字节双向透传
//
// 单设备隔离（D2 / ADR-03 D8⑥）由 relay 校验落地：数据帧声明的 device_id 必须与该
// stream 归属设备一致，且与该连接认证的设备一致，否则拒（device-Y 不能冒领 device-X 的流）。
// ============================================================

package tunnel

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// 帧动词。
const (
	verbHello = "HELLO"
	verbData  = "DATA"
	verbOpen  = "OPEN"
	verbBadge = "BADGE"
	verbOK    = "OK"
	verbErr   = "ERR"
	verbPing  = "PING"
	verbPong  = "PONG"

	badgeOn  = "on"
	badgeOff = "off"

	// maxFrameLen：单帧上限，防恶意超长行撑爆内存。
	maxFrameLen = 4096
)

// writeFrame：写一帧（字段以 \t 连接，\n 结尾）。
func writeFrame(w io.Writer, fields ...string) error {
	line := strings.Join(fields, "\t") + "\n"
	if len(line) > maxFrameLen {
		return fmt.Errorf("tunnel: 帧过长(%d)", len(line))
	}
	_, err := io.WriteString(w, line)
	return err
}

// readFrame：读一帧并拆字段。限长，防超长行。
func readFrame(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		// 即便 err 非 nil，若已读到内容也先不丢（与 bufio 行为一致由调用方判断）。
		if line == "" {
			return nil, err
		}
	}
	if len(line) > maxFrameLen {
		return nil, fmt.Errorf("tunnel: 帧过长(%d)", len(line))
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return []string{""}, nil
	}
	return strings.Split(line, "\t"), nil
}
