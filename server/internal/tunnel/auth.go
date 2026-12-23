// ============================================================
// auth.go - 隧道设备认证（S2a · ADR-20260614-04 D2）
// ============================================================
// helper 拨入时必须按设备身份认证（device_id + token，绑定 device_id）。relay 不内置
// 凭证来源：由调用方注入 DeviceAuthenticator，便于测试用静态表、生产接 store/装机 provision。
// 伪造 device_id（token 与所声明 device_id 不匹配）必须被拒——这是单设备隔离的认证前提。
// ============================================================

package tunnel

import (
	"crypto/subtle"
	"sync"
)

// DeviceAuthenticator：校验某 device_id 的拨入 token 是否合法。
type DeviceAuthenticator interface {
	// AuthenticateDevice：token 对 device_id 合法返回 true。实现须为常数时间比较，防时序侧信道。
	AuthenticateDevice(deviceID, token string) bool
}

// StaticAuthenticator：进程内静态 device_id→token 表（测试 / 小规模装机用）。
type StaticAuthenticator struct {
	mu      sync.RWMutex
	tokens  map[string]string
	denyAll bool
}

// NewStaticAuthenticator：用 device_id→token 映射建认证器（拷贝入参，外部后续改 map 不影响）。
func NewStaticAuthenticator(tokens map[string]string) *StaticAuthenticator {
	cp := make(map[string]string, len(tokens))
	for k, v := range tokens {
		cp[k] = v
	}
	return &StaticAuthenticator{tokens: cp}
}

// Set：登记/更新一台设备的 token。
func (a *StaticAuthenticator) Set(deviceID, token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tokens[deviceID] = token
}

func (a *StaticAuthenticator) AuthenticateDevice(deviceID, token string) bool {
	if deviceID == "" || token == "" {
		return false
	}
	a.mu.RLock()
	want, ok := a.tokens[deviceID]
	a.mu.RUnlock()
	if !ok {
		return false
	}
	// 常数时间比较：匹配且长度一致才算过。
	return subtle.ConstantTimeCompare([]byte(want), []byte(token)) == 1
}
