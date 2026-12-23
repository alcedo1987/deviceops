// ============================================================
// auth_verify.go - 登录凭据校验（防时序用户名枚举 · RV-20260605-27）
// ============================================================
// 未知用户与"用户存在但口令错"两条路径都执行一次 bcrypt compare,使响应时间不可区分,
// 避免攻击者据此枚举用户名。API 登录(auth_login_handler)与浏览器表单登录
// (login_page_handler)统一走 verifyCredentials。
// ============================================================

package server

import (
	"golang.org/x/crypto/bcrypt"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

// dummyBcryptHash:固定的合法 bcrypt hash(DefaultCost,与真实用户口令同 cost),
// 用户不存在时对它执行 compare,等价掉真实用户路径的 bcrypt 开销。init 时生成一次。
var dummyBcryptHash = func() []byte {
	h, err := bcrypt.GenerateFromPassword([]byte("deviceops-timing-equalizer"), bcrypt.DefaultCost)
	if err != nil {
		// 极端:随机源/实现异常。退化为一个静态合法 hash(仍是 DefaultCost),保证 compare 可执行。
		return []byte("$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy")
	}
	return h
}()

// bcryptCompare:测试可替换以计数/断言(默认 = bcrypt.CompareHashAndPassword)。
var bcryptCompare = bcrypt.CompareHashAndPassword

// verifyCredentials:校验用户名+口令。无论用户是否存在都执行一次 bcrypt compare。
// 返回 (用户, true) 仅当用户存在且口令正确;否则 (nil, false)。
func (srv *Server) verifyCredentials(username, password string) (*store.User, bool) {
	u, err := srv.store.GetUserByUsername(username)
	if err != nil || u == nil {
		// 未知用户:仍跑一次等价开销的 compare(结果丢弃),再统一失败 —— 消除时序差(RV-27)。
		_ = bcryptCompare(dummyBcryptHash, []byte(password))
		return nil, false
	}
	if bcryptCompare([]byte(u.PasswordHash), []byte(password)) != nil || u.PrincipalKind != store.PrincipalHuman {
		return nil, false
	}
	return u, true
}
