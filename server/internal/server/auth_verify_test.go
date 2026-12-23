package server

import (
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

// RV-20260605-27:未知用户与"用户存在但口令错"两条路径都必须执行一次 bcrypt compare,
// 否则可由响应时间枚举用户名。用 bcryptCompare seam 计数做结构化验证(不依赖 wall-clock)。
func TestVerifyCredentialsConstantBcrypt(t *testing.T) {
	mock := store.NewMockStore()
	seedTestUser(t, mock, "alice", "pw123", "viewer") // bcrypt(MinCost) 入库
	srv := NewServer(mock, nil, "")

	orig := bcryptCompare
	t.Cleanup(func() { bcryptCompare = orig })
	var calls int
	bcryptCompare = func(hash, pw []byte) error { calls++; return orig(hash, pw) }

	// 1) 正确口令 → 成功 + 恰好 1 次 compare
	calls = 0
	if u, ok := srv.verifyCredentials("alice", "pw123"); !ok || u == nil || u.Username != "alice" {
		t.Fatalf("正确口令应成功, got ok=%v u=%v", ok, u)
	}
	if calls != 1 {
		t.Fatalf("正确口令 compare 次数=%d, want 1", calls)
	}

	// 2) 用户存在但口令错 → 失败 + 1 次 compare
	calls = 0
	if _, ok := srv.verifyCredentials("alice", "wrong"); ok {
		t.Fatal("错口令应失败")
	}
	if calls != 1 {
		t.Fatalf("错口令 compare 次数=%d, want 1", calls)
	}

	// 3) 未知用户 → 失败 + 仍执行 1 次 compare(RV-27 核心:消除时序枚举)
	calls = 0
	if _, ok := srv.verifyCredentials("ghost-user", "whatever"); ok {
		t.Fatal("未知用户应失败")
	}
	if calls != 1 {
		t.Fatalf("未知用户 compare 次数=%d, want 1(未做 dummy compare → 时序枚举)", calls)
	}
}

// dummy hash 必须是合法 bcrypt,否则未知用户路径的 compare 行为会异常(而非等价开销)。
func TestDummyBcryptHashValid(t *testing.T) {
	if err := bcrypt.CompareHashAndPassword(dummyBcryptHash, []byte("deviceops-timing-equalizer")); err != nil {
		t.Fatalf("dummyBcryptHash 不是对应口令的合法 hash: %v", err)
	}
	if _, err := bcrypt.Cost(dummyBcryptHash); err != nil {
		t.Fatalf("dummyBcryptHash 非合法 bcrypt: %v", err)
	}
}
