package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type failingRandReader struct{}

func (failingRandReader) Read([]byte) (int, error) { return 0, errors.New("rand source unavailable") }

// RV-20260605-29:随机源失败时必须返回 error,不能继续用未充分随机的口令。
func TestGenerateBootstrapPasswordRandError(t *testing.T) {
	if _, err := generateBootstrapPasswordFrom(failingRandReader{}); err == nil {
		t.Fatal("随机源失败时 generateBootstrapPasswordFrom 应返回 error")
	}
}

func TestGenerateBootstrapPasswordOK(t *testing.T) {
	pw, err := generateBootstrapPassword()
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if len(pw) != 24 { // 12 bytes → 24 hex
		t.Fatalf("pw 长度 = %d, want 24", len(pw))
	}
}

// RV-20260605-29:随机口令写 0600 文件(不入日志)。
func TestWriteInitialAdminPassword0600(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)

	p, err := writeInitialAdminPassword("s3cret-pw")
	if err != nil {
		t.Fatalf("write err = %v", err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatalf("stat err = %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("文件权限 = %v, want 0600", fi.Mode().Perm())
	}
	b, _ := os.ReadFile(p)
	if string(b) != "s3cret-pw\n" {
		t.Fatalf("内容 = %q", string(b))
	}
	if filepath.Dir(p) != filepath.Join(tmp, ".deviceops") {
		t.Fatalf("目录 = %s, want %s/.deviceops", filepath.Dir(p), tmp)
	}
}

// RV-20260605-33:交付成功时日志行只含路径、不含明文口令。
func TestDeliverInitialAdminPasswordSuccessNoPlaintext(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	const pw = "topsecret-xyz-9"

	line, err := deliverInitialAdminPassword(pw)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(line, pw) {
		t.Fatalf("日志行含明文口令: %q", line)
	}
	if !strings.Contains(line, filepath.Join(tmp, ".deviceops")) {
		t.Fatalf("日志行应含文件路径: %q", line)
	}
}

// RV-20260605-33:交付失败时必须返回 error,且不把明文口令放进返回值(原 fallback 会 log 明文)。
func TestDeliverInitialAdminPasswordFailureNoPlaintext(t *testing.T) {
	// HOME 指向一个文件 → MkdirAll(HOME/.deviceops) 失败 → 交付失败
	f := filepath.Join(t.TempDir(), "home-is-a-file")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatalf("setup: %v", err)
	}
	t.Setenv("HOME", f)
	const pw = "topsecret-xyz-9"

	line, err := deliverInitialAdminPassword(pw)
	if err == nil {
		t.Fatal("交付失败应返回 error(中止 seed)")
	}
	if line != "" {
		t.Fatalf("失败时不应返回日志行: %q", line)
	}
	if strings.Contains(err.Error(), pw) {
		t.Fatalf("error 含明文口令: %v", err)
	}
}
