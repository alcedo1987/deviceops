package secretcipher

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func newKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestCipher_Roundtrip(t *testing.T) {
	c, err := NewCipher(newKey(t))
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	plain := "s3cret-rdp-pw!"
	blob, err := c.SealString(plain)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	// 密文不得含明文
	if strings.Contains(string(blob), plain) {
		t.Fatal("密文不应包含明文口令")
	}
	got, err := c.OpenString(blob)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if got != plain {
		t.Fatalf("解密 = %q, want %q", got, plain)
	}
	// 两次 Seal 因随机 nonce 应不同（防止确定性密文）
	blob2, _ := c.SealString(plain)
	if string(blob) == string(blob2) {
		t.Fatal("相同明文两次加密不应得到相同密文（nonce 复用？）")
	}
}

func TestCipher_WrongKeyFails(t *testing.T) {
	c1, _ := NewCipher(newKey(t))
	c2, _ := NewCipher(newKey(t))
	blob, _ := c1.SealString("pw")
	if _, err := c2.Open(blob); err == nil {
		t.Fatal("异密钥解密应失败")
	}
}

func TestNewCipher_BadKeyLen(t *testing.T) {
	if _, err := NewCipher(make([]byte, 16)); err == nil {
		t.Fatal("16 字节密钥应被拒（需 32）")
	}
}

func TestLoadFromEnv(t *testing.T) {
	if _, err := LoadFromEnv("RD_TEST_MISSING_KEY"); err != ErrNotConfigured {
		t.Fatalf("缺 env 应 ErrNotConfigured, got %v", err)
	}
	key := newKey(t)
	// hex
	t.Setenv("RD_TEST_KEY", hex.EncodeToString(key))
	if _, err := LoadFromEnv("RD_TEST_KEY"); err != nil {
		t.Fatalf("hex 密钥应成功: %v", err)
	}
	// base64
	t.Setenv("RD_TEST_KEY", base64.StdEncoding.EncodeToString(key))
	if _, err := LoadFromEnv("RD_TEST_KEY"); err != nil {
		t.Fatalf("base64 密钥应成功: %v", err)
	}
	// 非法
	t.Setenv("RD_TEST_KEY", "too-short")
	if _, err := LoadFromEnv("RD_TEST_KEY"); err == nil {
		t.Fatal("非法密钥应报错")
	}
}
