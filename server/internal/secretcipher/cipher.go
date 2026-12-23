// Package secretcipher encrypts credentials with AES-256-GCM.
package secretcipher

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// ErrNotConfigured：未配置密钥(env 缺失)→ 调用方应拒绝继续处理凭据。
var ErrNotConfigured = errors.New("secretcipher: 未配置加密密钥")

// Cipher：AES-256-GCM 凭证密封器。密文格式 = nonce(12B) || ciphertext+tag。
type Cipher struct {
	aead cipher.AEAD
}

// NewCipher：用 32 字节密钥建 AES-256-GCM cipher。
func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("secretcipher: 密钥须 32 字节(AES-256),实际 %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: aead}, nil
}

// LoadFromEnv：从 env 读密钥(base64 或 hex 编码的 32 字节)。env 为空 → (nil, ErrNotConfigured)。
func LoadFromEnv(envName string) (*Cipher, error) {
	raw := strings.TrimSpace(os.Getenv(envName))
	if raw == "" {
		return nil, ErrNotConfigured
	}
	key, err := decodeKey(raw)
	if err != nil {
		return nil, err
	}
	return NewCipher(key)
}

// decodeKey：接受 base64(std/url) 或 hex 编码的 32 字节密钥。
func decodeKey(s string) ([]byte, error) {
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, errors.New("secretcipher: 密钥须为 32 字节的 hex 或 base64 编码")
}

// Seal：加密明文 → nonce||密文。
func (c *Cipher) Seal(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return c.aead.Seal(nonce, nonce, plaintext, nil), nil
}

// Open：解密 nonce||密文 → 明文。
func (c *Cipher) Open(blob []byte) ([]byte, error) {
	ns := c.aead.NonceSize()
	if len(blob) < ns {
		return nil, errors.New("secretcipher: 密文过短")
	}
	return c.aead.Open(nil, blob[:ns], blob[ns:], nil)
}

// SealString/OpenString：字符串便捷封装。
func (c *Cipher) SealString(s string) ([]byte, error) { return c.Seal([]byte(s)) }
func (c *Cipher) OpenString(blob []byte) (string, error) {
	b, err := c.Open(blob)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
