// Package guac signs and encrypts Guacamole JSON authentication payloads.
package guac

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Connection：一条 Guacamole 连接定义。
type Connection struct {
	Protocol   string            `json:"protocol"`
	Parameters map[string]string `json:"parameters"`
}

// AuthPayload：guacamole-auth-json 的 JSON 主体。
type AuthPayload struct {
	Username    string                `json:"username"`
	Expires     int64                 `json:"expires"` // epoch 毫秒;过期后该 data 失效
	Connections map[string]Connection `json:"connections"`
}

// Encoder：用 guacamole-auth-json 共享密钥(128-bit)编码连接。
type Encoder struct {
	key []byte // 16 字节
}

// NewEncoder：16 字节密钥。
func NewEncoder(key []byte) (*Encoder, error) {
	if len(key) != 16 {
		return nil, fmt.Errorf("guac: JSON-auth 密钥须 16 字节(128-bit),实际 %d", len(key))
	}
	return &Encoder{key: key}, nil
}

// LoadEncoderFromEnv：从 env 读 16 字节密钥(hex/base64)。空 → (nil, nil) 视为未配置。
func LoadEncoderFromEnv(envName string) (*Encoder, error) {
	raw := strings.TrimSpace(os.Getenv(envName))
	if raw == "" {
		return nil, nil
	}
	key, err := decode16(raw)
	if err != nil {
		return nil, err
	}
	return NewEncoder(key)
}

func decode16(s string) ([]byte, error) {
	if b, err := hex.DecodeString(s); err == nil && len(b) == 16 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 16 {
		return b, nil
	}
	return nil, errors.New("guac: 密钥须为 16 字节的 hex 或 base64")
}

// Encode：把 payload 编成 guacamole-auth-json 的 base64 data 串。
func (e *Encoder) Encode(payload AuthPayload) (string, error) {
	jsonBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, e.key)
	mac.Write(jsonBytes)
	signed := append(mac.Sum(nil), jsonBytes...)

	block, err := aes.NewCipher(e.key)
	if err != nil {
		return "", err
	}
	padded := pkcs7Pad(signed, block.BlockSize())
	iv := make([]byte, block.BlockSize()) // guacamole-auth-json 用全零 IV
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return base64.StdEncoding.EncodeToString(out), nil
}

// decodeForTest：解开 Encode 的逆过程(校验 HMAC,返回 JSON 主体)。供测试断言密文结构正确。
func (e *Encoder) decodeForTest(data string) ([]byte, error) {
	ct, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return nil, err
	}
	if len(ct) == 0 || len(ct)%block.BlockSize() != 0 {
		return nil, errors.New("guac: 密文长度非法")
	}
	iv := make([]byte, block.BlockSize())
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ct)
	pt, err = pkcs7Unpad(pt, block.BlockSize())
	if err != nil {
		return nil, err
	}
	if len(pt) < sha256.Size {
		return nil, errors.New("guac: 解出内容过短")
	}
	sig, jsonBytes := pt[:sha256.Size], pt[sha256.Size:]
	mac := hmac.New(sha256.New, e.key)
	mac.Write(jsonBytes)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return nil, errors.New("guac: HMAC 校验失败")
	}
	return jsonBytes, nil
}

// ClientID：Guacamole 客户端标识 = base64( connName \0 'c' \0 'json' )。
func ClientID(connName string) string {
	id := connName + "\x00" + "c" + "\x00" + "json"
	return base64.StdEncoding.EncodeToString([]byte(id))
}

// ClientURL：浏览器内 Guacamole 客户端 URL（authToken 为不透明会话 token）。
func ClientURL(baseURL, connName, authToken string) string {
	return strings.TrimRight(baseURL, "/") + "/#/client/" + ClientID(connName) + "?token=" + authToken
}

func pkcs7Pad(b []byte, blockSize int) []byte {
	n := blockSize - len(b)%blockSize
	pad := make([]byte, n)
	for i := range pad {
		pad[i] = byte(n)
	}
	return append(b, pad...)
}

func pkcs7Unpad(b []byte, blockSize int) ([]byte, error) {
	if len(b) == 0 || len(b)%blockSize != 0 {
		return nil, errors.New("guac: 填充非法")
	}
	n := int(b[len(b)-1])
	if n == 0 || n > blockSize || n > len(b) {
		return nil, errors.New("guac: 填充值非法")
	}
	return b[:len(b)-n], nil
}
