package guac

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func newEncoder(t *testing.T) *Encoder {
	t.Helper()
	k := make([]byte, 16)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	e, err := NewEncoder(k)
	if err != nil {
		t.Fatalf("NewEncoder: %v", err)
	}
	return e
}

func samplePayload() AuthPayload {
	return AuthPayload{
		Username: "operator-1",
		Expires:  1_900_000_000_000,
		Connections: map[string]Connection{
			"rd-sess": {Protocol: "vnc", Parameters: map[string]string{
				"hostname": "127.0.0.1", "port": "54321",
			}},
		},
	}
}

func TestEncoder_RoundtripAndOpacity(t *testing.T) {
	e := newEncoder(t)
	data, err := e.Encode(samplePayload())
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	// 不透明:base64 解出的密文不得含明文用户或连接名称
	raw, _ := base64.StdEncoding.DecodeString(data)
	if strings.Contains(string(raw), "operator-1") || strings.Contains(string(raw), "rd-sess") {
		t.Fatal("guac data must hide the session payload")
	}
	// 用同密钥可解 + HMAC 校验通过 + 参数完整
	jsonBytes, err := e.decodeForTest(data)
	if err != nil {
		t.Fatalf("decodeForTest: %v", err)
	}
	var got AuthPayload
	if err := json.Unmarshal(jsonBytes, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	conn := got.Connections["rd-sess"]
	if conn.Protocol != "vnc" || len(conn.Parameters) != 2 || conn.Parameters["port"] != "54321" {
		t.Fatalf("解出连接参数不符: %+v", conn)
	}
}

func TestEncoder_WrongKeyHMACFails(t *testing.T) {
	e1 := newEncoder(t)
	e2 := newEncoder(t)
	data, _ := e1.Encode(samplePayload())
	if _, err := e2.decodeForTest(data); err == nil {
		t.Fatal("异密钥应 HMAC/解密失败")
	}
}

func TestClientID(t *testing.T) {
	// base64( name \0 c \0 json )
	want := base64.StdEncoding.EncodeToString([]byte("rd-sess\x00c\x00json"))
	if got := ClientID("rd-sess"); got != want {
		t.Fatalf("ClientID = %q, want %q", got, want)
	}
	url := ClientURL("http://guac:8080/guacamole/", "rd-sess", "AUTH-TOK")
	if !strings.Contains(url, "/#/client/") || !strings.Contains(url, "token=AUTH-TOK") {
		t.Fatalf("ClientURL 形态异常: %s", url)
	}
}

func TestNewEncoder_BadKeyLen(t *testing.T) {
	if _, err := NewEncoder(make([]byte, 32)); err == nil {
		t.Fatal("32 字节密钥应被拒（需 16）")
	}
}
