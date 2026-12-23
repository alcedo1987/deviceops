package cmd

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTestKeyPair(t *testing.T) (string, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "deviceops-test"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestPrepareHTTPSConfigDisabled(t *testing.T) {
	cfg, err := prepareHTTPSConfig(8080, 0, "", "", "")
	if err != nil || cfg != nil {
		t.Fatalf("disabled cfg=%v err=%v", cfg, err)
	}
}

func TestPrepareHTTPSConfigRejectsInvalidCombinations(t *testing.T) {
	cases := []struct {
		name    string
		port    int
		baseURL string
		cert    string
		key     string
		want    string
	}{
		{"cert-without-port", 0, "https://127.0.0.1:8443", "server.crt", "server.key", "--https-port"},
		{"same-port", 8080, "https://127.0.0.1:8080", "server.crt", "server.key", "不能与 --http-port 相同"},
		{"missing-key", 8443, "https://127.0.0.1:8443", "server.crt", "", "必须成对提供"},
		{"missing-base-url", 8443, "", "server.crt", "server.key", "必须显式设置 --base-url"},
		{"http-base-url", 8443, "http://127.0.0.1:8443", "server.crt", "server.key", "必须是有效的 https URL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := prepareHTTPSConfig(8080, tc.port, tc.baseURL, tc.cert, tc.key)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%v, want contains %q", err, tc.want)
			}
		})
	}
}

func TestPrepareHTTPSConfigLoadsValidKeyPair(t *testing.T) {
	certPath, keyPath := writeTestKeyPair(t)
	cfg, err := prepareHTTPSConfig(8080, 8443, "https://127.0.0.1:8443", certPath, keyPath)
	if err != nil {
		t.Fatalf("prepareHTTPSConfig: %v", err)
	}
	if cfg.addr != ":8443" || cfg.tlsConfig.MinVersion != 0x0303 || len(cfg.tlsConfig.Certificates) != 1 {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
}

func TestPrepareHTTPSConfigRejectsBrokenCertificate(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareHTTPSConfig(8080, 8443, "https://127.0.0.1:8443", certPath, keyPath); err == nil {
		t.Fatal("broken certificate should fail")
	}
}
