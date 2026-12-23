package cmd

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
)

func TestSetupGRPCListenerTLSConfig(t *testing.T) {
	cert, key := writeTestKeyPair(t)
	otherCert, otherKey := writeTestKeyPair(t)
	valid := setupServeConfig{grpcPort: 9443, certFile: cert, keyFile: key, authority: "127.0.0.1", caFile: cert}
	config, ca, err := valid.prepareTLS(9090, 8443)
	if err != nil || config == nil || config.MinVersion != tls.VersionTLS12 || ca == "" {
		t.Fatalf("isolated TLS should load a matched keypair and CA: %v", err)
	}
	if cfg, ca, err := (setupServeConfig{}).prepareTLS(9090); err != nil || cfg != nil || ca != "" {
		t.Fatalf("ordinary plaintext-only deployment rejected: %v", err)
	}
	publicKey := filepath.Join(t.TempDir(), "insecure.key")
	keyBytes, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicKey, keyBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*setupServeConfig)
	}{
		{"enabled without TLS", func(c *setupServeConfig) { *c = setupServeConfig{on: true} }},
		{"port conflict", func(c *setupServeConfig) { c.grpcPort = 9090 }},
		{"invalid port", func(c *setupServeConfig) { c.grpcPort = 65536 }},
		{"missing certificate", func(c *setupServeConfig) { c.certFile = "" }},
		{"wrong private key", func(c *setupServeConfig) { c.keyFile = otherKey }},
		{"unrestricted private key", func(c *setupServeConfig) { c.keyFile = publicKey }},
		{"wrong authority", func(c *setupServeConfig) { c.authority = "wrong.invalid" }},
		{"wrong trust root", func(c *setupServeConfig) { c.caFile = otherCert }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := valid
			tc.change(&config)
			if cfg, ca, err := config.prepareTLS(9090, 8443); err == nil || cfg != nil || ca != "" {
				t.Fatal("invalid setup transport configuration was accepted")
			}
		})
	}
}
