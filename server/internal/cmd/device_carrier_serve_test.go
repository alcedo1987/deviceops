package cmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/server"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

func TestDeviceCarrierLegacyAliases(t *testing.T) {
	old := terminalFilePullServeConfig{addr: "127.0.0.1:1234", cert: "cert", key: "key", ca: "ca"}
	all := deviceCarrierServeConfig{addr: old.addr, cert: old.cert, key: old.key, ca: old.ca}
	for _, cfg := range []deviceCarrierServeConfig{{}, all} {
		resolved, err := cfg.resolve(old)
		if resolved != all || err != nil {
			t.Fatalf("legacy aliases did not resolve: %v", err)
		}
	}
	for _, cfg := range []deviceCarrierServeConfig{{addr: "127.0.0.1:4321"}, {cert: "other"}, {key: "other"}, {ca: "other"}} {
		if _, err := cfg.resolve(old); err == nil {
			t.Fatalf("conflicting shared and C-4 flags accepted: %v", cfg)
		}
	}
}

const deviceCarrierCmdFixtureID = "wave2b-loopback-c4-c2"

func deviceCarrierTestPKI(t *testing.T, cert string) (string, *tls.Config) {
	t.Helper()
	rootPublic, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	authority := &x509.Certificate{SerialNumber: big.NewInt(151), Subject: pkix.Name{CommonName: "Loopback Device CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	authorityDER, err := x509.CreateCertificate(rand.Reader, authority, authority, rootPublic, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	devPublic, devKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(server.TerminalFileDeviceURIPrefix + deviceCarrierCmdFixtureID)
	if err != nil {
		t.Fatal(err)
	}
	device := &x509.Certificate{SerialNumber: big.NewInt(152), NotBefore: authority.NotBefore, NotAfter: authority.NotAfter,
		URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	deviceDER, err := x509.CreateCertificate(rand.Reader, device, authority, devPublic, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	authorityPath := filepath.Join(t.TempDir(), "client-ca.pem")
	if err := os.WriteFile(authorityPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authorityDER}), 0600); err != nil {
		t.Fatal(err)
	}
	serverPEM, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(serverPEM) {
		t.Fatal("failed to trust test server")
	}
	return authorityPath, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "127.0.0.1", RootCAs: roots,
		Certificates: []tls.Certificate{{Certificate: [][]byte{deviceDER, authorityDER}, PrivateKey: devKey}}}
}

func TestDeviceCarrierServeFeatureMatrix(t *testing.T) {
	cert, key := writeTestKeyPair(t)
	uploadCert, uploadKey := writeTestKeyPair(t)
	ca, clientTLS := deviceCarrierTestPKI(t, cert)
	for _, tc := range []struct {
		name         string
		c4, c2       bool
		breakUpload  bool
		loseUpload   bool
		unusedUpload bool
	}{
		{name: "neither"},
		{name: "terminal-file-only-legacy-flags", c4: true},
		{name: "terminal-config-only-no-upload-settings", c2: true},
		{name: "terminal-config-only-ignores-unrelated-settings", c2: true, unusedUpload: true},
		{name: "both", c4: true, c2: true},
		{name: "both-invalid-upload-settings", c4: true, c2: true, breakUpload: true},
		{name: "both-lost-upload-listener", c4: true, c2: true, loseUpload: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := deviceCarrierServeConfig{terminalConfig: tc.c2, addr: "127.0.0.1:0", cert: cert, key: key, ca: ca}
			c4 := terminalFilePullServeConfig{}
			if tc.c4 {
				c4 = terminalFilePullServeConfig{isolated: true, uploadAddr: "127.0.0.1:0", uploadCert: uploadCert, uploadKey: uploadKey}
			}
			if tc.breakUpload || tc.unusedUpload {
				c4.uploadAddr, c4.uploadCert, c4.uploadKey = "invalid", "not-a-certificate", "not-a-key"
			}
			if tc.c4 && !tc.c2 {
				c4.addr, c4.cert, c4.key, c4.ca = cfg.addr, cfg.cert, cfg.key, cfg.ca
				cfg = deviceCarrierServeConfig{}
			}
			cfg, err := cfg.resolve(c4)
			if err != nil {
				t.Fatal(err)
			}
			if tc.c4 && !tc.breakUpload {
				dir, err := filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(dir, 0700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("TERMINAL_FILE_PULL_STORAGE_DIR", dir)
			} else if tc.unusedUpload {
				t.Setenv("TERMINAL_FILE_PULL_STORAGE_DIR", "invalid/c4-storage")
			} else {
				t.Setenv("TERMINAL_FILE_PULL_STORAGE_DIR", "")
			}
			// Neither synthetic RPC gets as far as enrollment queries. Keeping
			// the PG adapter type verifies C-4's real startup authority check.
			st := store.NewPGStore(nil)
			srv := server.NewServer(st, server.NewConnectionManager(), "")
			srv.EnableUnifiedDashboard()
			legacy, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			r, err := cfg.open(srv, st, c4, "", legacy)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.c4 && !tc.c2 {
				if r != nil {
					t.Fatal("shared listener opened with both features disabled")
				}
				return
			}
			t.Cleanup(func() {
				stop, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				r.stop(stop)
			})
			c4Healthy := tc.c4 && !tc.breakUpload
			if (r.terminalFile != nil) != c4Healthy || (r.terminalConfig != nil) != tc.c2 {
				t.Fatalf("runtime C-4=%t C-2=%t", r.terminalFile != nil, r.terminalConfig != nil)
			}
			if r.terminalFile != nil {
				r.terminalFile.backend = nil // The separately tested cleanup worker needs no DB in this transport fixture.
			}
			r.start(t.Context())
			connection, err := grpc.NewClient(r.listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(clientTLS)))
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			report := &v1.CommandResult{DeviceId: deviceCarrierCmdFixtureID}
			check := func(c4Healthy, c2Healthy bool) {
				t.Helper()
				_, fileErr := v1.NewDeviceServiceClient(connection).ReportCommandResult(ctx, report)
				_, configErr := v1.NewTerminalConfigServiceClient(connection).ReportConfigResult(ctx, report)
				fileCode, configCode := codes.Unimplemented, codes.Unimplemented
				if c4Healthy {
					fileCode = codes.Unauthenticated
				}
				if c2Healthy {
					configCode = codes.Unauthenticated
				}
				if status.Code(fileErr) != fileCode || status.Code(configErr) != configCode {
					t.Fatalf("selected methods: C-4 %v (want %v), C-2 %v (want %v)", fileErr, fileCode, configErr, configCode)
				}
			}
			check(c4Healthy, tc.c2)
			switch {
			case tc.loseUpload:
				_ = r.terminalFile.listener.Close()
				for r.router.HasServices() {
					_, err := v1.NewDeviceServiceClient(connection).ReportCommandResult(ctx, report)
					if status.Code(err) == codes.Unimplemented || ctx.Err() != nil {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				check(false, true)
			case c4Healthy && tc.c2:
				r.stopTerminalConfig()
				check(true, false)
			}
		})
	}
}
