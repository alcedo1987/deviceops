//go:build integration

package server

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

type w1dNativeRepository interface {
	store.TerminalFileStore
	store.ScopeAuthority
}

func TestTerminalFilePullNativeLoopback(t *testing.T) {
	bin := os.Getenv("DEVICEOPS_W1D_NATIVE_AGENT_BIN")
	if bin == "" {
		t.Skip("set DEVICEOPS_W1D_NATIVE_AGENT_BIN to the locally compiled Linux synthetic C-4 driver")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("native fixture executable requires an absolute path")
	}
	backend := store.NewMockStore()
	db, ok := any(backend).(w1dNativeRepository)
	if !ok {
		t.Fatal("mock must implement the same C-4 lifecycle contract")
	}
	const actor = "synthetic-w1d-admin"
	const deviceID = "synthetic-native-w1d"
	const installerKey = "fixture-only-w1d-key"
	now := time.Now()
	if err := backend.CreateUser(store.User{ID: actor, Username: actor, PasswordHash: "synthetic-no-password", Role: "admin", ScopeMode: store.ScopeGlobal}); err != nil {
		t.Fatal(err)
	}
	if err := backend.CreateInstallerKey(t.Context(), store.EnrollmentInstallerKey{ID: "synthetic-w1d-issuer", SecretPlaintext: installerKey, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	nonce := uuid.NewString()
	registration, err := backend.EnrollDevice(t.Context(), store.EnrollmentRequest{
		DeviceID: deviceID, Hostname: deviceID, Platform: "linux", OSArch: "amd64", InstallerKeyID: "synthetic-w1d-issuer",
		HardwareFingerprintHash: strings.Repeat("a", 64), Nonce: nonce, Timestamp: now, ShortCode: "123431",
		InstallerKeyProof: store.InstallerKeyProof(installerKey, deviceID, nonce, now),
	})
	if err != nil || !registration.Accepted {
		t.Fatalf("synthetic enrollment rejected: %v (%s)", err, registration.Status)
	}
	if err := backend.UpdateDeviceStatus(deviceID, device.StatusOnline); err != nil {
		t.Fatal(err)
	}
	if err := backend.UpdateDeviceCapabilities(deviceID, device.DeviceCapability{ProtoVersion: 1,
		SupportedFeatures: []string{"capability_manifest_v1", "terminal_file_pull"}}); err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	source, spool := filepath.Join(root, "source"), filepath.Join(root, "device-spool")
	for _, dir := range []string{source, spool} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range map[string]string{"a.log": "synthetic RAW data\n", "b.log": "synthetic second file\n"} {
		if err := os.WriteFile(filepath.Join(source, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	item, err := backend.MutateTerminalPolicy(t.Context(), actor, store.TerminalPolicyPull,
		store.TerminalPolicyMutation{Reason: "synthetic loopback", Item: &store.PullPolicyInput{Name: "Native synthetic rule",
			Path: source, Platform: "linux", OrgNodeID: []byte("null"), Extensions: []string{"*.log"}, MaxMB: 1, Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	policy := item.(*store.TerminalFilePullPolicy)
	files, serverStorage := w1dTemporaryStorage(t)
	srv := NewServer(backend, NewConnectionManager(), "")
	srv.EnableUnifiedDashboard()
	carrier, err := srv.EnableTerminalFilePull(files)
	if err != nil {
		t.Fatal(err)
	}
	ca, issuer := w1dNativeCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	// Both dedicated servers have different synthetic server keypairs with loopback IP SANs.
	serverPair := func(serial int64) tls.Certificate { return w1dNativeLeaf(t, ca, issuer, serial, "") }
	rpc, err := carrier.GRPCServer(serverPair(1010), pool)
	if err != nil {
		t.Fatal(err)
	}
	listen := func() net.Listener {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	rpcListener, uploadListener := listen(), listen()
	go func() { _ = rpc.Serve(rpcListener) }()
	t.Cleanup(rpc.Stop)
	var fault atomic.Int32
	var recorded atomic.Bool
	type uploadReplay struct{ path, grant, digest string }
	firstUpload := make(chan uploadReplay, 1)
	upload := NewTerminalFileUploadHandler(files, db)
	uploadServer, err := NewTerminalFileUploadTLSServer(serverPair(1020), pool, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if recorded.CompareAndSwap(false, true) {
			firstUpload <- uploadReplay{r.URL.Path, r.Header.Get("Authorization"), r.Header.Get(TerminalFileUploadSHA256Header)}
		}
		switch fault.Load() {
		case 1:
			r.Header.Set(TerminalFileUploadSHA256Header, strings.Repeat("0", 64))
		case 2:
			r.Body = &w1dInterruptedBody{ReadCloser: r.Body, remain: 3}
		case 3:
			r.ContentLength = terminalFileMaxBytes + 1
			r.Header.Set("Content-Length", fmt.Sprint(r.ContentLength))
		}
		upload.ServeHTTP(w, r)
	}))
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = uploadServer.ServeTLS(uploadListener, "", "") }()
	t.Cleanup(func() { _ = uploadServer.Close() })
	caPath, pathCert, keyPath := filepath.Join(root, "ca.pem"), filepath.Join(root, "device.pem"), filepath.Join(root, "device-key.pem")
	write := func(path string, block *pem.Block) {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	devicePair := w1dNativeLeaf(t, ca, issuer, 1030, deviceID)
	wrongDevicePair := w1dNativeLeaf(t, ca, issuer, 1040, "synthetic-wrong-target")
	keyRaw, err := x509.MarshalPKCS8PrivateKey(devicePair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	write(caPath, &pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
	write(pathCert, &pem.Block{Type: "CERTIFICATE", Bytes: devicePair.Certificate[0]})
	write(keyPath, &pem.Block{Type: "PRIVATE KEY", Bytes: keyRaw})

	clientCtx, stop := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(stop)
	native := exec.CommandContext(clientCtx, bin, deviceID, registration.DeviceToken, rpcListener.Addr().String(), caPath, pathCert, keyPath,
		"https://"+uploadListener.Addr().String(), caPath, pathCert, keyPath, source, spool)
	native.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	var stderr bytes.Buffer
	native.Stderr = &stderr
	stdin, err := native.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := native.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := native.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		if err := native.Wait(); err != nil {
			t.Errorf("native device fixture failed: %v %s", err, stderr.String())
		}
	})
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "ready" {
		t.Fatalf("native client did not authenticate: %v %q", err, line)
	}

	handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), backend))
	cookie := w1dCookie(t, backend, actor)
	withJSON := func(path string, body any) *http.Request {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		r.Header.Set("Idempotency-Key", uuid.NewString())
		r.Header.Set("Content-Type", "application/json")
		w1dSetSequenceOrigin(r)
		r.AddCookie(cookie)
		return r
	}
	send := func(r *http.Request, status int) *httptest.ResponseRecorder {
		t.Helper()
		resp := w1aPGServe(handler, r)
		if resp.Code != status {
			t.Fatalf("%s %s: got %d want %d: %s", r.Method, r.URL.Path, resp.Code, status, resp.Body.String())
		}
		return resp
	}
	decode := func(r *httptest.ResponseRecorder, value any) {
		t.Helper()
		if err := json.Unmarshal(r.Body.Bytes(), value); err != nil {
			t.Fatal(err)
		}
	}
	waitUntil := func(name string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(12 * time.Second); time.Now().Before(deadline); {
			if done() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", name)
	}
	for _, tc := range []struct {
		name  string
		zip   bool
		fault int32
	}{
		{"raw", false, 0}, {"zip", true, 0}, {"digest", false, 1}, {"interruption", false, 2}, {"oversize", false, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fault.Store(tc.fault)
			deviceURL := dashboardDevicesPath + "/" + deviceID
			var listing store.TerminalFileListing
			decode(send(withJSON(deviceURL+"/"+terminalFileListingsResource, map[string]string{"policy_id": policy.ID}), http.StatusAccepted), &listing)
			if !validTerminalFileUUID(listing.ListingID) {
				t.Fatal("missing listing ID")
			}
			waitUntil("ready native directory", func() bool {
				decode(send(w1dManagementRequest(http.MethodGet, deviceURL+"/"+terminalFileListingsResource+"/"+listing.ListingID, cookie), 200), &listing)
				return listing.Status == "ready"
			})
			if len(listing.Entries) != 2 {
				t.Fatalf("native listed %d entries", len(listing.Entries))
			}
			selected := []string{listing.Entries[0].EntryID}
			if tc.zip {
				selected = append(selected, listing.Entries[1].EntryID)
			}
			var job store.TerminalFilePullJob
			decode(send(withJSON(deviceURL+"/"+terminalFilePullsResource, map[string]any{"policy_id": policy.ID, "listing_id": listing.ListingID,
				"entry_ids": selected, "zip": tc.zip, "reason": "synthetic native integration"}), http.StatusAccepted), &job)
			jobURL := terminalFilePullManagementPath + "/" + job.PullID
			var latest store.TerminalFilePullJob
			target := "ready"
			if tc.fault != 0 {
				target = "failed"
			}
			waitUntil("native job "+target, func() bool {
				decode(send(w1dManagementRequest(http.MethodGet, jobURL, cookie), 200), &latest)
				return latest.Stage == target
			})
			if target == "ready" {
				resp := send(w1dManagementRequest(http.MethodGet, jobURL+"/preview", cookie), 200)
				if !strings.Contains(resp.Body.String(), "\"kind\"") {
					t.Fatal("missing preview")
				}
				artifact := send(w1dManagementRequest(http.MethodGet, jobURL+"/download", cookie), 200).Body.Bytes()
				if tc.zip {
					z, err := zip.NewReader(bytes.NewReader(artifact), int64(len(artifact)))
					if err != nil || len(z.File) != 2 {
						t.Fatalf("wrong native ZIP output: %v", err)
					}
				} else {
					if string(artifact) != "synthetic RAW data\n" {
						t.Fatalf("different RAW payload")
					}
					replay := <-firstUpload
					for _, probe := range []struct {
						name   string
						pair   tls.Certificate
						status int
					}{
						{"replay", devicePair, http.StatusConflict},
						{"wrong-device", wrongDevicePair, http.StatusUnauthorized},
					} {
						t.Run(probe.name, func(t *testing.T) {
							transport := &http.Transport{TLSClientConfig: &tls.Config{
								MinVersion: tls.VersionTLS12, RootCAs: pool, Certificates: []tls.Certificate{probe.pair},
							}}
							defer transport.CloseIdleConnections()
							client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
							req, err := http.NewRequestWithContext(t.Context(), http.MethodPut,
								"https://"+uploadListener.Addr().String()+replay.path, bytes.NewReader(artifact))
							if err != nil {
								t.Fatal(err)
							}
							req.Header.Set("Authorization", replay.grant)
							req.Header.Set("Content-Type", "application/octet-stream")
							req.Header.Set(TerminalFileUploadSHA256Header, replay.digest)
							result, err := client.Do(req)
							if err != nil {
								t.Fatal(err)
							}
							_ = result.Body.Close()
							if result.StatusCode != probe.status {
								t.Fatalf("dedicated HTTPS probe: got %d want %d", result.StatusCode, probe.status)
							}
						})
					}
				}
			} else if errResp := w1aPGServe(handler, w1dManagementRequest(http.MethodGet, jobURL+"/download", cookie)); errResp.Code != http.StatusConflict {
				t.Fatalf("failed job exposed its object: %d", errResp.Code)
			}
			send(w1dManagementRequest(http.MethodDelete, jobURL, cookie), http.StatusAccepted)
			if err := terminalFileCleanupOnce(t.Context(), files, db); err != nil {
				t.Fatal(err)
			}
			waitUntil("device spool cleanup", func() bool { entries, err := os.ReadDir(spool); return err == nil && len(entries) == 0 })
			if entries, err := os.ReadDir(serverStorage); err != nil || len(entries) != 0 {
				t.Fatalf("unexpected server leftovers: %d %v", len(entries), err)
			}
		})
	}
	_, _ = io.WriteString(stdin, "stop\n")
}

func w1dNativeCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1001), Subject: pkix.Name{CommonName: "Synthetic W1d test CA"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func w1dNativeLeaf(t *testing.T, issuer *x509.Certificate, signer *ecdsa.PrivateKey, serial int64, id string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Synthetic W1d loopback leaf"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if id == "" {
		cert.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		uri, err := url.Parse(TerminalFileDeviceURIPrefix + id)
		if err != nil {
			t.Fatal(err)
		}
		cert.URIs = []*url.URL{uri}
		cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, &cert, issuer, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, issuer.Raw}, PrivateKey: key}
}

type w1dInterruptedBody struct {
	io.ReadCloser
	remain int
}

func (b *w1dInterruptedBody) Read(p []byte) (int, error) {
	if b.remain == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	n, err := b.ReadCloser.Read(p[:min(len(p), b.remain)])
	b.remain -= n
	return n, err
}
