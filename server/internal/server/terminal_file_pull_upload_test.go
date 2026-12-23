package server

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

const c4UploadTestDevice = "synthetic-upload-device"

var c4UploadFixtureGrant = strings.Repeat("A", 43)

type c4UploadTestBackend struct {
	scope     sync.RWMutex
	req       store.TerminalFileUploadRequest
	claim     store.TerminalFileUploadClaim
	calls     int
	used      bool
	finalized bool
	failure   string
	identity  string
	finalErr  error
}

func (b *c4UploadTestBackend) WithScopeAuthority(_ context.Context, write bool, run func()) error {
	if write {
		b.scope.Lock()
		defer b.scope.Unlock()
	} else {
		b.scope.RLock()
		defer b.scope.RUnlock()
	}
	run()
	return nil
}

func (b *c4UploadTestBackend) ClaimTerminalFileUpload(_ context.Context, request store.TerminalFileUploadRequest) (store.TerminalFileUploadClaim, error) {
	b.calls++
	switch {
	case request.DeviceID != b.req.DeviceID || request.PullID != b.req.PullID || request.GrantDigest != b.req.GrantDigest:
		return store.TerminalFileUploadClaim{}, store.ErrInvalidUploadGrant
	case b.used:
		return store.TerminalFileUploadClaim{}, store.ErrUploadGrantUsed
	case request.SizeBytes > b.claim.Job.MaxBytes:
		return store.TerminalFileUploadClaim{}, store.ErrTerminalFileSizeLimit
	case request.SizeBytes != b.req.SizeBytes:
		return store.TerminalFileUploadClaim{}, store.ErrTerminalFileSizeMismatch
	case request.SHA256 != b.req.SHA256:
		return store.TerminalFileUploadClaim{}, store.ErrTerminalFileDigestMismatch
	}
	b.used = true
	return b.claim, nil
}

func (b *c4UploadTestBackend) FinalizeTerminalFileUpload(_ context.Context, claim store.TerminalFileUploadClaim, identity string) (store.TerminalFilePullJob, error) {
	if b.finalErr != nil {
		return store.TerminalFilePullJob{}, b.finalErr
	}
	if claim.AttemptID != b.claim.AttemptID || identity == "" || !b.used {
		return store.TerminalFilePullJob{}, store.ErrTerminalFileInvalidState
	}
	b.finalized, b.identity = true, identity
	return claim.Job, nil
}

func (b *c4UploadTestBackend) FailTerminalFileUpload(_ context.Context, claim store.TerminalFileUploadClaim, reason string) error {
	if claim.AttemptID != b.claim.AttemptID || !b.used {
		return store.ErrTerminalFileInvalidState
	}
	b.failure = reason
	return nil
}

func c4UploadBackend(contents []byte, encoding string, manifest ...store.TerminalFileEntry) *c4UploadTestBackend {
	size := int64(len(contents))
	sum := sha256.Sum256(contents)
	if manifest == nil {
		manifest = []store.TerminalFileEntry{{Name: "fixture.log", SizeBytes: size}}
	}
	pullID := uuid.NewString()
	return &c4UploadTestBackend{
		req: store.TerminalFileUploadRequest{PullID: pullID, DeviceID: c4UploadTestDevice,
			GrantDigest: sha256.Sum256([]byte(c4UploadFixtureGrant)), SizeBytes: size, SHA256: sum},
		claim: store.TerminalFileUploadClaim{AttemptID: uuid.NewString(), ObjectKey: uuid.NewString(),
			Deadline: time.Now().Add(15 * time.Second), Job: store.TerminalFilePullJob{
				PullID: pullID, Encoding: encoding, ExpectedSizeBytes: &size, ExpectedSHA256: sum[:],
				MaxBytes: max(size, 1), Manifest: manifest,
			}},
	}
}

func c4UploadRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "deviceops-c4-storage-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("cleanup isolated storage fixture: %v", err)
		}
	})
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}

func c4UploadStorage(t *testing.T) (*TerminalFilePullStorage, string) {
	t.Helper()
	root := c4UploadRoot(t)
	private := filepath.Join(root, "private")
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	storage, err := NewTerminalFilePullStorage(private, filepath.Join(root, "legacy"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = storage.Close() })
	return storage, private
}

func c4UploadRequest(t *testing.T, backend *c4UploadTestBackend, body io.Reader) *http.Request {
	t.Helper()
	path, err := TerminalFileUploadPath(backend.req.PullID)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPut, "https://fixture.deviceops.test"+path, body)
	r.ContentLength = backend.req.SizeBytes
	r.Header.Set("Content-Length", strconv.FormatInt(r.ContentLength, 10))
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("Authorization", "Bearer "+c4UploadFixtureGrant)
	r.Header.Set(TerminalFileUploadSHA256Header, fmt.Sprintf("%x", backend.req.SHA256))
	c4UploadSetIdentity(t, r, backend.req.DeviceID)
	return r
}

func c4UploadSetIdentity(t *testing.T, r *http.Request, device string) {
	t.Helper()
	uri, err := url.Parse(TerminalFileDeviceURIPrefix + device)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), URIs: []*url.URL{uri}}
	r.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{cert},
		VerifiedChains: [][]*x509.Certificate{{cert}}}
}

type c4UploadBody struct {
	r       io.Reader
	before  func()
	read    int
	touched bool
}

func (b *c4UploadBody) Read(p []byte) (int, error) {
	if b.before != nil && !b.touched {
		b.before()
	}
	b.touched = true
	n, err := b.r.Read(p)
	b.read += n
	return n, err
}

func c4UploadResponse(t *testing.T, h http.Handler, req *http.Request, code int, expected string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != code || !strings.Contains(w.Body.String(), expected) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status=%d, want %d and %s; body=%s", w.Code, code, expected, w.Body.String())
	}
	return w
}

func TestTerminalFileUploadStrictEnvelope(t *testing.T) {
	for _, tc := range []struct {
		name     string
		edit     func(*testing.T, *http.Request)
		status   int
		code     string
		claimRan bool
	}{
		{"no-mtls", func(_ *testing.T, r *http.Request) { r.TLS = nil }, 401, "INVALID_UPLOAD_GRANT", false},
		{"unverified-chain", func(_ *testing.T, r *http.Request) { r.TLS.VerifiedChains = nil }, 401, "INVALID_UPLOAD_GRANT", false},
		{"wrong-device", func(t *testing.T, r *http.Request) { c4UploadSetIdentity(t, r, "another-device") }, 401, "INVALID_UPLOAD_GRANT", true},
		{"short-credential", func(_ *testing.T, r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("A", 32)) }, 401, "INVALID_UPLOAD_GRANT", false},
		{"wrong-credential", func(_ *testing.T, r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("B", 43)) }, 401, "INVALID_UPLOAD_GRANT", true},
		{"duplicated-credential", func(_ *testing.T, r *http.Request) { r.Header.Add("Authorization", "Bearer "+c4UploadFixtureGrant) }, 401, "INVALID_UPLOAD_GRANT", false},
		{"query-credential", func(_ *testing.T, r *http.Request) { r.URL.RawQuery = "grant=avoided" }, 404, "not found", false},
		{"nil-id", func(_ *testing.T, r *http.Request) {
			r.URL.Path = TerminalFileUploadPathPrefix + uuid.Nil.String() + "/upload"
		}, 404, "not found", false},
		{"redirect-free-other-method", func(_ *testing.T, r *http.Request) { r.Method = http.MethodGet }, 405, "METHOD_NOT_ALLOWED", false},
		{"missing-size", func(_ *testing.T, r *http.Request) { r.Header.Del("Content-Length") }, 411, "UPLOAD_LENGTH_REQUIRED", false},
		{"duplicate-size", func(_ *testing.T, r *http.Request) { r.Header.Add("Content-Length", "3") }, 411, "UPLOAD_LENGTH_REQUIRED", false},
		{"chunked", func(_ *testing.T, r *http.Request) { r.TransferEncoding = []string{"chunked"} }, 411, "UPLOAD_LENGTH_REQUIRED", false},
		{"encoding", func(_ *testing.T, r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, 415, "INVALID_UPLOAD_MEDIA_TYPE", false},
		{"global-size-limit", func(_ *testing.T, r *http.Request) {
			r.ContentLength = terminalFileMaxBytes + 1
			r.Header.Set("Content-Length", strconv.FormatInt(r.ContentLength, 10))
		}, 413, "SIZE_LIMIT_EXCEEDED", true},
		{"claim-size-limit", func(_ *testing.T, r *http.Request) {
			r.ContentLength++
			r.Header.Set("Content-Length", strconv.FormatInt(r.ContentLength, 10))
		}, 413, "SIZE_LIMIT_EXCEEDED", true},
		{"header-digest-mismatch", func(_ *testing.T, r *http.Request) {
			r.Header.Set(TerminalFileUploadSHA256Header, strings.Repeat("0", 64))
		}, 422, "DIGEST_MISMATCH", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storage, private := c4UploadStorage(t)
			backend := c4UploadBackend([]byte("abc"), "raw")
			body := &c4UploadBody{r: strings.NewReader("abc")}
			req := c4UploadRequest(t, backend, body)
			tc.edit(t, req)
			c4UploadResponse(t, NewTerminalFileUploadHandler(storage, backend), req, tc.status, tc.code)
			if body.touched || backend.used || (backend.calls != 0) != tc.claimRan {
				t.Fatal("invalid upload consumed unauthorized input or a grant")
			}
			if files, err := os.ReadDir(private); err != nil || len(files) != 0 {
				t.Fatalf("invalid upload created storage entries: %v", err)
			}
		})
	}
}

func TestTerminalFileUploadBoundedFinalizeAndReplay(t *testing.T) {
	for _, contents := range []string{"abc", ""} {
		t.Run(fmt.Sprintf("length-%d", len(contents)), func(t *testing.T) {
			storage, private := c4UploadStorage(t)
			backend := c4UploadBackend([]byte(contents), "raw")
			h := NewTerminalFileUploadHandler(storage, backend)
			body := &c4UploadBody{r: strings.NewReader(contents), before: func() {
				if !backend.scope.TryLock() {
					t.Fatal("upload streamed bytes while a Scope lease was held")
				}
				backend.scope.Unlock()
			}}
			req := c4UploadRequest(t, backend, body)
			w := c4UploadResponse(t, h, req, 201, `"stage":"ready"`)
			if !backend.finalized || backend.failure != "" || strings.Contains(w.Body.String(), backend.claim.ObjectKey) ||
				strings.Contains(w.Body.String(), c4UploadFixtureGrant) {
				t.Fatal("upload response or transition disclosed internal data")
			}
			f, err := storage.Open(backend.claim.ObjectKey, int64(len(contents)), backend.identity)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(f)
			f.Close()
			if err != nil || string(got) != contents {
				t.Fatalf("wanted frozen object bytes, got %q, %v", got, err)
			}
			if entries, err := os.ReadDir(private); err != nil || len(entries) != 1 {
				t.Fatalf("only a frozen blob can remain: %v", err)
			}
			replayBody := &c4UploadBody{r: strings.NewReader(contents)}
			c4UploadResponse(t, h, c4UploadRequest(t, backend, replayBody), 409, "UPLOAD_GRANT_USED")
			if replayBody.touched {
				t.Fatal("replayed grant consumed bytes")
			}
		})
	}

	for _, tc := range []struct {
		name, body, code, failure string
		status, wantRead          int
	}{
		{"wrong-digest", "def", "DIGEST_MISMATCH", "DIGEST_MISMATCH", 422, 3},
		{"too-short", "a", "SIZE_MISMATCH", "SIZE_MISMATCH", 422, 1},
		{"too-long", "abcdefghijklmnopqrstuvwxyz", "SIZE_LIMIT_EXCEEDED", "SIZE_LIMIT_EXCEEDED", 413, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storage, private := c4UploadStorage(t)
			backend := c4UploadBackend([]byte("abc"), "raw")
			h := NewTerminalFileUploadHandler(storage, backend)
			body := &c4UploadBody{r: strings.NewReader(tc.body)}
			c4UploadResponse(t, h, c4UploadRequest(t, backend, body), tc.status, tc.code)
			if body.read != tc.wantRead || backend.finalized || backend.failure != tc.failure {
				t.Fatal("did not consume only the bounded bytes or record the expected failure")
			}
			if entries, err := os.ReadDir(private); err != nil || len(entries) != 0 {
				t.Fatalf("failed stream left a part/object: %v", err)
			}
			c4UploadResponse(t, h, c4UploadRequest(t, backend, strings.NewReader("abc")), 409, "UPLOAD_GRANT_USED")
		})
	}
}

func TestTerminalFileUploadWireContentLengthAndAmbiguousFinalize(t *testing.T) {
	storage, private := c4UploadStorage(t)
	backend := c4UploadBackend([]byte("abc"), "raw")
	path, err := TerminalFileUploadPath(backend.req.PullID)
	if err != nil {
		t.Fatal(err)
	}
	raw := fmt.Sprintf("PUT %s HTTP/1.1\r\nHost: fixture.test\r\nContent-Length: 3\r\nContent-Type: application/octet-stream\r\nAuthorization: Bearer %s\r\nX-Content-SHA256: %x\r\n\r\nabc",
		path, c4UploadFixtureGrant, backend.req.SHA256)
	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	c4UploadSetIdentity(t, r, backend.req.DeviceID)
	backend.finalErr = errors.New("synthetic uncertain commit")
	h := NewTerminalFileUploadHandler(storage, backend)
	w := c4UploadResponse(t, h, r, 503, "AUTHORITY_UNAVAILABLE")
	if strings.Contains(w.Body.String(), backend.finalErr.Error()) {
		t.Fatal("response leaked backend implementation details")
	}
	if entries, err := os.ReadDir(private); err != nil || len(entries) != 1 || entries[0].Name() != backend.claim.ObjectKey+".blob" {
		t.Fatalf("uncertain commit must leave a single immutable object for reference-aware cleanup: %v", err)
	}
}

func c4BuildZIP(t *testing.T, names []string, contents []string, method uint16) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	for i, name := range names {
		header := &zip.FileHeader{Name: name, Method: method}
		header.SetMode(0600)
		f, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(f, contents[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestTerminalFileUploadValidatedZIP(t *testing.T) {
	manifest := []store.TerminalFileEntry{{Name: "a.log", SizeBytes: 3}, {Name: "第二.log", SizeBytes: 4}}
	names, bodies := []string{"a.log", "第二.log"}, []string{"abc", "efgh"}
	for _, method := range []uint16{zip.Store, zip.Deflate} {
		packed := c4BuildZIP(t, names, bodies, method)
		if err := verifyTerminalFileZIP(bytes.NewReader(packed), int64(len(packed)), manifest, int64(len(packed))); err != nil {
			t.Fatalf("method %d valid ZIP: %v", method, err)
		}
	}
	packed := c4BuildZIP(t, names, bodies, zip.Store)
	badLocal := bytes.Clone(packed)
	badLocal[30] = 'b'
	encrypted := bytes.Clone(packed)
	encrypted[6] |= 1
	includesTraversal := c4BuildZIP(t, []string{"../log", "第二.log"}, bodies, zip.Store)
	shadow := c4BuildZIP(t, []string{"A.log", "第二.log"}, bodies, zip.Store)
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"central-local-name-disagreement", badLocal}, {"encryption", encrypted},
		{"traversal", includesTraversal}, {"case-shadow", shadow}, {"trailing-executable", append(bytes.Clone(packed), 'X')},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storage, private := c4UploadStorage(t)
			backend := c4UploadBackend(tc.data, "zip", manifest...)
			c4UploadResponse(t, NewTerminalFileUploadHandler(storage, backend), c4UploadRequest(t, backend, bytes.NewReader(tc.data)), 422, "ZIP_INVALID")
			if backend.finalized || backend.failure != "ZIP_INVALID" {
				t.Fatal("ZIP produced an artifact, or failure was not audited")
			}
			if files, err := os.ReadDir(private); err != nil || len(files) != 0 {
				t.Fatalf("ZIP failed but artifact remains: %v", err)
			}
		})
	}
	t.Run("valid-stream", func(t *testing.T) {
		storage, _ := c4UploadStorage(t)
		backend := c4UploadBackend(packed, "zip", manifest...)
		w := c4UploadResponse(t, NewTerminalFileUploadHandler(storage, backend), c4UploadRequest(t, backend, bytes.NewReader(packed)), 201, `"stage":"ready"`)
		if !strings.Contains(w.Body.String(), hex.EncodeToString(backend.req.SHA256[:])) {
			t.Fatal("expected full SHA-256 for one ZIP object")
		}
	})
	t.Run("expanded-size-limit", func(t *testing.T) {
		packed := c4BuildZIP(t, []string{"big.log"}, []string{strings.Repeat("X", 64<<10)}, zip.Deflate)
		if err := verifyTerminalFileZIP(bytes.NewReader(packed), int64(len(packed)),
			[]store.TerminalFileEntry{{Name: "big.log", SizeBytes: 64 << 10}}, int64(len(packed))); err == nil {
			t.Fatal("expanded size limit did not reject packed content")
		}
	})
}

type c4UploadCA struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
	pool *x509.CertPool
}

func c4NewUploadCA(t *testing.T) c4UploadCA {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return c4UploadCA{parsed, key, pool}
}

func (ca c4UploadCA) issue(t *testing.T, device string) tls.Certificate {
	return ca.issueWithLifetime(t, device, time.Minute)
}

func (ca c4UploadCA) issueWithLifetime(t *testing.T, device string, lifetime time.Duration) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(lifetime), KeyUsage: x509.KeyUsageDigitalSignature}
	if device == "" {
		leaf.DNSNames = []string{"terminal-files.test"}
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		uri, err := url.Parse(TerminalFileDeviceURIPrefix + device)
		if err != nil {
			t.Fatal(err)
		}
		leaf.URIs = []*url.URL{uri}
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw, ca.cert.Raw}, PrivateKey: key}
}

func TestTerminalFileUploadDedicatedTLS(t *testing.T) {
	deviceCA, serverCA, unrelatedCA := c4NewUploadCA(t), c4NewUploadCA(t), c4NewUploadCA(t)
	serverCert := serverCA.issue(t, "")
	sameDevice := deviceCA.issue(t, c4UploadTestDevice)
	otherDevice := deviceCA.issue(t, "different-device")
	wrongCA := unrelatedCA.issue(t, c4UploadTestDevice)
	for _, tc := range []struct {
		name string
		cert *tls.Certificate
		want int
	}{
		{"trusted-device", &sameDevice, 201},
		{"other-trusted-device", &otherDevice, 401},
		{"untrusted-ca", &wrongCA, 0},
		{"missing-device-cert", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storage, _ := c4UploadStorage(t)
			backend := c4UploadBackend([]byte("abc"), "raw")
			cfg, err := NewTerminalFileUploadTLSServer(serverCert, deviceCA.pool, NewTerminalFileUploadHandler(storage, backend))
			if err != nil {
				t.Fatal(err)
			}

			host, remote := net.Pipe()
			t.Cleanup(func() { _ = host.Close(); _ = remote.Close() })
			deadline := time.Now().Add(3 * time.Second)
			_ = host.SetDeadline(deadline)
			_ = remote.SetDeadline(deadline)
			type result struct {
				code int
				err  error
			}
			done := make(chan result, 1)
			go func() {
				defer host.Close()
				channel := tls.Server(host, cfg.TLSConfig)
				if err := channel.Handshake(); err != nil {
					done <- result{err: err}
					return
				}
				req, err := http.ReadRequest(bufio.NewReader(channel))
				if err != nil {
					done <- result{err: err}
					return
				}
				defer req.Body.Close()
				state := channel.ConnectionState()
				req.TLS = &state
				w := httptest.NewRecorder()
				cfg.Handler.ServeHTTP(w, req)
				done <- result{code: w.Code}
			}()
			// Use TLS 1.2 here so a failed server-side certificate check
			// reaches the net.Pipe client before it starts writing HTTP.
			clientCfg := &tls.Config{ServerName: "terminal-files.test", RootCAs: serverCA.pool,
				MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
			if tc.cert != nil {
				clientCfg.Certificates = []tls.Certificate{*tc.cert}
			}
			client := tls.Client(remote, clientCfg)
			if err := client.HandshakeContext(t.Context()); err == nil {
				req := c4UploadRequest(t, backend, strings.NewReader("abc"))
				if err := req.Write(client); err != nil && tc.want != 0 {
					t.Fatal(err)
				}
			} else if tc.want != 0 {
				t.Fatal(err)
			}
			select {
			case got := <-done:
				if got.code != tc.want || (tc.want == 0) != (got.err != nil) {
					t.Fatalf("expected status %d and TLS rejection=%v, got %d, %v", tc.want, tc.want == 0, got.code, got.err)
				}
				if backend.used != (tc.want == 201) {
					t.Fatal("the wrong TLS identity consumed a grant")
				}
			case <-t.Context().Done():
				t.Fatal(t.Context().Err())
			}
		})
	}
}

func TestTerminalFileUploadInterruptedStreamConsumesGrant(t *testing.T) {
	storage, private := c4UploadStorage(t)
	backend := c4UploadBackend([]byte("abc"), "raw")
	h := NewTerminalFileUploadHandler(storage, backend)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	body := &c4UploadBody{r: strings.NewReader("abc"), before: cancel}
	req := c4UploadRequest(t, backend, body).WithContext(ctx)
	c4UploadResponse(t, h, req, 401, "INVALID_UPLOAD_GRANT")
	if backend.finalized || backend.failure != "CANCELLED" || !backend.used {
		t.Fatal("interruption did not consume the grant and record a cancellation")
	}
	if files, err := os.ReadDir(private); err != nil || len(files) != 0 {
		t.Fatalf("interrupted upload left partial bytes: %v", err)
	}
	replay := &c4UploadBody{r: strings.NewReader("abc")}
	c4UploadResponse(t, h, c4UploadRequest(t, backend, replay), 409, "UPLOAD_GRANT_USED")
	if replay.touched {
		t.Fatal("replaying the interrupted grant read a body")
	}
}
