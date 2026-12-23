package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const (
	terminalFileUploadConcurrency = 8
	terminalFileUploadBytesBudget = 400 << 20
)

type TerminalFileUploadBackend interface {
	store.ScopeAuthority
	ClaimTerminalFileUpload(context.Context, store.TerminalFileUploadRequest) (store.TerminalFileUploadClaim, error)
	FinalizeTerminalFileUpload(context.Context, store.TerminalFileUploadClaim, string) (store.TerminalFilePullJob, error)
	FailTerminalFileUpload(context.Context, store.TerminalFileUploadClaim, string) error
}

// NewTerminalFileUploadTLSServer configures a listener with its own device
// trust. Its handler exposes only the dedicated upload route.
func NewTerminalFileUploadTLSServer(cert tls.Certificate, ca *x509.CertPool, handler http.Handler) (*http.Server, error) {
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil || ca == nil || len(ca.Subjects()) == 0 || handler == nil {
		return nil, errors.New("terminal file upload requires dedicated TLS and a device CA")
	}
	return &http.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca},
		Handler: handler, MaxHeaderBytes: 8 << 10,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: terminalFileGrantMaxTTL,
		WriteTimeout: terminalFileGrantMaxTTL + 10*time.Second, IdleTimeout: 15 * time.Second,
	}, nil
}

type terminalFileUploadHandler struct {
	storage  *TerminalFilePullStorage
	backend  TerminalFileUploadBackend
	mu       sync.Mutex
	active   int
	reserved int64
}

func NewTerminalFileUploadHandler(storage *TerminalFilePullStorage, backend TerminalFileUploadBackend) http.Handler {
	return &terminalFileUploadHandler{storage: storage, backend: backend}
}

func (h *terminalFileUploadHandler) reserve(size int64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.active >= terminalFileUploadConcurrency || size > terminalFileUploadBytesBudget-h.reserved {
		return false
	}
	h.active++
	h.reserved += size
	return true
}

func (h *terminalFileUploadHandler) release(size int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.active--
	h.reserved -= size
}

func terminalFileUploadID(r *http.Request) (string, bool) {
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" {
		return "", false
	}
	rest, ok := strings.CutPrefix(r.URL.Path, TerminalFileUploadPathPrefix)
	if !ok {
		return "", false
	}
	pull, ok := strings.CutSuffix(rest, "/upload")
	return pull, ok && validTerminalFileUUID(pull)
}

func terminalFileUploadDevice(r *http.Request, now time.Time) string {
	if r.TLS == nil || !r.TLS.HandshakeComplete || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return ""
	}
	leaf := r.TLS.VerifiedChains[0][0]
	if leaf == nil || len(leaf.URIs) != 1 || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return ""
	}
	device, ok := strings.CutPrefix(leaf.URIs[0].String(), TerminalFileDeviceURIPrefix)
	if !ok || !validManagementDeviceID(device) {
		return ""
	}
	return device
}

func terminalFileUploadHeader(r *http.Request, header string) string {
	if values := r.Header.Values(header); len(values) == 1 {
		return values[0]
	}
	return ""
}

func terminalFileUploadError(w http.ResponseWriter, status int, code string) {
	writeError(w, status, code, "终端文件上传无法完成")
}

func terminalFileUploadStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrInvalidUploadGrant), errors.Is(err, store.ErrTerminalFilePullExpired),
		errors.Is(err, store.ErrTerminalFilePullNotFound):
		terminalFileUploadError(w, http.StatusUnauthorized, "INVALID_UPLOAD_GRANT")
	case errors.Is(err, store.ErrUploadGrantUsed):
		terminalFileUploadError(w, http.StatusConflict, "UPLOAD_GRANT_USED")
	case errors.Is(err, store.ErrTerminalFileInvalidState):
		terminalFileUploadError(w, http.StatusConflict, "INVALID_PULL_STATE")
	case errors.Is(err, store.ErrTerminalFilePolicyChanged):
		terminalFileUploadError(w, http.StatusConflict, "POLICY_REVISION_CHANGED")
	case errors.Is(err, store.ErrTerminalFileEntryChanged):
		terminalFileUploadError(w, http.StatusConflict, "ENTRY_CHANGED")
	case errors.Is(err, store.ErrTerminalFileSizeLimit):
		terminalFileUploadError(w, http.StatusRequestEntityTooLarge, "SIZE_LIMIT_EXCEEDED")
	case errors.Is(err, store.ErrTerminalFileSizeMismatch):
		terminalFileUploadError(w, http.StatusUnprocessableEntity, "SIZE_MISMATCH")
	case errors.Is(err, store.ErrTerminalFileDigestMismatch):
		terminalFileUploadError(w, http.StatusUnprocessableEntity, "DIGEST_MISMATCH")
	default:
		terminalFileUploadError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE")
	}
}

func (h *terminalFileUploadHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// HTTP/1 must not drain rejected bodies to reuse a connection.
	w.Header().Set("Connection", "close")
	pullID, ok := terminalFileUploadID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", http.MethodPut)
		terminalFileUploadError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
		return
	}
	device := terminalFileUploadDevice(r, time.Now())
	grant, bearer := strings.CutPrefix(terminalFileUploadHeader(r, "Authorization"), "Bearer ")
	if device == "" || !bearer || !terminalFileGrantRE.MatchString(grant) {
		terminalFileUploadError(w, http.StatusUnauthorized, "INVALID_UPLOAD_GRANT")
		return
	}
	if terminalFileUploadHeader(r, "Content-Type") != "application/octet-stream" || len(r.Header.Values("Content-Encoding")) != 0 {
		terminalFileUploadError(w, http.StatusUnsupportedMediaType, "INVALID_UPLOAD_MEDIA_TYPE")
		return
	}
	if r.ContentLength < 0 || len(r.TransferEncoding) != 0 ||
		terminalFileUploadHeader(r, "Content-Length") != strconv.FormatInt(r.ContentLength, 10) {
		terminalFileUploadError(w, http.StatusLengthRequired, "UPLOAD_LENGTH_REQUIRED")
		return
	}
	rawDigest := terminalFileUploadHeader(r, TerminalFileUploadSHA256Header)
	var digest [32]byte
	if len(rawDigest) != sha256.Size*2 || strings.ToLower(rawDigest) != rawDigest {
		terminalFileUploadError(w, http.StatusBadRequest, "INVALID_UPLOAD_DIGEST")
		return
	}
	if _, err := hex.Decode(digest[:], []byte(rawDigest)); err != nil {
		terminalFileUploadError(w, http.StatusBadRequest, "INVALID_UPLOAD_DIGEST")
		return
	}
	if h.storage == nil || h.backend == nil {
		terminalFileUploadError(w, http.StatusServiceUnavailable, "TERMINAL_FILE_PULL_DISABLED")
		return
	}
	// Authenticate and settle a bound oversized grant in the short claim
	// transaction while keeping instance reservations within the byte cap.
	reserved := min(r.ContentLength, int64(terminalFileMaxBytes))
	if !h.reserve(reserved) {
		w.Header().Set("Retry-After", "2")
		terminalFileUploadError(w, http.StatusTooManyRequests, "RATE_LIMITED")
		return
	}
	defer h.release(reserved)

	request := store.TerminalFileUploadRequest{PullID: pullID, DeviceID: device, SizeBytes: r.ContentLength,
		GrantDigest: sha256.Sum256([]byte(grant)), SHA256: digest}
	h.receive(w, r, request, rawDigest)
}

func (h *terminalFileUploadHandler) receive(w http.ResponseWriter, r *http.Request, request store.TerminalFileUploadRequest, rawDigest string) {
	var claim store.TerminalFileUploadClaim
	err := h.shortScope(r.Context(), func(ctx context.Context) error {
		var err error
		claim, err = h.backend.ClaimTerminalFileUpload(ctx, request)
		return err
	})
	if err != nil {
		terminalFileUploadStoreError(w, err)
		return
	}
	failure := "UPLOAD_FAILED"
	defer func() {
		if failure != "" {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), terminalFileIOTimeout)
			defer cancel()
			_ = h.backend.FailTerminalFileUpload(ctx, claim, failure)
		}
	}()
	if claim.Job.ExpectedSizeBytes == nil || *claim.Job.ExpectedSizeBytes != request.SizeBytes ||
		len(claim.Job.ExpectedSHA256) != sha256.Size || subtle.ConstantTimeCompare(claim.Job.ExpectedSHA256, request.SHA256[:]) != 1 ||
		claim.Job.MaxBytes <= 0 || claim.Job.MaxBytes > terminalFileMaxBytes || request.SizeBytes > claim.Job.MaxBytes {
		terminalFileUploadError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE")
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), claim.Deadline)
	defer cancel()
	if ctx.Err() != nil {
		failure = "CANCELLED"
		terminalFileUploadStoreError(w, store.ErrTerminalFilePullExpired)
		return
	}
	controller := http.NewResponseController(w)
	if err := controller.SetReadDeadline(claim.Deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		terminalFileUploadError(w, http.StatusServiceUnavailable, "TERMINAL_FILE_STORAGE_UNAVAILABLE")
		return
	}

	file, err := h.storage.createPart(claim.ObjectKey)
	if err != nil {
		failure = "STORAGE_UNAVAILABLE"
		terminalFileUploadError(w, http.StatusServiceUnavailable, "TERMINAL_FILE_STORAGE_UNAVAILABLE")
		return
	}
	defer h.storage.discardPart(claim.ObjectKey)
	defer file.Close()
	code, status := copyTerminalFileUpload(ctx, file, r.Body, request.SizeBytes, claim.Job.MaxBytes, request.SHA256)
	if code != "" {
		failure = code
		switch code {
		case "CANCELLED":
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				failure = "DEADLINE_EXCEEDED"
			}
			code = "INVALID_UPLOAD_GRANT"
		case "STORAGE_UNAVAILABLE":
			code = "TERMINAL_FILE_STORAGE_UNAVAILABLE"
		}
		terminalFileUploadError(w, status, code)
		return
	}
	if claim.Job.Encoding == "zip" {
		if verifyTerminalFileZIP(file, request.SizeBytes, claim.Job.Manifest, claim.Job.MaxBytes) != nil {
			failure = "ZIP_INVALID"
			terminalFileUploadError(w, http.StatusUnprocessableEntity, "ZIP_INVALID")
			return
		}
	} else if claim.Job.Encoding != "raw" || len(claim.Job.Manifest) != 1 ||
		claim.Job.Manifest[0].SizeBytes != request.SizeBytes {
		terminalFileUploadError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE")
		return
	}
	if ctx.Err() != nil {
		failure = "CANCELLED"
		terminalFileUploadStoreError(w, store.ErrTerminalFilePullExpired)
		return
	}
	identity, err := h.storage.publish(claim.ObjectKey, file, request.SizeBytes)
	if err != nil {
		failure = "STORAGE_UNAVAILABLE"
		terminalFileUploadError(w, http.StatusServiceUnavailable, "TERMINAL_FILE_STORAGE_UNAVAILABLE")
		return
	}
	// A failed or unknown commit leaves the immutable object for reference-
	// aware GC. Unlinking here could destroy an object that already committed.
	err = h.shortScope(ctx, func(ctx context.Context) error {
		_, err := h.backend.FinalizeTerminalFileUpload(ctx, claim, identity)
		return err
	})
	if err != nil {
		terminalFileUploadStoreError(w, err)
		return
	}
	failure = ""
	writeJSON(w, http.StatusCreated, map[string]any{
		"pull_id": request.PullID, "stage": "ready", "sha256": rawDigest, "size_bytes": request.SizeBytes,
	})
}

func (h *terminalFileUploadHandler) shortScope(parent context.Context, run func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(parent, terminalFileIOTimeout)
	defer cancel()
	var result error
	err := h.backend.WithScopeAuthority(ctx, false, func() { result = run(ctx) })
	if err != nil {
		return err
	}
	return result
}

type terminalFileContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r terminalFileContextReader) Read(buf []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(buf)
}

type terminalFileUploadWriter struct {
	w      io.Writer
	failed bool
}

func (w *terminalFileUploadWriter) Write(b []byte) (int, error) {
	n, err := w.w.Write(b)
	w.failed = err != nil || n != len(b)
	return n, err
}

func copyTerminalFileUpload(ctx context.Context, destination io.Writer, body io.Reader, size, maxBytes int64, expected [32]byte) (string, int) {
	if body == nil {
		body = http.NoBody
	}
	src := terminalFileContextReader{ctx: ctx, r: body}
	hash := sha256.New()
	dst := &terminalFileUploadWriter{w: io.MultiWriter(destination, hash)}
	// The prepared size has already been checked against maxBytes. One
	// detection byte may be read but is never written to disk.
	_, err := io.CopyN(dst, src, size)
	if dst.failed {
		return "STORAGE_UNAVAILABLE", http.StatusServiceUnavailable
	}
	if ctx.Err() != nil {
		return "CANCELLED", http.StatusUnauthorized
	}
	if err != nil {
		return "SIZE_MISMATCH", http.StatusUnprocessableEntity
	}
	var extra [1]byte
	if n, err := io.ReadFull(src, extra[:]); n != 0 {
		if size >= maxBytes {
			return "SIZE_LIMIT_EXCEEDED", http.StatusRequestEntityTooLarge
		}
		return "SIZE_MISMATCH", http.StatusUnprocessableEntity
	} else if ctx.Err() != nil {
		return "CANCELLED", http.StatusUnauthorized
	} else if !errors.Is(err, io.EOF) {
		return "SIZE_MISMATCH", http.StatusUnprocessableEntity
	}
	if subtle.ConstantTimeCompare(hash.Sum(nil), expected[:]) != 1 {
		return "DIGEST_MISMATCH", http.StatusUnprocessableEntity
	}
	return "", http.StatusCreated
}
