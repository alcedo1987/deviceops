package releasep2p

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"time"
)

var singleRange = regexp.MustCompile(`^bytes=(0|[1-9][0-9]{0,12})-(0|[1-9][0-9]{0,12})$`)

// Source serves a verified, authority-owned immutable snapshot. Authorization
// must check the authenticated caller and live release grant on every request.
type Source struct {
	file      *os.File
	host      string
	path      string
	binding   Binding
	now       func() time.Time
	authorize func(*http.Request, Binding) bool
}

func OpenSource(path string, b Binding, now func() time.Time, authorize func(*http.Request, Binding) bool) (*Source, error) {
	if !b.valid() || now == nil || authorize == nil {
		return nil, ErrDenied
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != b.Length {
		f.Close()
		return nil, ErrDenied
	}
	hash := sha256.New()
	count, err := io.Copy(hash, f)
	if err != nil || count != b.Length || hex.EncodeToString(hash.Sum(nil)) != b.SHA256 {
		f.Close()
		return nil, ErrDenied
	}
	u, _ := url.Parse(b.URL)
	b.PeerEndpoints = append([]string{}, b.PeerEndpoints...)
	return &Source{file: f, host: u.Host, path: u.EscapedPath(), binding: b, now: now, authorize: authorize}, nil
}

func (s *Source) Close() error { return s.file.Close() }

func (s *Source) allowed(r *http.Request) bool {
	now := s.now().Unix()
	b := s.binding
	return r.Context().Err() == nil && r.TLS != nil && r.Host == s.host &&
		r.URL.EscapedPath() == s.path && r.URL.RawQuery == "" && !r.URL.ForceQuery &&
		now >= b.NotBefore && now < b.ExpiresAt && s.authorize(r, b)
}

// Probe checks the same source grant without returning artifact bytes.
func (s *Source) Probe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	if r.Method != http.MethodHead || len(r.Header.Values("Range")) != 0 || !s.allowed(r) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Source) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b := s.binding
	if r.Method != http.MethodGet || !s.allowed(r) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("ETag", etag(b.SHA256))
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	var start int64
	end := b.Length - 1
	status := http.StatusOK
	ranges, validators := r.Header.Values("Range"), r.Header.Values("If-Range")
	if len(ranges) != 0 && (len(validators) == 0 || len(validators) == 1 && validators[0] == etag(b.SHA256)) {
		if len(ranges) != 1 {
			rejectRange(w, b.Length)
			return
		}
		fields := singleRange.FindStringSubmatch(ranges[0])
		if fields == nil {
			rejectRange(w, b.Length)
			return
		}
		start, _ = strconv.ParseInt(fields[1], 10, 64)
		end, _ = strconv.ParseInt(fields[2], 10, 64)
		if start > end || end >= b.Length {
			rejectRange(w, b.Length)
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, b.Length))
		status = http.StatusPartialContent
	}
	w.Header().Set("Content-Length", strconv.FormatInt(end-start+1, 10))
	w.WriteHeader(status)
	// Bound all reads to the exact range. The serving process owns the snapshot.
	reader := io.NewSectionReader(s.file, start, end-start+1)
	// Check the live grant during long responses as well as at admission.
	buffer := make([]byte, 64*1024)
	for s.allowed(r) {
		n, err := reader.Read(buffer)
		if n > 0 {
			written, writeErr := w.Write(buffer[:n])
			if writeErr != nil || written != n {
				break
			}
		}
		if err != nil {
			break
		}
	}
}

func rejectRange(w http.ResponseWriter, length int64) {
	w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", length))
	w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
}
