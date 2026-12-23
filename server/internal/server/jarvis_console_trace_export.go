package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	jarvisTraceQueueSize     = 512
	jarvisTraceBatchSize     = 32
	jarvisTraceFlushDelay    = time.Second
	jarvisTraceRequestBudget = 1500 * time.Millisecond
	jarvisTraceDrainBudget   = 2 * time.Second
	// Cancel I/O before the hard deadline to leave time for queue accounting
	// and idle connection cleanup within the same shutdown budget.
	jarvisTraceShutdownCleanup = 25 * time.Millisecond
	jarvisTraceMaxRequest      = 64 << 10
	jarvisTraceMaxResponse     = 4 << 10
)

var errJarvisTraceRedirect = errors.New("Jarvis trace redirect rejected")

type jarvisTraceHTTPTransport struct{ *http.Transport }

func (transport jarvisTraceHTTPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	response, err := transport.Transport.RoundTrip(req)
	if err == nil && response.StatusCode >= 300 && response.StatusCode < 400 {
		// Reject before Client can parse any untrusted Location or read a
		// redirect body. CheckRedirect is an independent backstop.
		response.Body.Close()
		return nil, errJarvisTraceRedirect
	}
	return response, err
}

type jarvisTraceOutcome uint8

const (
	jarvisTraceSent jarvisTraceOutcome = iota
	jarvisTraceCollectorRejected
	jarvisTraceDroppedFull
	jarvisTraceDroppedShutdown
	jarvisTraceInvalidEvent
	jarvisTraceEncodeError
	jarvisTraceTimeout
	jarvisTraceTransportError
	jarvisTraceRedirectRejected
	jarvisTraceHTTPNon200
	jarvisTraceResponseInvalid
	jarvisTraceOutcomeCount
)

var jarvisTraceExportRegistry, jarvisTraceExportCounters = newJarvisTraceExportMetrics()

func newJarvisTraceExportMetrics() (*prometheus.Registry, [jarvisTraceOutcomeCount]prometheus.Counter) {
	registry := prometheus.NewRegistry()
	vector := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "jarvis_console_trace_export_total",
		Help: "Jarvis Console trace events by bounded export outcome.",
	}, []string{"outcome"})
	registry.MustRegister(vector)
	names := [jarvisTraceOutcomeCount]string{
		jarvisTraceSent:              "sent",
		jarvisTraceCollectorRejected: "collector_rejected",
		jarvisTraceDroppedFull:       "dropped_full",
		jarvisTraceDroppedShutdown:   "dropped_shutdown",
		jarvisTraceInvalidEvent:      "invalid_event",
		jarvisTraceEncodeError:       "encode_error",
		jarvisTraceTimeout:           "timeout",
		jarvisTraceTransportError:    "transport_error",
		jarvisTraceRedirectRejected:  "redirect_rejected",
		jarvisTraceHTTPNon200:        "http_non_200",
		jarvisTraceResponseInvalid:   "response_invalid",
	}
	var counters [jarvisTraceOutcomeCount]prometheus.Counter
	for outcome, name := range names {
		counters[outcome] = vector.WithLabelValues(name)
	}
	return registry, counters
}

// JarvisTraceExportGatherer is intentionally separate from the default
// registry. Only a private metrics listener may attach it.
func JarvisTraceExportGatherer() prometheus.Gatherer {
	return jarvisTraceExportRegistry
}

type jarvisTraceExporter struct {
	endpoint   string
	headerName string
	header     string
	client     *http.Client
	queue      chan jarvisTraceRecord
	accepting  atomic.Bool
	inFlight   atomic.Int32
	quiescent  chan struct{}
	stop       chan struct{}
	done       chan struct{}
	cancel     context.CancelFunc
	closeOnce  sync.Once
}

func jarvisTraceConfiguration(getenv func(string) string) (TraceSink, string) {
	return jarvisTraceConfigurationWithRoots(getenv, x509.SystemCertPool)
}

func jarvisTraceConfigurationWithRoots(getenv func(string) string, roots func() (*x509.CertPool, error)) (TraceSink, string) {
	noop := noopJarvisTraceSink{}
	raw := getenv(jarvisOTELEndpointEnv)
	if raw == "" {
		return noop, "disabled"
	}
	endpoint, ok := jarvisTraceEndpoint(raw)
	if !ok {
		return noop, "endpoint_invalid"
	}
	name, header, ok := jarvisTraceAuthorization(getenv(jarvisOTELAuthHeaderEnv))
	if !ok {
		return noop, "header_invalid"
	}
	if roots == nil {
		return noop, "tls_invalid"
	}
	pool, err := roots()
	if err != nil || pool == nil {
		return noop, "tls_invalid"
	}
	// Do not use shared transports, proxies, HTTP/2 stream retry machinery, or
	// reused connections. A POST also has no replay callback or idempotency key.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	dialer := &net.Dialer{Timeout: jarvisTraceRequestBudget}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		TLSHandshakeTimeout:    jarvisTraceRequestBudget,
		ResponseHeaderTimeout:  jarvisTraceRequestBudget,
		MaxConnsPerHost:        1,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 8 << 10,
		Protocols:              protocols,
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &jarvisTraceExporter{
		endpoint: endpoint, headerName: name, header: header,
		client: &http.Client{
			Transport: jarvisTraceHTTPTransport{transport},
			Timeout:   jarvisTraceRequestBudget,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errJarvisTraceRedirect
			},
		},
		queue:     make(chan jarvisTraceRecord, jarvisTraceQueueSize),
		quiescent: make(chan struct{}, 1),
		stop:      make(chan struct{}), done: make(chan struct{}), cancel: cancel,
	}
	e.accepting.Store(true)
	go e.run(ctx)
	return e, "enabled"
}

func jarvisTraceEndpoint(raw string) (string, bool) {
	if len(raw) > 512 || strings.ContainsAny(raw, "%\\?#") ||
		strings.ContainsFunc(raw, func(r rune) bool { return r < '!' || r > '~' }) {
		return "", false
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" ||
		u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || !validJarvisTraceHost(u.Hostname()) ||
		strings.HasSuffix(u.Host, ":") {
		return "", false
	}
	host := u.Hostname()
	bracketed := strings.HasPrefix(u.Host, "[")
	if bracketed != strings.Contains(host, ":") {
		return "", false
	}
	if port := u.Port(); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			return "", false
		}
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/v1/traces"
	} else {
		if !strings.HasPrefix(u.Path, "/") || !strings.HasSuffix(u.Path, "/v1/traces") || u.RawPath != "" {
			return "", false
		}
		for segment := range strings.SplitSeq(u.Path[1:], "/") {
			if segment == "" || segment == "." || segment == ".." ||
				strings.ContainsFunc(segment, func(r rune) bool { return !jarvisTraceASCIIAlphanumeric(r) && !strings.ContainsRune("-._~", r) }) {
				return "", false
			}
		}
	}
	return u.String(), true
}

func validJarvisTraceHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.ContainsFunc(label, func(r rune) bool { return !jarvisTraceASCIIAlphanumeric(r) && r != '-' }) {
			return false
		}
	}
	return true
}

func jarvisTraceASCIIAlphanumeric(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}

func jarvisTraceAuthorization(raw string) (name, value string, ok bool) {
	if raw == "" {
		return "", "", true
	}
	name, value, found := strings.Cut(raw, ":")
	if !found || len(raw) > 1024 || strings.TrimSpace(value) == "" ||
		strings.ContainsFunc(value, func(r rune) bool { return r < ' ' || r > '~' || r == ',' }) {
		return "", "", false
	}
	switch strings.ToLower(name) {
	case "authorization":
		return "Authorization", strings.TrimSpace(value), true
	case "x-api-key":
		return "X-API-Key", strings.TrimSpace(value), true
	default:
		return "", "", false
	}
}

func (e *jarvisTraceExporter) TryRecord(event TraceEvent) {
	if !e.accepting.Load() {
		jarvisTraceExportCounters[jarvisTraceDroppedShutdown].Inc()
		return
	}
	record, ok := projectJarvisTrace(event)
	if !ok {
		jarvisTraceExportCounters[jarvisTraceInvalidEvent].Inc()
		return
	}
	e.inFlight.Add(1)
	defer e.finishEnqueue()
	if !e.accepting.Load() {
		jarvisTraceExportCounters[jarvisTraceDroppedShutdown].Inc()
		return
	}
	record.accepted = time.Now()
	select {
	case e.queue <- record:
	default:
		jarvisTraceExportCounters[jarvisTraceDroppedFull].Inc()
	}
}

func (e *jarvisTraceExporter) finishEnqueue() {
	if e.inFlight.Add(-1) == 0 && !e.accepting.Load() {
		select {
		case e.quiescent <- struct{}{}:
		default:
		}
	}
}

func (e *jarvisTraceExporter) StopAccepting() {
	e.accepting.Store(false)
}

func (e *jarvisTraceExporter) Close(ctx context.Context) {
	e.StopAccepting()
	select {
	case <-e.done:
		return
	default:
	}
	wait, finish := context.WithTimeout(ctx, jarvisTraceDrainBudget)
	defer finish()
	deadline, _ := wait.Deadline()
	reserve := min(jarvisTraceShutdownCleanup, max(0, time.Until(deadline)/10))
	drain, finishDrain := context.WithDeadline(wait, deadline.Add(-reserve))
	defer finishDrain()
	// An exhausted caller cannot authorize a final HTTP flush. Concurrent
	// callers share a worker; the first deadline to expire stops its I/O.
	if drain.Err() != nil {
		e.cancel()
	}
	e.closeOnce.Do(func() { close(e.stop) })
	select {
	case <-e.done:
		return
	case <-drain.Done():
		e.cancel()
	}
	select {
	case <-e.done:
	case <-wait.Done():
	}
}

func (e *jarvisTraceExporter) run(ctx context.Context) {
	defer close(e.done)
	defer e.client.CloseIdleConnections()
	defer e.cancel()
	var records [jarvisTraceBatchSize]jarvisTraceRecord
	n := 0
	var timer *time.Timer
	var tick <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	stop := e.stop
	for {
		if ctx.Err() != nil {
			// Draining without network after cancellation is limited to the
			// channel and producer tickets already reserved during shutdown.
			e.discardPending(n)
			return
		}
		if stop == nil && e.inFlight.Load() == 0 && len(e.queue) == 0 {
			if n != 0 {
				e.exportBatch(ctx, records[:n])
			}
			return
		}
		select {
		case <-ctx.Done():
		case <-e.quiescent:
		case <-stop:
			stop = nil
			if timer != nil {
				timer.Stop()
				tick = nil
			}
		case record := <-e.queue:
			if n == 0 && stop != nil {
				delay := time.Until(record.accepted.Add(jarvisTraceFlushDelay))
				if timer == nil {
					timer = time.NewTimer(delay)
				} else {
					timer.Reset(delay)
				}
				tick = timer.C
			}
			records[n] = record
			n++
			if n == len(records) {
				if timer != nil {
					timer.Stop()
					tick = nil
				}
				e.exportBatch(ctx, records[:n])
				n = 0
			}
		case <-tick:
			tick = nil
			e.exportBatch(ctx, records[:n])
			n = 0
		}
	}
}

func (e *jarvisTraceExporter) discardPending(n int) {
	for {
		select {
		case <-e.queue:
			n++
		default:
			if e.inFlight.Load() == 0 && len(e.queue) == 0 {
				jarvisTraceExportCounters[jarvisTraceDroppedShutdown].Add(float64(n))
				return
			}
			select {
			case <-e.queue:
				n++
			case <-e.quiescent:
			}
		}
	}
}

func (e *jarvisTraceExporter) exportBatch(ctx context.Context, batch []jarvisTraceRecord) {
	if ctx.Err() != nil {
		jarvisTraceExportCounters[jarvisTraceDroppedShutdown].Add(float64(len(batch)))
		return
	}
	body, count, err := encodeJarvisTraceBatch(batch)
	if err != nil {
		jarvisTraceExportCounters[jarvisTraceEncodeError].Add(float64(len(batch)))
		return
	}
	if missed := len(batch) - count; missed != 0 {
		jarvisTraceExportCounters[jarvisTraceEncodeError].Add(float64(missed))
	}
	if count == 0 {
		return
	}
	outcome, rejected := e.sendBatch(ctx, body, count)
	if outcome == jarvisTraceSent {
		jarvisTraceExportCounters[jarvisTraceCollectorRejected].Add(float64(rejected))
		count -= rejected
	}
	jarvisTraceExportCounters[outcome].Add(float64(count))
}

func (e *jarvisTraceExporter) sendBatch(ctx context.Context, body []byte, count int) (jarvisTraceOutcome, int) {
	requestCtx, cancel := context.WithTimeout(ctx, jarvisTraceRequestBudget)
	defer cancel()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodPost, e.endpoint, bytes.NewReader(body))
	if err != nil {
		return jarvisTraceEncodeError, 0
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	if e.headerName != "" {
		req.Header.Set(e.headerName, e.header)
	}
	response, err := e.client.Do(req)
	if err != nil {
		// Both the transport guard and the Client backstop close the body.
		if errors.Is(err, errJarvisTraceRedirect) {
			return jarvisTraceRedirectRejected, 0
		}
		return jarvisTraceRequestFailure(ctx, err), 0
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		// Defense in depth: Client may return 307/308 without GetBody.
		return jarvisTraceRedirectRejected, 0
	}
	if response.StatusCode != http.StatusOK {
		return jarvisTraceHTTPNon200, 0
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, jarvisTraceMaxResponse+1))
	if err != nil {
		if ctx.Err() != nil || requestCtx.Err() != nil {
			return jarvisTraceRequestFailure(ctx, err), 0
		}
		return jarvisTraceResponseInvalid, 0
	}
	rejected, ok := decodeJarvisTraceResponse(raw, count)
	if !ok {
		return jarvisTraceResponseInvalid, 0
	}
	return jarvisTraceSent, rejected
}

func jarvisTraceRequestFailure(ctx context.Context, err error) jarvisTraceOutcome {
	if ctx.Err() != nil {
		return jarvisTraceDroppedShutdown
	}
	var timeout net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
		return jarvisTraceTimeout
	}
	return jarvisTraceTransportError
}
