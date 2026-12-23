package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/prometheus/client_golang/prometheus"
)

const traceFixtureCredential = "synthetic-trace-credential-only"

func newJarvisLoopbackTraceStub(tb testing.TB, handler http.HandlerFunc, connections *atomic.Int32) *httptest.Server {
	tb.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	stub := &httptest.Server{
		Listener: listener,
		Config:   &http.Server{Handler: handler, ErrorLog: log.New(io.Discard, "", 0)},
	}
	if connections != nil {
		stub.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				connections.Add(1)
			}
		}
	}
	stub.StartTLS()
	tb.Cleanup(stub.Close)
	return stub
}

func jarvisTraceFixtureRoots(stub *httptest.Server) func() (*x509.CertPool, error) {
	return func() (*x509.CertPool, error) {
		roots := x509.NewCertPool()
		roots.AddCert(stub.Certificate())
		return roots, nil
	}
}

func jarvisTraceFixtureEnv(endpoint, header string) func(string) string {
	return func(key string) string {
		switch key {
		case jarvisOTELEndpointEnv:
			return endpoint
		case jarvisOTELAuthHeaderEnv:
			return header
		default:
			return ""
		}
	}
}

func startJarvisTraceFixture(tb testing.TB, endpoint, header string, roots func() (*x509.CertPool, error)) *jarvisTraceExporter {
	tb.Helper()
	sink, status := jarvisTraceConfigurationWithRoots(jarvisTraceFixtureEnv(endpoint, header), roots)
	exporter, ok := sink.(*jarvisTraceExporter)
	if !ok || status != "enabled" {
		tb.Fatalf("configuration status = %s, sink = %T, want enabled exporter", status, sink)
	}
	tb.Cleanup(func() { exporter.Close(context.Background()) })
	return exporter
}

func validJarvisTraceFixtureEvent() TraceEvent {
	return TraceEvent{
		Version: 1, ModelCalls: 2, AuthorityChecks: 4, PlanningBucketMS: 50, ProviderBucketMS: 25,
		Preflight: "pass", ContextBinding: "collection_explain", ContextBlock: "none", Retrieval: "not_requested",
		FirstAnswer: "rejected", Repair: "not_attempted", Decision: "model_b", Delivery: "safe_fallback", Guard: "entity_not_allowed",
	}
}

func recordJarvisTraceFixtureEvents(exporter *jarvisTraceExporter, count int) {
	event := validJarvisTraceFixtureEvent()
	for i := 0; i < count; i++ {
		exporter.TryRecord(event)
	}
}

func TestJarvisTraceConfigurationNoNetwork(t *testing.T) {
	var connections atomic.Int32
	stub := newJarvisLoopbackTraceStub(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "{}")
	}, &connections)
	base := stub.URL
	header := "Authorization: Bearer " + traceFixtureCredential

	for _, tc := range []struct {
		name, endpoint, header, want string
		authReads, rootsCalls        int
		roots                        func() (*x509.CertPool, error)
	}{
		{name: "disabled_skips_auth_and_roots", header: "invalid " + traceFixtureCredential, want: "disabled"},
		{name: "http", endpoint: strings.Replace(base, "https:", "http:", 1), want: "endpoint_invalid"},
		{name: "userinfo", endpoint: strings.Replace(base, "https://", "https://user@", 1), want: "endpoint_invalid"},
		{name: "opaque", endpoint: "https:127.0.0.1/v1/traces", want: "endpoint_invalid"},
		{name: "host_empty", endpoint: "https:///v1/traces", want: "endpoint_invalid"},
		{name: "port_zero", endpoint: "https://127.0.0.1:0/", want: "endpoint_invalid"},
		{name: "port_out_of_range", endpoint: "https://127.0.0.1:65536/", want: "endpoint_invalid"},
		{name: "endpoint_too_long", endpoint: base + "/" + strings.Repeat("x", 512) + "/v1/traces", want: "endpoint_invalid"},
		{name: "query", endpoint: base + "/v1/traces?fixture=yes", want: "endpoint_invalid"},
		{name: "bare_query", endpoint: base + "/v1/traces?", want: "endpoint_invalid"},
		{name: "fragment", endpoint: base + "/v1/traces#fixture", want: "endpoint_invalid"},
		{name: "bare_fragment", endpoint: base + "/v1/traces#", want: "endpoint_invalid"},
		{name: "dot", endpoint: base + "/otlp/./v1/traces", want: "endpoint_invalid"},
		{name: "dot_dot", endpoint: base + "/otlp/../v1/traces", want: "endpoint_invalid"},
		{name: "escaped_dot", endpoint: base + "/%2e/v1/traces", want: "endpoint_invalid"},
		{name: "escaped_ascii", endpoint: base + "/o%74lp/v1/traces", want: "endpoint_invalid"},
		{name: "escaped_slash", endpoint: base + "/otlp%2fv1/traces", want: "endpoint_invalid"},
		{name: "percent_malformed", endpoint: base + "/bad%xx/v1/traces", want: "endpoint_invalid"},
		{name: "double_slash", endpoint: base + "/otlp//v1/traces", want: "endpoint_invalid"},
		{name: "backslash", endpoint: base + `/otlp\proxy/v1/traces`, want: "endpoint_invalid"},
		{name: "non_ascii", endpoint: base + "/内部/v1/traces", want: "endpoint_invalid"},
		{name: "not_trace", endpoint: base + "/otlp/v1/metrics", want: "endpoint_invalid"},
		{name: "trailing_slash", endpoint: base + "/otlp/v1/traces/", want: "endpoint_invalid"},
		{name: "wrong_header", endpoint: base, header: "Cookie: " + traceFixtureCredential, want: "header_invalid", authReads: 1},
		{name: "crlf", endpoint: base, header: header + "\r\nX-Api-Key: injected", want: "header_invalid", authReads: 1},
		{name: "multiple_values", endpoint: base, header: header + ", injected", want: "header_invalid", authReads: 1},
		{name: "empty_header_value", endpoint: base, header: "X-Api-Key: ", want: "header_invalid", authReads: 1},
		{name: "header_non_ascii", endpoint: base, header: "X-Api-Key: 隐私", want: "header_invalid", authReads: 1},
		{name: "header_too_long", endpoint: base, header: "X-Api-Key: " + strings.Repeat("x", 1024), want: "header_invalid", authReads: 1},
		{name: "invalid_local_tls", endpoint: base, header: header, want: "tls_invalid", authReads: 1, rootsCalls: 1,
			roots: func() (*x509.CertPool, error) { return nil, errors.New("synthetic TLS root load failure") }},
		{name: "nil_roots", endpoint: base, header: header, want: "tls_invalid", authReads: 1, rootsCalls: 1,
			roots: func() (*x509.CertPool, error) { return nil, nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authReads, rootsCalls := 0, 0
			env := jarvisTraceFixtureEnv(tc.endpoint, tc.header)
			sink, status := jarvisTraceConfigurationWithRoots(func(key string) string {
				if key == jarvisOTELAuthHeaderEnv {
					authReads++
				}
				return env(key)
			}, func() (*x509.CertPool, error) {
				rootsCalls++
				if tc.roots != nil {
					return tc.roots()
				}
				return jarvisTraceFixtureRoots(stub)()
			})
			if exporter, ok := sink.(*jarvisTraceExporter); ok {
				t.Cleanup(func() { exporter.Close(context.Background()) })
			}
			if _, ok := sink.(noopJarvisTraceSink); !ok || status != tc.want || authReads != tc.authReads || rootsCalls != tc.rootsCalls {
				t.Fatalf("status = %s, sink = %T, auth reads = %d, roots calls = %d; want %s, noop, %d, %d",
					status, sink, authReads, rootsCalls, tc.want, tc.authReads, tc.rootsCalls)
			}
			sink.TryRecord(validJarvisTraceFixtureEvent())
		})
	}

	for _, tc := range []struct{ input, path string }{
		{"", "/v1/traces"}, {"/", "/v1/traces"}, {"/v1/traces", "/v1/traces"}, {"/otlp/v1/traces", "/otlp/v1/traces"},
	} {
		t.Run("valid_"+tc.input, func(t *testing.T) {
			exporter := startJarvisTraceFixture(t, base+tc.input, header, jarvisTraceFixtureRoots(stub))
			if exporter.endpoint != base+tc.path {
				t.Fatalf("canonical endpoint path = %q, want %q", strings.TrimPrefix(exporter.endpoint, base), tc.path)
			}
			transport, ok := exporter.client.Transport.(jarvisTraceHTTPTransport)
			if !ok || transport.Transport == nil || transport.Transport == http.DefaultTransport || transport.Proxy != nil ||
				transport.MaxConnsPerHost != 1 || !transport.DisableKeepAlives || !transport.DisableCompression || transport.MaxResponseHeaderBytes != 8192 ||
				transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion < tls.VersionTLS12 ||
				transport.TLSClientConfig.InsecureSkipVerify || transport.TLSClientConfig.RootCAs == nil ||
				exporter.client.CheckRedirect == nil {
				t.Fatal("unexpected exporter transport safety settings")
			}
			// Wait for the worker to exit, so no idle startup probe can race this assertion.
			exporter.Close(t.Context())
			waitJarvisTraceDone(t, exporter)
			if got := connections.Load(); got != 0 {
				t.Fatalf("connections before any valid event = %d, want 0", got)
			}
		})
	}
}

type jarvisTraceFixtureRequest struct {
	method, path, proto string
	header              http.Header
	body                []byte
	readErr             error
	receivedAt          time.Time
}

func readJarvisTraceFixtureRequest(r *http.Request) jarvisTraceFixtureRequest {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10+1))
	return jarvisTraceFixtureRequest{
		method: r.Method, path: r.URL.EscapedPath(), proto: r.Proto, header: r.Header.Clone(), body: body, readErr: err, receivedAt: time.Now(),
	}
}

func nextJarvisTraceRequest(t *testing.T, received <-chan jarvisTraceFixtureRequest, maxWait time.Duration) jarvisTraceFixtureRequest {
	t.Helper()
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	select {
	case request := <-received:
		if request.readErr != nil {
			t.Fatalf("trace fixture read: %v", request.readErr)
		}
		return request
	case <-timer.C:
		t.Fatal("no request arrived at trace fixture")
		return jarvisTraceFixtureRequest{}
	}
}

type jarvisTraceJSONMap map[string]json.RawMessage

func parseJarvisTraceJSON[T any](t *testing.T, raw json.RawMessage) T {
	t.Helper()
	var of T
	if err := json.Unmarshal(raw, &of); err != nil {
		t.Fatalf("unexpected OTLP JSON type: %v", err)
	}
	return of
}

func assertJarvisTraceObjectKeys(t *testing.T, object jarvisTraceJSONMap, keys ...string) {
	t.Helper()
	got := make([]string, 0, len(object))
	for key := range object {
		got = append(got, key)
	}
	slices.Sort(got)
	slices.Sort(keys)
	if !slices.Equal(got, keys) {
		t.Fatalf("OTLP keys = %v, want %v", got, keys)
	}
}

func unwrapJarvisTraceObject(t *testing.T, value json.RawMessage, key string) jarvisTraceJSONMap {
	t.Helper()
	result := parseJarvisTraceJSON[[]jarvisTraceJSONMap](t, value)
	if len(result) != 1 {
		t.Fatalf("OTLP %s length = %d, want 1", key, len(result))
	}
	return result[0]
}

func checkJarvisTraceAttributes(t *testing.T, incoming json.RawMessage, integers, stringsByKey map[string]string) {
	t.Helper()
	attrs := parseJarvisTraceJSON[[]jarvisTraceJSONMap](t, incoming)
	if len(attrs) != len(integers)+len(stringsByKey) {
		t.Fatalf("OTLP attributes length = %d, want %d", len(attrs), len(integers)+len(stringsByKey))
	}
	seen := make(map[string]bool, len(attrs))
	for _, attr := range attrs {
		assertJarvisTraceObjectKeys(t, attr, "key", "value")
		key := parseJarvisTraceJSON[string](t, attr["key"])
		if seen[key] {
			t.Fatalf("duplicate OTLP attribute %q", key)
		}
		seen[key] = true
		want, found := integers[key]
		typ := "intValue"
		if !found {
			typ = "stringValue"
			want, found = stringsByKey[key]
		}
		if !found {
			t.Fatalf("non-allowlisted OTLP attribute %q", key)
		}
		value := parseJarvisTraceJSON[jarvisTraceJSONMap](t, attr["value"])
		assertJarvisTraceObjectKeys(t, value, typ)
		if got := parseJarvisTraceJSON[string](t, value[typ]); got != want || bytes.Equal(value[typ], []byte("null")) {
			t.Fatalf("OTLP attribute %q = %q, want %q", key, got, want)
		}
	}
}

func checkJarvisTraceWire(t *testing.T, request jarvisTraceFixtureRequest, path, authHeader, authValue string, count int) []jarvisTraceJSONMap {
	t.Helper()
	if request.method != "POST" || request.path != path || request.header.Get("Content-Type") != "application/json" ||
		len(request.body) == 0 || len(request.body) > 64<<10 {
		t.Fatalf("trace request = %s %s, content type %q, %d bytes", request.method, request.path,
			request.header.Get("Content-Type"), len(request.body))
	}
	for _, key := range []string{"Authorization", "X-API-Key"} {
		values := request.header.Values(key)
		if key == authHeader {
			if len(values) != 1 || values[0] != authValue {
				t.Fatalf("trace header %s value/count mismatch", key)
			}
		} else if len(values) != 0 {
			t.Fatalf("unconfigured trace header %s is present", key)
		}
	}
	for _, key := range []string{"Traceparent", "Tracestate", "Baggage", "Cookie", "Accept-Encoding", "Idempotency-Key", "X-Idempotency-Key"} {
		if len(request.header.Values(key)) != 0 {
			t.Fatalf("unexpected trace header %s", key)
		}
	}
	top := parseJarvisTraceJSON[jarvisTraceJSONMap](t, request.body)
	assertJarvisTraceObjectKeys(t, top, "resourceSpans")
	resourceSpans := unwrapJarvisTraceObject(t, top["resourceSpans"], "resourceSpans")
	assertJarvisTraceObjectKeys(t, resourceSpans, "resource", "scopeSpans")
	resource := parseJarvisTraceJSON[jarvisTraceJSONMap](t, resourceSpans["resource"])
	assertJarvisTraceObjectKeys(t, resource, "attributes")
	checkJarvisTraceAttributes(t, resource["attributes"], nil, map[string]string{"service.name": "deviceops-terminal-agent"})
	scopeSpans := unwrapJarvisTraceObject(t, resourceSpans["scopeSpans"], "scopeSpans")
	assertJarvisTraceObjectKeys(t, scopeSpans, "scope", "spans")
	scope := parseJarvisTraceJSON[jarvisTraceJSONMap](t, scopeSpans["scope"])
	assertJarvisTraceObjectKeys(t, scope, "name", "version")
	if parseJarvisTraceJSON[string](t, scope["name"]) != "deviceops.jarvis.console" ||
		parseJarvisTraceJSON[string](t, scope["version"]) != "1.0.0" {
		t.Fatal("unexpected OTLP instrumentation scope")
	}
	spans := parseJarvisTraceJSON[[]jarvisTraceJSONMap](t, scopeSpans["spans"])
	if len(spans) != count {
		t.Fatalf("OTLP span count = %d, want %d", len(spans), count)
	}
	return spans
}

func checkJarvisTraceSpan(t *testing.T, span jarvisTraceJSONMap, acceptedAfter, receivedAt time.Time, seen map[string]bool) {
	t.Helper()
	assertJarvisTraceObjectKeys(t, span, "traceId", "spanId", "name", "kind", "startTimeUnixNano", "endTimeUnixNano", "attributes")
	if parseJarvisTraceJSON[string](t, span["name"]) != "jarvis.console.terminal" || parseJarvisTraceJSON[int](t, span["kind"]) != 1 {
		t.Fatal("unexpected OTLP terminal span metadata")
	}
	for _, identity := range []struct {
		key  string
		size int
	}{{"traceId", 16}, {"spanId", 8}} {
		id := parseJarvisTraceJSON[string](t, span[identity.key])
		decoded, err := hex.DecodeString(id)
		if err != nil || len(decoded) != identity.size || bytes.Equal(decoded, make([]byte, identity.size)) || seen[id] {
			t.Fatalf("OTLP %s must be unique, nonzero and %d-byte hex", identity.key, identity.size)
		}
		seen[id] = true
	}
	start := parseJarvisTraceJSON[string](t, span["startTimeUnixNano"])
	end := parseJarvisTraceJSON[string](t, span["endTimeUnixNano"])
	ns, err := strconv.ParseInt(start, 10, 64)
	if err != nil || start != end || strconv.FormatInt(ns, 10) != start || ns%int64(time.Second) != 0 ||
		ns < acceptedAfter.Truncate(time.Second).UnixNano() || ns > receivedAt.Truncate(time.Second).UnixNano() {
		t.Fatal("OTLP timestamps are not instantaneous decimal-string seconds")
	}
}

var jarvisTraceFixtureOutcomes = []string{
	"collector_rejected", "dropped_full", "dropped_shutdown", "encode_error", "http_non_200",
	"invalid_event", "redirect_rejected", "response_invalid", "sent", "timeout", "transport_error",
}

func jarvisTraceFixtureCounters(tb testing.TB) map[string]float64 {
	tb.Helper()
	gathered, err := jarvisTraceExportRegistry.Gather()
	if err != nil || len(gathered) != 1 || gathered[0].GetName() != "jarvis_console_trace_export_total" {
		tb.Fatalf("unexpected private metrics families (count %d), err=%v", len(gathered), err)
	}
	out := make(map[string]float64)
	for _, metric := range gathered[0].Metric {
		if len(metric.Label) != 1 || metric.Label[0].GetName() != "outcome" || metric.Counter == nil {
			tb.Fatal("trace outcome counter has non-allowlisted shape or labels")
		}
		label := metric.Label[0].GetValue()
		if !slices.Contains(jarvisTraceFixtureOutcomes, label) {
			tb.Fatal("trace outcome label is not allowlisted")
		}
		out[label] = metric.Counter.GetValue()
	}
	if len(out) != len(jarvisTraceFixtureOutcomes) || len(out) != len(gathered[0].Metric) {
		tb.Fatal("unexpected private metrics outcome cardinality")
	}
	return out
}

func assertJarvisTraceDeltas(t *testing.T, start, expected map[string]float64) {
	t.Helper()
	for outcome, value := range jarvisTraceFixtureCounters(t) {
		if got := value - start[outcome]; got != expected[outcome] {
			t.Errorf("trace %s delta = %v, want %v", outcome, got, expected[outcome])
		}
	}
}

func waitJarvisTraceDone(t *testing.T, exporter *jarvisTraceExporter) {
	t.Helper()
	select {
	case <-exporter.done:
	case <-time.After(time.Second):
		t.Fatal("trace exporter worker did not exit")
	}
}

func TestJarvisTraceWireBatchesAndFlush(t *testing.T) {
	requests := make(chan jarvisTraceFixtureRequest, 4)
	stub := newJarvisLoopbackTraceStub(t, func(w http.ResponseWriter, r *http.Request) {
		requests <- readJarvisTraceFixtureRequest(r)
		fmt.Fprint(w, "{}")
	}, nil)
	exporter := startJarvisTraceFixture(t, stub.URL+"/otlp/v1/traces", "X-API-Key: "+traceFixtureCredential, jarvisTraceFixtureRoots(stub))
	before := jarvisTraceFixtureCounters(t)
	start := time.Now()
	recordJarvisTraceFixtureEvents(exporter, 31)
	select {
	case <-requests:
		t.Fatal("31 events should not trigger the full-batch send")
	case <-time.After(100 * time.Millisecond):
	}
	recordJarvisTraceFixtureEvents(exporter, 1)
	full := nextJarvisTraceRequest(t, requests, 850*time.Millisecond)
	seen := make(map[string]bool)
	for _, span := range checkJarvisTraceWire(t, full, "/otlp/v1/traces", "X-API-Key", traceFixtureCredential, 32) {
		checkJarvisTraceSpan(t, span, start, full.receivedAt, seen)
		checkJarvisTraceAttributes(t, span["attributes"], map[string]string{
			"jarvis.observation.version": "1", "jarvis.model_calls": "2", "jarvis.authority_checks": "4",
			"jarvis.planning_bucket_ms": "50", "jarvis.provider_bucket_ms": "25",
		}, map[string]string{
			"jarvis.preflight": "pass", "jarvis.context_binding": "collection_explain", "jarvis.context_block": "none",
			"jarvis.retrieval": "not_requested", "jarvis.first_answer": "rejected", "jarvis.repair": "not_attempted",
			"jarvis.decision": "model_b", "jarvis.delivery": "safe_fallback", "jarvis.guard": "entity_not_allowed",
		})
	}

	start = time.Now()
	exporter.TryRecord(TraceEvent{Version: 1})
	timerBatch := nextJarvisTraceRequest(t, requests, 3*time.Second)
	if waited := timerBatch.receivedAt.Sub(start); waited < 950*time.Millisecond || waited > 2*time.Second {
		t.Fatalf("partial batch arrived %s after first event (want around 1s)", waited)
	}
	for _, span := range checkJarvisTraceWire(t, timerBatch, "/otlp/v1/traces", "X-API-Key", traceFixtureCredential, 1) {
		checkJarvisTraceSpan(t, span, start, timerBatch.receivedAt, seen)
		checkJarvisTraceAttributes(t, span["attributes"], map[string]string{
			"jarvis.observation.version": "1", "jarvis.model_calls": "0", "jarvis.authority_checks": "0",
			"jarvis.planning_bucket_ms": "0", "jarvis.provider_bucket_ms": "0",
		}, nil)
	}

	recordJarvisTraceFixtureEvents(exporter, 3)
	exporter.Close(t.Context())
	waitJarvisTraceDone(t, exporter)
	final := nextJarvisTraceRequest(t, requests, time.Second)
	checkJarvisTraceWire(t, final, "/otlp/v1/traces", "X-API-Key", traceFixtureCredential, 3)
	assertJarvisTraceDeltas(t, before, map[string]float64{"sent": 36})
}

func TestJarvisTraceCollectorOutcomesNoRetry(t *testing.T) {
	for _, tc := range []struct {
		name, body, header string
		status             int
		want               map[string]float64
	}{
		{name: "all_accepted", body: "{}", status: 200, want: map[string]float64{"sent": 3}},
		{name: "partial_decimal_string", body: `{"partialSuccess":{"rejectedSpans":"1","errorMessage":"synthetic response"} }`, status: 200, want: map[string]float64{"sent": 2, "collector_rejected": 1}},
		{name: "partial_number", body: `{"partialSuccess":{"rejectedSpans":2}}`, status: 200, want: map[string]float64{"sent": 1, "collector_rejected": 2}},
		{name: "partial_all_rejected", body: `{"partialSuccess":{"rejectedSpans":"3"}}`, status: 200, want: map[string]float64{"collector_rejected": 3}},
		{name: "limit_body_4096", body: "{}" + strings.Repeat(" ", 4094), status: 200, want: map[string]float64{"sent": 3}},
		{name: "body_exceeds_limit", body: "{}" + strings.Repeat(" ", 4095), status: 200, want: map[string]float64{"response_invalid": 3}},
		{name: "header_exceeds_limit", body: "{}", header: strings.Repeat("x", 8193), status: 200, want: map[string]float64{"transport_error": 3}},
		{name: "out_of_range", body: `{"partialSuccess":{"rejectedSpans":"4"}}`, status: 200, want: map[string]float64{"response_invalid": 3}},
		{name: "negative", body: `{"partialSuccess":{"rejectedSpans":-1}}`, status: 200, want: map[string]float64{"response_invalid": 3}},
		{name: "fractional", body: `{"partialSuccess":{"rejectedSpans":0.5}}`, status: 200, want: map[string]float64{"response_invalid": 3}},
		{name: "trailing_token", body: "{} {}", status: 200, want: map[string]float64{"response_invalid": 3}},
		{name: "empty", body: "", status: 200, want: map[string]float64{"response_invalid": 3}},
		{name: "json_null", body: "null", status: 200, want: map[string]float64{"response_invalid": 3}},
		{name: "json_unknown_key", body: `{"response":"sensitive"}`, status: 200, want: map[string]float64{"response_invalid": 3}},
		{name: "bad_json", body: "{", status: 200, want: map[string]float64{"response_invalid": 3}},
		{name: "not_200", body: "{}", status: 201, want: map[string]float64{"http_non_200": 3}},
		{name: "429_retry_hint_ignored", status: 429, want: map[string]float64{"http_non_200": 3}},
		{name: "500", status: 500, want: map[string]float64{"http_non_200": 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			stub := newJarvisLoopbackTraceStub(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				readJarvisTraceFixtureRequest(r)
				if tc.header != "" {
					w.Header().Set("X-Fixture-Oversize", tc.header)
				}
				if tc.status == http.StatusTooManyRequests {
					w.Header().Set("Retry-After", "0")
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}, nil)
			exporter := startJarvisTraceFixture(t, stub.URL+"/", "", jarvisTraceFixtureRoots(stub))
			before := jarvisTraceFixtureCounters(t)
			recordJarvisTraceFixtureEvents(exporter, 3)
			exporter.Close(t.Context())
			waitJarvisTraceDone(t, exporter)
			assertJarvisTraceDeltas(t, before, tc.want)
			if got := calls.Load(); got != 1 {
				t.Fatalf("collector calls = %d, want 1", got)
			}
		})
	}
}

func TestJarvisTraceRedirectIsNotFollowed(t *testing.T) {
	for _, tc := range []struct {
		name, location string
		status         int
		cross          bool
	}{
		{"same_host_301", "/unexpected", 301, false},
		{"same_host_302", "/unexpected", 302, false},
		{"malformed_location", "/%zz", 302, false},
		{"other_loopback_307", "/unexpected", 307, true},
		{"other_loopback_308", "/unexpected", 308, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var firstCalls, targetCalls, targetAuth, targetConnections atomic.Int32
			target := func(w http.ResponseWriter, r *http.Request) {
				targetCalls.Add(1)
				if r.Header.Get("Authorization") != "" || r.Header.Get("X-Api-Key") != "" {
					targetAuth.Add(1)
				}
				fmt.Fprint(w, "{}")
			}
			other := newJarvisLoopbackTraceStub(t, target, &targetConnections)
			requests := make(chan jarvisTraceFixtureRequest, 4)
			first := newJarvisLoopbackTraceStub(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/unexpected" {
					target(w, r)
					return
				}
				firstCalls.Add(1)
				requests <- readJarvisTraceFixtureRequest(r)
				location := tc.location
				if tc.cross {
					location = other.URL + location
				}
				w.Header().Set("Location", location)
				w.WriteHeader(tc.status)
			}, nil)
			exporter := startJarvisTraceFixture(t, first.URL, "Authorization: Bearer "+traceFixtureCredential, jarvisTraceFixtureRoots(first))
			before := jarvisTraceFixtureCounters(t)
			recordJarvisTraceFixtureEvents(exporter, 1)
			exporter.Close(t.Context())
			waitJarvisTraceDone(t, exporter)
			checkJarvisTraceWire(t, nextJarvisTraceRequest(t, requests, time.Second), "/v1/traces", "Authorization", "Bearer "+traceFixtureCredential, 1)
			assertJarvisTraceDeltas(t, before, map[string]float64{"redirect_rejected": 1})
			if firstCalls.Load() != 1 || targetCalls.Load() != 0 || targetAuth.Load() != 0 || targetConnections.Load() != 0 {
				t.Fatalf("redirect calls: first=%d target=%d auth=%d target TCP=%d", firstCalls.Load(), targetCalls.Load(), targetAuth.Load(), targetConnections.Load())
			}
		})
	}
}

func TestJarvisTraceTLSAndConnectionRefusalNoRetry(t *testing.T) {
	for _, name := range []string{"wrong_root", "connection_refused"} {
		t.Run(name, func(t *testing.T) {
			var connections, handlerCalls atomic.Int32
			stub := newJarvisLoopbackTraceStub(t, func(w http.ResponseWriter, r *http.Request) {
				handlerCalls.Add(1)
				fmt.Fprint(w, "{}")
			}, &connections)
			roots := func() (*x509.CertPool, error) { return x509.NewCertPool(), nil }
			if name == "connection_refused" {
				roots = jarvisTraceFixtureRoots(stub)
				stub.Close() // This locally allocated port now refuses loopback connections.
			}
			exporter := startJarvisTraceFixture(t, stub.URL, "", roots)
			before := jarvisTraceFixtureCounters(t)
			recordJarvisTraceFixtureEvents(exporter, 3)
			exporter.Close(t.Context())
			waitJarvisTraceDone(t, exporter)
			assertJarvisTraceDeltas(t, before, map[string]float64{"transport_error": 3})
			var wantConnections int32
			if name == "wrong_root" {
				wantConnections = 1
			}
			if handlerCalls.Load() != 0 || connections.Load() != wantConnections {
				t.Fatalf("untrusted TLS reached HTTP handler or retried: handlers=%d connections=%d", handlerCalls.Load(), connections.Load())
			}
		})
	}
}

func TestJarvisTraceTimeoutNoRetry(t *testing.T) {
	var calls atomic.Int32
	entered, exited := make(chan time.Time, 1), make(chan time.Time, 1)
	stub := newJarvisLoopbackTraceStub(t, func(_ http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		readJarvisTraceFixtureRequest(r)
		entered <- time.Now()
		select {
		case <-r.Context().Done():
		case <-time.After(4 * time.Second):
		}
		exited <- time.Now()
	}, nil)
	exporter := startJarvisTraceFixture(t, stub.URL, "", jarvisTraceFixtureRoots(stub))
	before := jarvisTraceFixtureCounters(t)
	start := time.Now()
	recordJarvisTraceFixtureEvents(exporter, 32)
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout fixture never received the full batch")
	}
	select {
	case end := <-exited:
		if elapsed := end.Sub(start); elapsed < 1300*time.Millisecond || elapsed > 1850*time.Millisecond {
			t.Fatalf("request budget observed = %s, want around 1.5s", elapsed)
		}
	case <-time.After(2300 * time.Millisecond):
		t.Fatal("timed out waiting for stub to observe request cancellation")
	}
	exporter.Close(t.Context())
	waitJarvisTraceDone(t, exporter)
	assertJarvisTraceDeltas(t, before, map[string]float64{"timeout": 32})
	if got := calls.Load(); got != 1 {
		t.Fatalf("collector calls after timeout = %d, want 1", got)
	}
}

func TestJarvisTraceTerminalPrivacyAndInvalidAdmission(t *testing.T) {
	const canary = "SLICE3_TRACE_PRIVATE_CANARY"
	var logged bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	requests := make(chan jarvisTraceFixtureRequest, 4)
	stub := newJarvisLoopbackTraceStub(t, func(w http.ResponseWriter, r *http.Request) {
		requests <- readJarvisTraceFixtureRequest(r)
		fmt.Fprintf(w, `{"partialSuccess":{"rejectedSpans":"0","errorMessage":"%s-collector"}}`, canary)
	}, nil)
	path := "/" + canary + "/v1/traces"
	exporter := startJarvisTraceFixture(t, stub.URL+path, "", jarvisTraceFixtureRoots(stub))
	before := jarvisTraceFixtureCounters(t)

	for _, mutate := range []func(*TraceEvent){
		func(e *TraceEvent) { e.Version = 2 },
		func(e *TraceEvent) { e.ModelCalls = 4 },
		func(e *TraceEvent) { e.AuthorityChecks = 9 },
		func(e *TraceEvent) { e.PlanningBucketMS = -1 },
		func(e *TraceEvent) { e.ProviderBucketMS = 60001 },
		func(e *TraceEvent) { e.Preflight = canary },
		func(e *TraceEvent) { e.ContextBinding = canary },
		func(e *TraceEvent) { e.ContextBlock = canary },
		func(e *TraceEvent) { e.Retrieval = canary },
		func(e *TraceEvent) { e.FirstAnswer = canary },
		func(e *TraceEvent) { e.Repair = canary },
		func(e *TraceEvent) { e.Decision = canary },
		func(e *TraceEvent) { e.Delivery = canary },
		func(e *TraceEvent) { e.Guard = canary },
	} {
		event := validJarvisTraceFixtureEvent()
		mutate(&event)
		exporter.TryRecord(event)
	}

	srv := &Server{jarvisTraceSink: exporter}
	observation := jarvisquery.ObservationV1{
		Version: 1, DecisionRoute: "model_b", DeliveryRoute: "safe_fallback", GuardCode: "entity_not_allowed",
		PlanningMS: 37, ProviderMS: 17, TemplateID: "platform_unknown", PreviousCardContext: "summary",
	}.WithQuestion("设备状态分布 " + canary)
	if !observation.Valid() || observation.PhraseKey != "status_distribution" {
		t.Fatal("canary must exercise a real versioned phrase and valid terminal observation")
	}
	turn := store.JarvisConsoleTurn{
		ID: canary, UserInput: canary, RunID: canary, DatasetID: canary, FeedbackValue: canary,
		Result: json.RawMessage(`{"answer":"` + canary + `"}`), Observation: &observation,
	}
	srv.recordJarvisTerminal(t.Context(), turn, jarvisquery.PlannerAudit{ModelName: canary})
	exporter.Close(t.Context())
	waitJarvisTraceDone(t, exporter)
	request := nextJarvisTraceRequest(t, requests, time.Second)
	spans := checkJarvisTraceWire(t, request, path, "", "", 1)
	checkJarvisTraceAttributes(t, spans[0]["attributes"], map[string]string{
		"jarvis.observation.version": "1", "jarvis.model_calls": "0", "jarvis.authority_checks": "0",
		"jarvis.planning_bucket_ms": "50", "jarvis.provider_bucket_ms": "25",
	}, map[string]string{"jarvis.decision": "model_b", "jarvis.delivery": "safe_fallback", "jarvis.guard": "entity_not_allowed"})
	assertJarvisTraceDeltas(t, before, map[string]float64{"invalid_event": 14, "sent": 1})

	for _, forbidden := range []string{canary, observation.PhraseKey, "设备状态分布", "phrase_key", "template_id", "platform_unknown",
		"previous_card_context", "feedback", "prompt_tokens", "planning_ms", "provider_ms", stub.URL} {
		if bytes.Contains(request.body, []byte(forbidden)) {
			t.Fatal("private terminal element appeared in OTLP JSON")
		}
	}
	if !bytes.Contains(logged.Bytes(), []byte("JARVIS_CONSOLE_OBSERVED")) || bytes.Contains(logged.Bytes(), []byte(canary)) ||
		bytes.Contains(logged.Bytes(), []byte(stub.URL)) || bytes.Contains(logged.Bytes(), []byte(traceFixtureCredential)) {
		t.Fatal("canary/setup/collector data leaked into logs, or existing terminal diagnostic was lost")
	}
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() == "jarvis_console_trace_export_total" || strings.Contains(family.String(), canary) {
			t.Fatal("private exporter data leaked into default/public registry")
		}
	}
}

func newStalledJarvisTraceFixture(tb testing.TB) (*jarvisTraceExporter, <-chan struct{}, *atomic.Int32) {
	tb.Helper()
	var calls atomic.Int32
	entered := make(chan struct{}, 32)
	stub := newJarvisLoopbackTraceStub(tb, func(_ http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		readJarvisTraceFixtureRequest(r)
		select {
		case entered <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-time.After(4 * time.Second):
		}
	}, nil)
	exporter := startJarvisTraceFixture(tb, stub.URL, "", jarvisTraceFixtureRoots(stub))
	recordJarvisTraceFixtureEvents(exporter, 32)
	awaitStalledJarvisTraceRequest(tb, entered)
	return exporter, entered, &calls
}

func awaitStalledJarvisTraceRequest(tb testing.TB, entered <-chan struct{}) {
	tb.Helper()
	select {
	case <-entered:
	case <-time.After(2500 * time.Millisecond):
		tb.Fatal("stalled trace fixture did not receive request")
	}
}

func jarvisTraceAdmissionP95(sink TraceSink, event TraceEvent, samples int) time.Duration {
	durations := make([]time.Duration, samples)
	for i := range durations {
		start := time.Now()
		sink.TryRecord(event)
		durations[i] = time.Since(start)
	}
	slices.Sort(durations)
	return durations[(samples*95+99)/100-1]
}

func TestJarvisTraceBackpressureAndLatency(t *testing.T) {
	const samples, saturation, allocationRuns = 4096, 512, 1000
	const p95Budget = time.Millisecond
	event := validJarvisTraceFixtureEvent()
	var disabled TraceSink = noopJarvisTraceSink{}
	noopP95 := jarvisTraceAdmissionP95(disabled, event, samples)
	exporter, _, calls := newStalledJarvisTraceFixture(t)
	recordJarvisTraceFixtureEvents(exporter, saturation)
	if got := len(exporter.queue); got != saturation || cap(exporter.queue) != saturation {
		t.Fatalf("at saturation queue len=%d cap=%d, want %d/%d", got, cap(exporter.queue), saturation, saturation)
	}

	before := jarvisTraceFixtureCounters(t)
	fullP95 := jarvisTraceAdmissionP95(exporter, event, samples)
	allocations := testing.AllocsPerRun(allocationRuns, func() { exporter.TryRecord(event) })
	assertJarvisTraceDeltas(t, before, map[string]float64{"dropped_full": samples + allocationRuns + 1})
	if calls.Load() != 1 || len(exporter.queue) != saturation || allocations != 0 {
		t.Fatalf("under backpressure: calls=%d queue=%d allocs=%v", calls.Load(), len(exporter.queue), allocations)
	}
	t.Logf("noop_p95=%s full_p95=%s delta_p95=%s budget=%s samples=%d", noopP95, fullP95, fullP95-noopP95, p95Budget, samples)
	if fullP95-noopP95 > p95Budget {
		t.Fatal("trace admission exceeded the disabled-to-full p95 budget")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	exporter.Close(ctx)
	waitJarvisTraceDone(t, exporter)
}

type jarvisTraceAdmissionBenchSink struct{ sink TraceSink }

func BenchmarkJarvisTraceAdmissionHotPath(b *testing.B) {
	event := validJarvisTraceFixtureEvent()
	run := func(b *testing.B, setup func() TraceSink) {
		// Keep interface dispatch in the disabled case, matching the live hook.
		target := jarvisTraceAdmissionBenchSink{sink: setup()}
		b.ReportAllocs()
		for b.Loop() {
			target.sink.TryRecord(event)
		}
	}
	b.Run("noop", func(b *testing.B) {
		run(b, func() TraceSink { return noopJarvisTraceSink{} })
	})
	b.Run("full", func(b *testing.B) {
		run(b, func() TraceSink {
			exporter, _, _ := newStalledJarvisTraceFixture(b)
			recordJarvisTraceFixtureEvents(exporter, 512)
			b.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
				defer cancel()
				exporter.Close(ctx)
			})
			return exporter
		})
	})
}

func TestJarvisTraceConcurrentCloseDrainsWithinBudget(t *testing.T) {
	before := jarvisTraceFixtureCounters(t)
	exporter, _, calls := newStalledJarvisTraceFixture(t)
	recordJarvisTraceFixtureEvents(exporter, 512)

	const workers, writes, late = 8, 1000, 17
	start := make(chan struct{})
	durations := make(chan time.Duration, workers)
	var producers, closers sync.WaitGroup
	for i := 0; i < workers; i++ {
		producers.Go(func() {
			<-start
			recordJarvisTraceFixtureEvents(exporter, writes)
		})
		closers.Go(func() {
			<-start
			began := time.Now()
			exporter.Close(context.Background())
			durations <- time.Since(began)
		})
	}
	close(start)
	producers.Wait()
	closers.Wait()
	waitJarvisTraceDone(t, exporter)
	var longest time.Duration
	for i := 0; i < workers; i++ {
		longest = max(longest, <-durations)
	}
	t.Logf("drain_max=%s budget=2s, recorded_attempts=%d", longest, 32+512+workers*writes+late)
	if longest > 2*time.Second {
		t.Fatalf("concurrent Close exceeded 2s drain budget: %s", longest)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("stalled fixture requests = %d, want initial timeout and then one cancelled batch", got)
	}
	recordJarvisTraceFixtureEvents(exporter, late)
	exporter.Close(t.Context())
	if len(exporter.queue) != 0 || calls.Load() != 2 {
		t.Fatal("post-close trace was queued or delivered")
	}
	outcomes := jarvisTraceFixtureCounters(t)
	shutdown, full := outcomes["dropped_shutdown"]-before["dropped_shutdown"], outcomes["dropped_full"]-before["dropped_full"]
	if shutdown < 512+late || shutdown+full != 512+workers*writes+late {
		t.Fatalf("accepted/discarded conservation failed: shutdown=%v full=%v", shutdown, full)
	}
	assertJarvisTraceDeltas(t, before, map[string]float64{"timeout": 32, "dropped_shutdown": shutdown, "dropped_full": full})
}

type jarvisTraceFixtureRoundTrip func(*http.Request) (*http.Response, error)

func (roundTrip jarvisTraceFixtureRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	return roundTrip(r)
}

type jarvisTraceFixtureBody struct {
	source *strings.Reader
	read   int
	closed bool
}

func (body *jarvisTraceFixtureBody) Read(p []byte) (int, error) {
	n, err := body.source.Read(p)
	body.read += n
	return n, err
}

func (body *jarvisTraceFixtureBody) Close() error {
	body.closed = true
	return nil
}

func TestJarvisTraceNoReplayCallbackAndBoundedBodyRead(t *testing.T) {
	body := &jarvisTraceFixtureBody{source: strings.NewReader("{}" + strings.Repeat(" ", 1<<20))}
	calls := 0
	exporter := &jarvisTraceExporter{
		endpoint: "https://127.0.0.1/v1/traces", // Intercepted by the in-memory transport.
		client: &http.Client{Transport: jarvisTraceFixtureRoundTrip(func(request *http.Request) (*http.Response, error) {
			defer request.Body.Close()
			calls++
			if request.GetBody != nil || request.Header.Get("Idempotency-Key") != "" || request.Header.Get("X-Idempotency-Key") != "" {
				t.Fatal("OTLP POST unexpectedly replayable")
			}
			return &http.Response{StatusCode: 200, Body: body}, nil
		})},
	}
	outcome, _ := exporter.sendBatch(t.Context(), []byte("{}"), 1)
	if outcome != jarvisTraceResponseInvalid || body.read != 4097 || !body.closed || calls != 1 {
		t.Fatalf("bounded read: outcome=%d read=%d closed=%t trips=%d", outcome, body.read, body.closed, calls)
	}
}

func TestJarvisTraceAlreadyCanceledCloseDoesNotStartDraining(t *testing.T) {
	before := jarvisTraceFixtureCounters(t)
	exporter, _, calls := newStalledJarvisTraceFixture(t)
	recordJarvisTraceFixtureEvents(exporter, 512)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	start := time.Now()
	exporter.Close(ctx)
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("already canceled Close is not prompt: %s", elapsed)
	}
	waitJarvisTraceDone(t, exporter)
	if calls.Load() != 1 || len(exporter.queue) != 0 {
		t.Fatalf("canceled Close started draining: calls=%d queue=%d", calls.Load(), len(exporter.queue))
	}
	assertJarvisTraceDeltas(t, before, map[string]float64{"dropped_shutdown": 32 + 512})
}

func TestJarvisTraceServerStartupRollbackJoinsWorker(t *testing.T) {
	var connections atomic.Int32
	stub := newJarvisLoopbackTraceStub(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "{}")
	}, &connections)
	t.Setenv(jarvisOTELEndpointEnv, stub.URL)
	t.Setenv(jarvisOTELAuthHeaderEnv, "")

	srv := NewServer(store.NewMockStore(), nil, "")
	srv.EnableJarvisAgentChat()
	t.Cleanup(func() { srv.CloseJarvisTrace(context.Background()) })
	exporter, ok := srv.currentJarvisTraceSink().(*jarvisTraceExporter)
	if !ok {
		t.Fatal("Agent startup did not construct an exporter")
	}
	t.Setenv(jarvisOTELEndpointEnv, "")
	srv.EnableJarvisAgentChat()
	if srv.currentJarvisTraceSink() != exporter {
		t.Fatal("repeated Agent startup replaced its exporter")
	}

	// Roll back before admitting requests, as when a later listener fails to bind.
	srv.StopJarvisTraceAdmissions()
	srv.DisableJarvisAgentChat()
	srv.CloseJarvisTrace(t.Context())
	select {
	case <-exporter.done:
	default:
		t.Fatal("startup rollback returned before the exporter worker stopped")
	}
	srv.CloseJarvisTrace(t.Context())
	srv.EnableJarvisAgentChat()
	if srv.jarvisAgentEnabled.Load() || connections.Load() != 0 {
		t.Fatal("rolled-back Agent reopened or contacted the collector")
	}
}

func TestJarvisTraceConfigurationNeverAppearsInAPIResponses(t *testing.T) {
	const canary = "TRACE_CONFIG_API_CANARY"
	var connections atomic.Int32
	stub := newJarvisLoopbackTraceStub(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "{}")
	}, &connections)
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(jarvisOTELAuthHeaderEnv, "X-Api-Key: "+traceFixtureCredential)
	mock := store.NewMockStore()
	const user = "trace-fixture-auditor"
	seedTestUser(t, mock, user, "synthetic-password", "admin")
	bearer, err := generateRawToken()
	if err != nil {
		t.Fatal(err)
	}
	cookie := strings.Repeat("a", 64)
	for _, digest := range []string{hashBearerToken(bearer), hashDashboardAuthToken(cookie)} {
		if err := mock.CreateToken(store.AuthToken{TokenHash: digest, UserID: "user-" + user, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	type apiProbe struct {
		path, required string
		status         int
		browserSession bool
	}
	probes := []apiProbe{
		{dashboardWhoamiPath, `"capabilities":`, http.StatusOK, true},
		{"/api/v1/auth/whoami", `"username":"trace-fixture-auditor"`, http.StatusOK, false},
		// The product monitor status is its routable health/state read surface;
		// the production router does not register generic /health or /healthz.
		{"/api/v1/ops/monitor/status", `"total":`, http.StatusOK, false},
		{"/health", "", http.StatusNotFound, false},
		{"/healthz", "", http.StatusNotFound, false},
	}
	makeHandler := func(enabled bool) http.Handler {
		srv := NewServer(mock, nil, "")
		srv.EnableUnifiedDashboard()
		srv.EnableJarvisAgentChat()
		t.Cleanup(func() { srv.CloseJarvisTrace(context.Background()) })
		if _, on := srv.currentJarvisTraceSink().(*jarvisTraceExporter); on != enabled {
			t.Fatal("API fixture did not exercise expected exporter runtime state")
		}
		return srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), mock))
	}
	get := func(handler http.Handler, probe apiProbe) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, probe.path, nil)
		if probe.browserSession {
			req.AddCookie(&http.Cookie{Name: dashboardAuthCookieName, Value: cookie})
			req.Header.Set("Sec-Fetch-Site", "same-origin")
		} else if probe.status == http.StatusOK {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != probe.status || !strings.Contains(res.Body.String(), probe.required) {
			t.Fatalf("%s API response code/fixture mismatch: %d (want %d)", probe.path, res.Code, probe.status)
		}
		return res
	}

	t.Setenv(jarvisOTELEndpointEnv, "")
	disabled := makeHandler(false)
	t.Setenv(jarvisOTELEndpointEnv, stub.URL+"/"+canary+"/v1/traces")
	enabled := makeHandler(true)
	for _, probe := range probes {
		baseline, active := get(disabled, probe), get(enabled, probe)
		if !bytes.Equal(baseline.Body.Bytes(), active.Body.Bytes()) {
			t.Fatalf("%s response changes when OTLP export is active", probe.path)
		}
		var headers bytes.Buffer
		if err := active.Result().Header.Write(&headers); err != nil {
			t.Fatal(err)
		}
		wire := strings.ToLower(headers.String() + active.Body.String())
		for _, forbidden := range []string{canary, traceFixtureCredential, stub.URL, "otel", "otlp", "exporter", "langfuse", "trace_export"} {
			if strings.Contains(wire, strings.ToLower(forbidden)) {
				t.Fatalf("%s exposes trace configuration or runtime state", probe.path)
			}
		}
	}
	if got := connections.Load(); got != 0 {
		t.Fatalf("health and identity reads contacted collector %d times", got)
	}
}
