package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

type moleWorkerFixture struct {
	jarvisAgentWorkerStore
	moleReads int
}

func (f *moleWorkerFixture) ReadJarvisAgentTool(_ context.Context, _ string, _ store.JarvisAgentLease, tool string, _ json.RawMessage) (store.JarvisAgentToolResult, error) {
	return store.JarvisAgentToolResult{Tool: tool, DeviceID: "fixture-device", Summary: "FIXTURE",
		Facts: []store.JarvisAgentToolFact{}, EvidenceRefs: []string{}}, nil
}

func (f *moleWorkerFixture) ReadJarvisAgentToolWithMole(ctx context.Context, worker string, lease store.JarvisAgentLease, tool string, args json.RawMessage, policy store.MolePolicy) (store.JarvisAgentToolResult, error) {
	if policy.AllowedPeripheralMask != 5 {
		return store.JarvisAgentToolResult{}, store.ErrJarvisAgentInvalid
	}
	f.moleReads++
	result, err := f.ReadJarvisAgentTool(ctx, worker, lease, tool, args)
	result.MoleSummary = &store.MoleSummary{HealthGrade: "healthy", Freshness: "fresh", ReasonCodes: []string{}}
	return result, err
}

func TestMoleWorkerOptionalProjectionRequiresBothStaticGates(t *testing.T) {
	now := time.Now()
	leaf := &x509.Certificate{Raw: []byte("synthetic mole worker leaf"), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute)}
	digest := sha256.Sum256(leaf.Raw)
	for _, tc := range []struct {
		name, tool     string
		rollout, grant bool
		wantMole       bool
	}{
		{"default off", "device_status", false, false, false},
		{"rollout only", "device_status", true, false, false},
		{"grant only", "device_status", false, true, false},
		{"both gates", "device_status", true, true, true},
		{"different tool", "device_alerts", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &moleWorkerFixture{}
			grant := JarvisAgentWorkerGrant{Worker: "fixture-worker", Tenants: []string{JarvisAgentWorkerQueue}, MoleSummaryV1: tc.grant}
			handler := newJarvisAgentWorkerHandler(fake, map[string]JarvisAgentWorkerGrant{hex.EncodeToString(digest[:]): grant},
				JarvisAgentWorkerOptions{MoleSummaryV1: tc.rollout, MolePeripheralMask: 5})
			wire, err := json.Marshal(map[string]any{
				"lease": store.JarvisAgentLease{Tenant: JarvisAgentWorkerQueue,
					Parent: agentTestThread, Operation: agentTestRun, Generation: 1,
					Epoch: strings.Repeat("a", 32), Fence: 1, EventSHA: strings.Repeat("b", 64)},
				"tool": tc.tool, "args": map[string]string{"device_id": "fixture-device"},
			})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodPost, jarvisAgentWorkerRoot+"tool-read", strings.NewReader(string(wire)))
			r.RemoteAddr = "127.0.0.1:8500"
			r.TLS = &tls.ConnectionState{HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{{leaf}}, PeerCertificates: []*x509.Certificate{leaf}}
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			var outer map[string]json.RawMessage
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &outer) != nil {
				t.Fatalf("unexpected worker response: %d %s", w.Code, w.Body)
			}
			if tc.wantMole {
				if len(outer) != 6 || fake.moleReads != 1 ||
					!exactJarvisAgentJSON(outer["mole_summary"], "health_grade", "freshness", "reason_codes") {
					t.Fatalf("invalid optional projection: %s", w.Body)
				}
			} else if len(outer) != 5 || fake.moleReads != 0 || outer["mole_summary"] != nil {
				t.Fatalf("changed old projection: %s", w.Body)
			}
		})
	}
}
