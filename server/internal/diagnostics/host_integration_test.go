package diagnostics

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	d "github.com/QF1987/terminal-agent-go/gen/terminal_agent/diagnostics/v1"
	legacy "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"

	"github.com/QF1987/terminal-agent-go/internal/server"
	"github.com/QF1987/terminal-agent-go/internal/store"
	_ "github.com/lib/pq"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func assert(t *testing.T, b bool, s string) {
	t.Helper()
	if !b {
		t.Fatal(s)
	}
}

type identity struct {
	cert tls.Certificate
	sum  string
}

func testPKI(t *testing.T, dir string) (*tls.Config, *x509.CertPool, identity, identity) {
	t.Helper()
	now := time.Now()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic-wp2-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	must(t, e)
	ca, e = x509.ParseCertificate(der)
	must(t, e)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	must(t, os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	makeID := func(name string, serial int64, role x509.ExtKeyUsage) identity {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(t, e)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "synthetic-" + name},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{role}}
		if role == x509.ExtKeyUsageServerAuth {
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		b, e := x509.CreateCertificate(rand.Reader, leaf, ca, &k.PublicKey, key)
		must(t, e)
		cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})
		kb, e := x509.MarshalPKCS8PrivateKey(k)
		must(t, e)
		kp := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
		if role == x509.ExtKeyUsageClientAuth {
			must(t, os.WriteFile(filepath.Join(dir, name+".pem"), cert, 0600))
			must(t, os.WriteFile(filepath.Join(dir, name+".key"), kp, 0600))
		}
		c, e := tls.X509KeyPair(cert, kp)
		must(t, e)
		return identity{c, fmt.Sprintf("%x", sha256.Sum256(b))}
	}
	srv := makeID("server", 2, x509.ExtKeyUsageServerAuth)
	a := makeID("a", 3, x509.ExtKeyUsageClientAuth)
	b := makeID("b", 4, x509.ExtKeyUsageClientAuth)
	return &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, Certificates: []tls.Certificate{srv.cert}}, pool, a, b
}

type cppFrame struct {
	GRPC  int
	Ack   d.AckCode
	First int64
	Wire  string
}
type cppRun struct {
	Frames              []cppFrame
	Calls               int
	OpenProviderHandles int
}
type caseEvidence struct {
	ID         string      `json:"id"`
	Status     string      `json:"status"`
	Millis     float64     `json:"ms"`
	Frames     int         `json:"frames"`
	DBRows     int         `json:"ledgerRows"`
	RawDigests []string    `json:"rawDigests"`
	AckCodes   []d.AckCode `json:"ackCodes"`
	HTTPCode   int         `json:"httpCode"`
	ProbeCalls int         `json:"probeCalls"`
}

func netLayer(r *d.DiagnosticReport, l d.Layer) *d.LayerObservation {
	for _, o := range r.GetNetwork().GetObservations() {
		if o.Layer == l {
			return o
		}
	}
	return nil
}
func checkScenario(t *testing.T, id string, v View, reports []*d.DiagnosticReport, calls int, body []byte) {
	t.Helper()
	state := func(id string) d.PeripheralState {
		b := v.Report.Peripherals[id]
		if b == nil {
			return 0
		}
		p := &d.PeripheralItem{}
		must(t, protojson.Unmarshal(b, p))
		return p.State
	}
	if len(reports) == 0 {
		return
	}
	r := reports[len(reports)-1]
	if len(v.Report.Network) > 0 {
		n := &d.NetworkObservation{}
		must(t, protojson.Unmarshal(v.Report.Network, n))
		assert(t, proto.Equal(n, r.GetNetwork()), "C++ network report did not roundtrip through the HTTP view")
	}
	layer := func(l d.Layer, o d.Outcome, why d.Reason) {
		t.Helper()
		p := netLayer(r, l)
		assert(t, p != nil && p.Outcome == o && p.Reason == why, fmt.Sprintf("layer %d reason or outcome", l))
	}
	blocked := func(l d.Layer) { layer(l, d.Outcome_OUTCOME_NOT_RUN, d.Reason_REASON_UPSTREAM_UNAVAILABLE) }
	snap := func() {
		assert(t, bytes.Contains(v.Report.Snapshot, []byte(`"items": []`)) || bytes.Contains(v.Report.Snapshot, []byte(`"items":[]`)), "known empty list missing from API")
	}
	switch id {
	case "H01":
		snap()
		assert(t, v.Seq == 1 && v.Current, "initial snapshot")
	case "H02":
		assert(t, len(reports) == 3 && reports[1].GetPeripheralDelta().GetItem().GetState() == 1 && state("instance-a") == 2, "attached to ready")
	case "H03":
		assert(t, len(reports) == 3 && reports[1].GetPeripheralDelta().GetItem().GetState() == 3 && state("instance-a") == 2, "busy to ready")
	case "H04":
		assert(t, state("instance-a") == 4 && reports[1].GetPeripheralDelta().GetItem().GetEvidenceRef() != "", "degraded with evidence")
	case "H05":
		assert(t, reports[1].GetPeripheralDelta().GetItem().GetState() == 5 && len(v.Report.Peripherals) == 0, "detach and resnapshot")
	case "H06":
		assert(t, state("instance-a") == 5 && state("instance-b") == 1, "old instance detached and new instance attached")
	case "H07":
		assert(t, v.Seq == 2 && state("instance-a") == 1, "duplicate projection")
	case "H08":
		assert(t, v.Seq == 3 && state("instance-a") == 2, "older sequence changed projection")
	case "H09":
		assert(t, v.Seq == 4 && !v.NeedsSnapshot && state("instance-b") == 1, "resnapshot failed to replace projection")
	case "H10":
		assert(t, v.Boot == "boot-b" && state("instance-b") == 1 && state("instance-a") == 0, "old generation leaked into active view")
	case "H11":
		layer(d.Layer_LAYER_INTERFACE, 2, d.Reason_REASON_LINK_DOWN)
		blocked(d.Layer_LAYER_ROUTE)
	case "H12":
		layer(d.Layer_LAYER_ROUTE, 2, d.Reason_REASON_NO_ROUTE)
		blocked(d.Layer_LAYER_DNS)
	case "H13":
		assert(t, netLayer(r, d.Layer_LAYER_ROUTE).GetEvidenceRef() == "ev-00112233", "route provider target evidence")
	case "H14":
		layer(d.Layer_LAYER_DNS, 2, d.Reason_REASON_DNS_NXDOMAIN)
		blocked(d.Layer_LAYER_TCP)
		blocked(d.Layer_LAYER_TLS)
	case "H15":
		layer(d.Layer_LAYER_DNS, 7, d.Reason_REASON_DEADLINE)
		blocked(d.Layer_LAYER_TCP)
	case "H16":
		layer(d.Layer_LAYER_PROXY, 2, d.Reason_REASON_PROXY_REJECTED)
		blocked(d.Layer_LAYER_TCP)
	case "H17":
		layer(d.Layer_LAYER_VPN, 3, d.Reason_REASON_NO_EVIDENCE)
	case "H18":
		layer(d.Layer_LAYER_PORTAL, 3, d.Reason_REASON_PORTAL_SUSPECTED)
	case "H19":
		layer(d.Layer_LAYER_TCP, 2, d.Reason_REASON_CONNECTION_REFUSED)
		blocked(d.Layer_LAYER_TLS)
	case "H20":
		layer(d.Layer_LAYER_TCP, 7, d.Reason_REASON_DEADLINE)
		blocked(d.Layer_LAYER_TLS)
	case "H21":
		assert(t, len(reports) == 2 && netLayer(reports[0], d.Layer_LAYER_TLS).GetReason() == d.Reason_REASON_TLS_TRUST, "TLS trust and name faults collapsed")
		layer(d.Layer_LAYER_TLS, 2, d.Reason_REASON_TLS_NAME)
	case "H22":
		layer(d.Layer_LAYER_TLS, 1, 0)
		layer(d.Layer_LAYER_CONTROL, 2, d.Reason_REASON_CONTROL_REJECTED)
	case "H23":
		assert(t, v.Current && calls == 10 && r.GetNetwork().GetOutcome() == 1 && r.GetNetwork().GetPathGeneration() == "path-a", "healthy fresh path")
		layer(d.Layer_LAYER_TARGET_APPLICATION, 1, 0)
	case "H24":
		assert(t, r.GetNetwork().GetOutcome() == 3 && r.GetNetwork().GetReason() == d.Reason_REASON_PATH_CHANGED && len(r.GetNetwork().GetObservations()) == 1, "mixed path promoted")
	case "H25":
		assert(t, len(reports) == 2 && reports[0].GetNetwork().GetPathGeneration() == "path-a" && r.GetNetwork().GetPathGeneration() == "path-b", "sleep wake generation")
	case "H26":
		assert(t, len(reports) == 2 && r.GetSampleUnixMs()-reports[0].GetSampleUnixMs() == 30000 && v.Current, "wall rollback")
	case "H27":
		assert(t, !v.Current && v.Sampled != nil && v.Received-*v.Sampled >= TTLMillis, "old sample became current after ingest")
	case "H29", "H30":
		assert(t, v.Seq == 1 && len(reports) == 1, "duplicate or conflict changed projection")
	case "H32", "H33":
		assert(t, !bytes.Contains(v.Report.Snapshot, []byte("observed")) && len(v.Report.Peripherals) == 0, "failure represented as empty observed")
		expected := d.Outcome_OUTCOME_PERMISSION_DENIED
		if id == "H33" {
			expected = d.Outcome_OUTCOME_UNSUPPORTED
		}
		assert(t, r.GetPeripheralSnapshot().GetOutcome() == expected, "provider failure reason")
	case "H36":
		snap()
		assert(t, r.GetNetwork().Metered != nil && !r.GetNetwork().GetMetered() && r.GetNetwork().Observations[0].ElapsedMs != nil &&
			(bytes.Contains(v.Report.Network, []byte(`"metered": false`)) || bytes.Contains(v.Report.Network, []byte(`"metered":false`))), "explicit false/zero lost")
	case "H39":
		assert(t, state("instance-a") == 1 && !bytes.Contains(body, []byte("raw-credential")) && !bytes.Contains(body, []byte("private")), "sensitive or unknown content projected")
	case "H40":
		assert(t, len(reports) == 1 && r.GetNetwork().GetOutcome() == 3 && r.GetNetwork().GetReason() == d.Reason_REASON_CANCELLED && calls == 3, "cancel did not produce one terminal report")
	}
}

func TestHostLockedScenarios(t *testing.T) {
	fixture, dsn, runner, out := os.Getenv("S3_SCENARIOS"), os.Getenv("S3_PG_DSN"), os.Getenv("S3_CPP_RUNNER"), os.Getenv("S3_RESULTS")
	if fixture == "" && dsn == "" && runner == "" && out == "" {
		t.Skip("use isolated WP2 integration runner")
	}
	assert(t, fixture != "" && strings.HasPrefix(dsn, "host=/private/tmp/deviceops-s3-wp2.") && runner != "" && out != "", "incomplete or nonlocal fixture")
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	db, e := sql.Open("postgres", dsn)
	must(t, e)
	defer db.Close()
	must(t, Migrate(ctx, db))
	must(t, Migrate(ctx, db)) // migrations are restart-safe
	certDir := t.TempDir()
	cfg, pool, a, b := testPKI(t, certDir)
	var catalog struct {
		Host []struct {
			ID     string
			Status string
		}
	}
	doc, e := os.ReadFile(fixture)
	must(t, e)
	must(t, json.Unmarshal(doc, &catalog))
	assert(t, len(catalog.Host) == 40, "locked catalog size")
	profiles := map[ProfileKey]Profile{}
	for i, h := range catalog.Host {
		assert(t, h.ID == fmt.Sprintf("H%02d", i+1) && h.Status == "NOT_RUN", "unexpected scenario manifest")
		profiles[ProfileKey{"tenant-a", "device-a", h.ID, "profile-a"}] = Profile{Revision: 1, Targets: map[string]bool{"target-a": true}, Classes: map[string]bool{"class-a": true},
			Active: true, Readiness: true, Occupancy: true, Synthetic: true}
	}
	service := New(db, map[string]Grant{a.sum: {"tenant-a", "device-a", true, true}, b.sum: {"tenant-b", "device-b", true, true}}, profiles)
	base := time.Now().UnixMilli()
	service.now = func() time.Time { return time.UnixMilli(base + 40000) }
	gs, e := service.GRPC(cfg)
	must(t, e)
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	must(t, e)
	defer l.Close()
	go gs.Serve(l)
	defer gs.Stop()
	old := grpc.NewServer(grpc.Creds(credentials.NewTLS(cfg.Clone())))
	legacyStore := store.NewMockStore()
	devices, e := legacyStore.ListDevices(device.DeviceFilters{})
	must(t, e)
	assert(t, len(devices) > 0, "legacy fixture device")
	server.RegisterServices(old, legacyStore, server.NewConnectionManager())
	oldL, e := net.Listen("tcp4", "127.0.0.1:0")
	must(t, e)
	defer oldL.Close()
	go old.Serve(oldL)
	defer old.Stop()
	api := httptest.NewUnstartedServer(service.HTTP())
	api.TLS = cfg.Clone()
	api.StartTLS()
	defer api.Close()
	client := func(id identity) *http.Client {
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{id.cert}, MinVersion: tls.VersionTLS12}}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 3 * time.Second}
	}
	reader, wrong := client(a), client(b)
	get := func(t *testing.T, c *http.Client, id string) (int, []byte) {
		t.Helper()
		r, e := c.Get(api.URL + "/api/v1/diagnostics/tenant-a/device-a/" + id)
		must(t, e)
		defer r.Body.Close()
		body, e := io.ReadAll(r.Body)
		must(t, e)
		return r.StatusCode, body
	}
	evidence := []caseEvidence{}
	for _, caseDef := range catalog.Host {
		id := caseDef.ID
		t.Run(id, func(t *testing.T) {
			since := time.Now()
			work := t.TempDir()
			wall := base
			if id == "H27" {
				wall -= TTLMillis + 1
			}
			cmd := exec.CommandContext(ctx, runner, fixture, id, l.Addr().String(), oldL.Addr().String(), certDir, work, strconv.FormatInt(wall, 10))
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			raw, e := cmd.Output()
			if e != nil {
				t.Fatalf("C++ fixture: %v %s", e, stderr.String())
			}
			var cpp cppRun
			must(t, json.Unmarshal(raw, &cpp))
			assert(t, cpp.OpenProviderHandles == 0, "provider handles outstanding")
			if id == "H28" || id == "H31" {
				entries, e := os.ReadDir(work)
				must(t, e)
				assert(t, len(entries) == 0, "disk outbox not drained in fixture")
			}
			if id == "H34" || id == "H38" {
				assert(t, cpp.Calls == 0, "out-of-scope probe issued")
			}
			reports := []*d.DiagnosticReport{}
			digests := []string{}
			acks := []d.AckCode{}
			var committed int
			for _, f := range cpp.Frames {
				b, e := hex.DecodeString(f.Wire)
				must(t, e)
				m := &d.DiagnosticReport{}
				must(t, proto.Unmarshal(b, m))
				sum := fmt.Sprintf("%x", sha256.Sum256(b))
				acks = append(acks, f.Ack)
				switch f.Ack {
				case d.AckCode_ACK_CODE_COMMITTED, d.AckCode_ACK_CODE_DUPLICATE:
					var digest string
					var first int64
					must(t, db.QueryRowContext(ctx, "SELECT digest,received FROM diag_ledger_v1 WHERE tenant='tenant-a' AND device='device-a' AND provider=$1 AND boot=$2 AND session_id=$3 AND seq=$4", id, m.BootId, m.AgentSession, m.Seq).Scan(&digest, &first))
					assert(t, digest == sum && first == f.First, "raw frame SHA or first timestamp mismatched")
					if f.Ack == d.AckCode_ACK_CODE_COMMITTED {
						committed++
						reports = append(reports, m)
						digests = append(digests, sum)
					}
				case d.AckCode_ACK_CODE_CONFLICT:
					var rows int
					must(t, db.QueryRowContext(ctx, "SELECT count(*) FROM diag_conflict_v1 WHERE provider=$1 AND digest=$2", id, sum).Scan(&rows))
					assert(t, rows == 1, "conflict digest missing")
				}
			}
			var count int
			must(t, db.QueryRowContext(ctx, "SELECT count(*) FROM diag_ledger_v1 WHERE provider=$1", id).Scan(&count))
			assert(t, count == committed, "unexpected ledger mutation")
			httpStatus, body := get(t, reader, id)
			if committed > 0 {
				assert(t, httpStatus == http.StatusOK, "API did not see persisted report")
				var v View
				must(t, json.Unmarshal(body, &v))
				checkScenario(t, id, v, reports, cpp.Calls, body)
			} else {
				assert(t, httpStatus == http.StatusNotFound, "uncommitted report entered API")
			}
			if id == "H37" {
				code, _ := get(t, wrong, "H01")
				assert(t, code == http.StatusForbidden && count == 0, "cross tenant allowed")
			}
			if id == "H35" {
				c, e := grpc.NewClient(oldL.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool, Certificates: []tls.Certificate{a.cert}, MinVersion: tls.VersionTLS12})))
				must(t, e)
				defer c.Close()
				ack, e := legacy.NewDeviceServiceClient(c).ReportStatus(ctx, &legacy.StatusReport{DeviceId: devices[0].ID, Status: "online"})
				must(t, e)
				assert(t, ack.GetAccepted(), "legacy telemetry stopped")
			}
			evidence = append(evidence, caseEvidence{id, "PASS", float64(time.Since(since).Microseconds()) / 1000, len(cpp.Frames), count, digests, acks, httpStatus, cpp.Calls})
		})
	}
	if t.Failed() {
		return
	}
	assert(t, len(evidence) == 40, "not all cases passed")
	bytes, e := json.MarshalIndent(map[string]any{"cases": evidence, "integrationMs": float64(time.Since(started).Microseconds()) / 1000,
		"transport": "C++ gRPC TLS → Go → isolated PostgreSQL → HTTPS", "storage": "PostgreSQL", "bind": "127.0.0.1"}, "", "  ")
	must(t, e)
	must(t, os.WriteFile(out, append(bytes, '\n'), 0600))
}
