package releasereview

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fixtureBytes(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestP103M1Manifest(t *testing.T) {
	dir := "../../release/p5-wp1/golden"
	raw := fixtureBytes(t, filepath.Join(dir, "catalog/release.manifest.json"))
	signature := fixtureBytes(t, filepath.Join(dir, "catalog/release.manifest.sig"))
	var pin struct{ Ed25519PublicKeyDer string }
	if err := json.Unmarshal(fixtureBytes(t, filepath.Join(dir, "trust.json")), &pin); err != nil {
		t.Fatal(err)
	}
	der, err := hex.DecodeString(pin.Ed25519PublicKeyDer)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	r := root{Scope: Scope{"offline", "synthetic", "candidate", "windows-x64"}, KeyID: "wp1-public-fixture",
		Public: pub.(ed25519.PublicKey), NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
	o := original{Reference: Reference{"wp1-synthetic", 1, digest(raw)}, Sequence: 2, Raw: raw, Signature: signature}
	view, err := verifyManifest(o, r, now)
	if err != nil || len(view.Objects) != 7 || view.Sequence != 2 {
		t.Fatalf("unexpected signed catalog: %+v %v", view, err)
	}
	for name, fn := range map[string]func(*original, *root, *time.Time){
		"sha mismatch": func(o *original, _ *root, _ *time.Time) { o.SHA = digest(nil) },
		"original changed": func(o *original, _ *root, _ *time.Time) {
			o.Raw = append(append([]byte{}, o.Raw...), ' ')
			o.SHA = digest(o.Raw)
		},
		"signature changed": func(o *original, _ *root, _ *time.Time) { o.Signature = make([]byte, 64) },
		"scope changed":     func(_ *original, r *root, _ *time.Time) { r.Scope.Tenant = "different" },
		"revision changed":  func(o *original, _ *root, _ *time.Time) { o.Revision++ },
		"expires exactly":   func(_ *original, _ *root, now *time.Time) { *now = now.Add(time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			o, r, now := o, r, now
			fn(&o, &r, &now)
			if _, err := verifyManifest(o, r, now); err == nil {
				t.Fatal("accepted invalid original")
			}
		})
	}
	var ambiguous wp1Manifest
	if decode([]byte(`{"schema":"a","Schema":"b"}`), &ambiguous) == nil {
		t.Fatal("duplicate case aliases")
	}
}

func parseTestKey(t *testing.T, raw []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("missing public PEM")
	}
	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return public.(ed25519.PublicKey)
}

func TestP103M3ArchivedReadback(t *testing.T) {
	dir := os.Getenv("DEVICEOPS_P103_M3_PUBLIC")
	if dir == "" {
		t.Skip("set DEVICEOPS_P103_M3_PUBLIC to read the sealed synthetic archive")
	}
	pemKey := func(role string) []byte {
		t.Helper()
		return parseTestKey(t, fixtureBytes(t, filepath.Join(dir, "inputs/test-roots", role+".pub.pem")))
	}
	var state struct {
		Events []struct {
			At                             int64
			Actor, Command, Code, Envelope string
		}
		Ops map[string]struct {
			ID, Plan, Batch, Device, EffectHash, ReceiptBody, HealthBody string
			Generation, Grant, Fence, EffectAt, ReceiptAt, HealthAt      int64
		}
	}
	if err := json.Unmarshal(fixtureBytes(t, filepath.Join(dir, "evidence/wp4-original-ledger.json")), &state); err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(state.Events[len(state.Events)-1].At)
	r := root{Scope: Scope{"lab", "tenant-fixture-a", "local-test", "on"}, KeyID: "test-publisher",
		Public: pemKey("publisher"), Edge: pemKey("edge"), Observer: pemKey("observer"),
		NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
	raw := fixtureBytes(t, filepath.Join(dir, "evidence/batchplans/local-canary.json"))
	o := original{Reference: Reference{"local-canary", 1, digest(raw)}, Raw: raw}
	for i, role := range []string{"forward", "rollback"} {
		raw := fixtureBytes(t, filepath.Join(dir, "evidence/test-catalog", role+".manifest.json"))
		sha := digest(raw)
		test := original{Reference: Reference{"m3-" + role + "-" + sha[:16], int64(i + 1), sha}, Raw: raw,
			Sequence: int64(i + 1), Signature: fixtureBytes(t, filepath.Join(dir, "evidence/test-catalog", role+".manifest.sig"))}
		entry, err := verifyManifest(test, r, now)
		if err != nil || entry.Role != role || len(entry.Objects) != 4 {
			t.Fatalf("archived %s manifest invalid: %v", role, err)
		}
	}
	unwrap := func(encoded string) []byte {
		t.Helper()
		b, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	claims := map[string]int64{}
	for _, e := range state.Events {
		if e.Command == "define" && e.Code == "DEFINED" {
			b := unwrap(e.Envelope)
			if body, ok := openEnvelope(b, r.Public, "publisher"); ok {
				var request struct {
					Command string
					RawPlan []byte
				}
				if decode(body, &request) == nil && digest(request.RawPlan) == o.SHA {
					o.Signature = b
				}
			}
		}
		if e.Command == "claim" && e.Code == "CLAIMED" {
			pub := pemKey(e.Actor)
			if body, ok := openEnvelope(unwrap(e.Envelope), pub, e.Actor); ok {
				var req struct {
					Command, Plan, Batch, Op string
					Fence                    int64
				}
				if decode(body, &req) == nil && req.Plan == o.ID {
					claims[req.Op] = e.At
				}
			}
		}
	}
	p, err := readPlan(o, r)
	if err != nil {
		t.Fatal(err)
	}
	var ops []operation
	for _, s := range state.Ops {
		if s.Plan == o.ID {
			ops = append(ops, operation{ID: s.ID, Plan: s.Plan, Batch: s.Batch, Target: s.Device,
				Generation: s.Generation, Grant: s.Grant, Fence: s.Fence, ClaimedAt: claims[s.ID], EffectAt: s.EffectAt,
				ReceiptAt: s.ReceiptAt, HealthAt: s.HealthAt, EffectSHA: s.EffectHash, Receipt: unwrap(s.ReceiptBody), Health: unwrap(s.HealthBody)})
		}
	}
	v := project(p, o.SHA, ops, r, now)
	for i, n := range []int{1, 3, 10} {
		b := v[i]
		t.Logf("%s: frozen %d, claim %d, effect %d, receipt %d, observed %d, healthy %d", b.ID, b.Frozen, b.Claimed, b.Effect, b.Receipts, b.Observed, b.Healthy)
		if b.Frozen != n || b.Claimed != n || b.Effect != n || b.Receipts != n || b.Observed != n || b.Healthy != n || b.State != "VERIFIED" {
			t.Fatalf("unexpected archived batch %+v", b)
		}
	}
}
