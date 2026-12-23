package store

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestJarvisActionDraftFreezeOriginals(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 0, 0, 1, 123456900, time.FixedZone("fixture", 8*3600))
	target := JarvisActionDraftTarget{
		DeviceID: "fixture-device", DisplayName: "Fixture Device", Platform: "linux", ProjectID: "fixture-project",
		OrgNodeID: strings.Repeat("a", 64), EnrollmentID: "42", EnrollmentGeneration: t0.UTC().Truncate(time.Microsecond),
	}
	d := JarvisActionDraft{ID: uuid.NewString(), SchemaVersion: 1, Risk: "R1", Action: JarvisDraftControlledReboot, Target: target}
	if err := freezeJarvisDraftOriginals(&d, t0); err != nil {
		t.Fatal(err)
	}
	if d.FrozenAt.Location() != time.UTC || d.FrozenAt.Nanosecond() != 123456000 ||
		d.ExpiresAt.Sub(d.FrozenAt) != 5*time.Minute || d.ProposalExpiresAt.Sub(d.FrozenAt) != 7*time.Minute ||
		!validJarvisActionDraftOriginals(d) {
		t.Fatalf("invalid frozen original, T0=%v confirmation=%v proposal=%v", d.FrozenAt, d.ExpiresAt, d.ProposalExpiresAt)
	}
	d.State = jarvisDraftDrafted
	if jarvisDraftHasExpired(d, d.FrozenAt.Add(4*time.Minute+55*time.Second)) ||
		!jarvisDraftHasExpired(d, d.FrozenAt.Add(5*time.Minute)) {
		t.Fatal("invalid confirmation TTL boundary")
	}
	var snapshot jarvisActionDraftPreview
	if err := json.Unmarshal(d.Snapshot, &snapshot); err != nil || snapshot.Parameters.Force ||
		snapshot.ProposalSHA256 != jarvisDigest(snapshot.Proposal) || string(snapshot.Proposal) != string(d.Proposal) {
		t.Fatal("preview does not contain the exact controlled recovery original")
	}
	d.Proposal[0] ^= 1
	if validJarvisActionDraftOriginals(d) {
		t.Fatal("accepted modified recovery original")
	}
}
