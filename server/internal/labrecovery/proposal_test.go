package labrecovery

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestReadProposalBindsExactDisplayEvidence(t *testing.T) {
	const valid = `{"schema":"deviceops.lab.proposal-receipt.v1","status":"PASS","eventId":"test-event","proposal":{"diagnosis":"process unavailable","rationale":"fixture","evidenceRefs":["fixture-health"],"recommendedAction":"restart_demo_after_approval","state":"PROPOSAL_ONLY","requiresHumanApproval":true}}`
	hash := func(raw string) string {
		digest := sha256.Sum256([]byte(raw))
		return hex.EncodeToString(digest[:])
	}
	for _, tc := range []struct {
		name   string
		raw    string
		digest string
		event  string
		pass   bool
	}{
		{"exact UTF-8 bytes", valid + "\n", hash(valid + "\n"), "test-event", true},
		{"same content changed bytes", valid + "\n", hash(valid), "test-event", false},
		{"case-insensitive duplicate key", strings.Replace(valid, `"diagnosis":`, `"Diagnosis":"changed","diagnosis":`, 1), "", "test-event", false},
		{"worker cannot mark approved", strings.Replace(valid, "PROPOSAL_ONLY", "APPROVED", 1), "", "test-event", false},
		{"requires human approval", strings.Replace(valid, ":true", ":false", 1), "", "test-event", false},
		{"unknown evidence", strings.Replace(valid, "fixture-health", "outside-fixture", 1), "", "test-event", false},
		{"different event", valid, "", "test-other", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			digest := tc.digest
			if digest == "" {
				digest = hash(tc.raw)
			}
			got, err := ReadProposal([]byte(tc.raw), tc.event, Restart, digest)
			if (err == nil) != tc.pass {
				t.Fatalf("ReadProposal: %v, %v", got, err)
			}
			if tc.pass && (got.Diagnosis != "process unavailable" || len(got.EvidenceRefs) != 1) {
				t.Fatalf("wrong rendered evidence: %v", got)
			}
		})
	}
}
