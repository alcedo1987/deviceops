package store

import "testing"

func TestEnrollmentMembershipShrinkNilAccumulator(t *testing.T) {
	before := map[string][]LabelValue{"synthetic-project": {{Key: "site", Value: "synthetic-site"}}}
	// A nil accumulator opts out before touching the database, even if a
	// previous path was provided by the caller.
	if err := recordEnrollmentMembershipShrink(t.Context(), nil, "synthetic-device", before, nil); err != nil {
		t.Fatalf("nil shrink accumulator: %v", err)
	}
}
