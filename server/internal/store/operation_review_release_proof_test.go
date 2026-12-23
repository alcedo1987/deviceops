package store

import (
	"encoding/json"
	"testing"
)

func TestOperationReviewReleaseProofRevisionPrecision(t *testing.T) {
	const task = "11000000-0000-4000-8000-000000000001"
	const batch = "11000000-0000-4000-8000-000000000002"
	source := func(timestamp string) OperationInput {
		input, err := json.Marshal(map[string]string{"batch_id": batch, "device_id": "synthetic-release-device", "revision": timestamp})
		if err != nil {
			t.Fatal(err)
		}
		return OperationInput{Verb: OperationReleaseAttend, ObjectID: task, DeviceIDs: []string{"synthetic-release-device"}, Input: input}
	}
	proof := source("2030-01-02T02:00:00.123456Z")
	if !source("2030-01-02T10:00:00.123456+08:00").MatchesProofInput(proof) {
		t.Fatal("same microsecond revision with a different timezone must match the signed preview")
	}
	if source("2030-01-02T10:00:00.123457+08:00").MatchesProofInput(proof) ||
		source("2030-01-02T10:00:00.123+08:00").MatchesProofInput(proof) {
		t.Fatal("new or rounded device row revisions must not match the signed preview")
	}
	mismatch := source("2030-01-02T10:00:00.123456+08:00")
	mismatch.DeviceIDs = []string{"different-synthetic-device"}
	if mismatch.MatchesProofInput(proof) {
		t.Fatal("valid revision must not authorize different targets")
	}
}
