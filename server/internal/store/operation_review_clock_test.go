package store

import (
	"testing"
	"time"
)

// Exact inclusive expiry boundaries, without wall-clock sleeps.
func TestOperationReviewExactClockBoundaries(t *testing.T) {
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		kind   OperationKind
		mode   OperationMode
		window time.Duration
	}{
		{OperationReboot, OperationDirect, 5 * time.Minute}, {OperationConfig, OperationSelfConfirm, 5 * time.Minute},
		{OperationReboot, OperationDualReview, 30 * time.Minute}, {OperationConfig, OperationDualReview, 30 * time.Minute},
		{OperationRelease, OperationDualReview, 2 * time.Hour}, {OperationOTA, OperationDualReview, 2 * time.Hour},
	} {
		if got := operationReviewWindow(tc.kind, tc.mode); got != tc.window {
			t.Fatalf("%s %s: %v", tc.kind, tc.mode, got)
		}
		end := now.Add(tc.window)
		r := operationRecord{operationReceipt: operationReceipt{State: operationAwaitReview, ReviewExpiresAt: end, DispatchExpiresAt: end.Add(time.Minute)}}
		if operationExpiry(r, end.Add(-time.Microsecond)) != "" || operationExpiry(r, end) != "REVIEW_EXPIRED" {
			t.Fatal("review expiry boundary", tc)
		}
		r.State = operationQueued
		if operationExpiry(r, r.DispatchExpiresAt.Add(-time.Microsecond)) != "" || operationExpiry(r, r.DispatchExpiresAt) != "DISPATCH_EXPIRED" {
			t.Fatal("dispatch expiry boundary", tc)
		}
		// Session, maintenance window, and artifact availability each bound review.
		for i := 0; i < 3; i++ {
			deadlines := []time.Time{end.Add(time.Minute), end.Add(time.Minute), end.Add(time.Minute)}
			deadlines[i] = now.Add(time.Minute)
			if got := operationEarliest(end, deadlines...); !got.Equal(deadlines[i]) {
				t.Fatal("review cutoff bound", i, got)
			}
		}
	}
}
