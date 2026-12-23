package store

import (
	"context"
	"testing"
	"time"
)

func TestP2PStatsAggregatesPathsHitRateLabelsAndExcludesSeedBatches(t *testing.T) {
	now := time.Date(2026, 6, 11, 12, 0, 0, 0, time.UTC)
	s := NewMockStore()
	s.releaseBatches = []ReleaseBatch{
		{BatchID: "business-1", IsSeedBatch: false},
		{BatchID: "seed-1", IsSeedBatch: true},
	}
	mustUpsertTestLabel(t, s, "site")
	mustUpsertTestDeviceLabel(t, s, "DEV-001", "site", "hospital-a")
	mustUpsertTestDeviceLabel(t, s, "DEV-002", "site", "hospital-a")
	mustUpsertTestDeviceLabel(t, s, "DEV-003", "site", "hospital-b")
	mustUpsertTestDeviceLabel(t, s, "DEV-004", "site", "hospital-a")
	s.batchDevices = []ReleaseBatchDevice{
		{BatchID: "business-1", DeviceID: "DEV-001", Status: "downloaded", CompletionPath: "P2P_PRIMARY", DownloadedBytes: 1000, PeerBytes: 700, WebSeedBytes: 300, UpdatedAt: now.Add(-30 * time.Minute)},
		{BatchID: "business-1", DeviceID: "DEV-002", Status: "installed", CompletionPath: "WEB_SEED_PRIMARY", DownloadedBytes: 2000, PeerBytes: 0, WebSeedBytes: 2000, UpdatedAt: now.Add(-20 * time.Minute)},
		{BatchID: "business-1", DeviceID: "DEV-003", Status: "downloaded", CompletionPath: "HTTP_FALLBACK_STALL", DownloadedBytes: 3000, PeerBytes: 100, WebSeedBytes: 500, UpdatedAt: now.Add(-10 * time.Minute)},
		{BatchID: "business-1", DeviceID: "DEV-004", Status: "download_failed", CompletionPath: "P2P_PRIMARY", DownloadedBytes: 4000, UpdatedAt: now.Add(-5 * time.Minute)},
		{BatchID: "seed-1", DeviceID: "DEV-001", Status: "downloaded", CompletionPath: "P2P_PRIMARY", DownloadedBytes: 9000, PeerBytes: 9000, UpdatedAt: now.Add(-1 * time.Minute)},
	}

	stats, err := s.GetP2PStats(context.Background(), P2PStatsQuery{
		From:          now.Add(-time.Hour),
		To:            now,
		LabelSelector: map[string]string{"site": "hospital-a"},
	})
	if err != nil {
		t.Fatalf("GetP2PStats() error = %v", err)
	}
	if stats.TotalCompleted != 2 {
		t.Fatalf("TotalCompleted = %d, want 2", stats.TotalCompleted)
	}
	if stats.P2PHitRate != 0.5 {
		t.Fatalf("P2PHitRate = %.2f, want 0.50", stats.P2PHitRate)
	}
	if !stats.SavedBytesEstimate.Estimate || stats.SavedBytesEstimate.Bytes != 1000 {
		t.Fatalf("SavedBytesEstimate = %+v, want estimate=true bytes=1000", stats.SavedBytesEstimate)
	}
	if stats.SavedBytesExact.Estimate || stats.SavedBytesExact.Bytes != 700 {
		t.Fatalf("SavedBytesExact = %+v, want estimate=false bytes=700", stats.SavedBytesExact)
	}
	got := pathStatsMap(stats.Paths)
	if got["p2p_primary"].Count != 1 || got["p2p_primary"].DownloadedBytes != 1000 ||
		got["p2p_primary"].PeerBytes != 700 || got["p2p_primary"].WebSeedBytes != 300 {
		t.Fatalf("p2p_primary stats = %+v, want count=1 bytes=1000 peer=700 web=300", got["p2p_primary"])
	}
	if got["web_seed_primary"].Count != 1 || got["web_seed_primary"].DownloadedBytes != 2000 ||
		got["web_seed_primary"].PeerBytes != 0 || got["web_seed_primary"].WebSeedBytes != 2000 {
		t.Fatalf("web_seed_primary stats = %+v, want count=1 bytes=2000 peer=0 web=2000", got["web_seed_primary"])
	}
	if _, ok := got["http_fallback_stall"]; ok {
		t.Fatalf("label filter leaked hospital-b path: %+v", got["http_fallback_stall"])
	}
}

func TestP2PStatsEmptyWindowKeepsEstimateMarker(t *testing.T) {
	now := time.Date(2026, 6, 11, 12, 0, 0, 0, time.UTC)
	s := NewMockStore()
	s.releaseBatches = []ReleaseBatch{{BatchID: "business-1"}}
	s.batchDevices = []ReleaseBatchDevice{{
		BatchID: "business-1", DeviceID: "DEV-001", Status: "downloaded", CompletionPath: "P2P_PRIMARY", DownloadedBytes: 1000, UpdatedAt: now.Add(-2 * time.Hour),
	}}

	stats, err := s.GetP2PStats(context.Background(), P2PStatsQuery{From: now.Add(-time.Hour), To: now})
	if err != nil {
		t.Fatalf("GetP2PStats() error = %v", err)
	}
	if stats.TotalCompleted != 0 || stats.P2PHitRate != 0 || len(stats.Paths) != 0 {
		t.Fatalf("empty stats = %+v, want zero totals", stats)
	}
	if !stats.SavedBytesEstimate.Estimate {
		t.Fatalf("estimate marker = false, want true")
	}
}

func mustUpsertTestLabel(t *testing.T, s *MockStore, key string) {
	t.Helper()
	if err := s.UpsertLabelKey(context.Background(), LabelKey{Key: key, Kind: LabelKindDimension}); err != nil {
		t.Fatalf("UpsertLabelKey(%s): %v", key, err)
	}
}

func mustUpsertTestDeviceLabel(t *testing.T, s *MockStore, deviceID, key, value string) {
	t.Helper()
	if err := s.UpsertDeviceLabel(context.Background(), DeviceLabel{DeviceID: deviceID, Key: key, Value: value}); err != nil {
		t.Fatalf("UpsertDeviceLabel(%s,%s=%s): %v", deviceID, key, value, err)
	}
}

func pathStatsMap(paths []P2PCompletionPathStat) map[string]P2PCompletionPathStat {
	out := map[string]P2PCompletionPathStat{}
	for _, path := range paths {
		out[path.Path] = path
	}
	return out
}

func TestP2PStatsGrantUnionConstrainsCompletionAndCellularGuard(t *testing.T) {
	now := time.Now()
	s := NewMockStore()
	s.releaseBatches = []ReleaseBatch{{BatchID: "business"}, {BatchID: "seed", IsSeedBatch: true}}
	mustUpsertTestLabel(t, s, "partition")
	mustUpsertTestLabel(t, s, "site")
	for _, d := range []struct {
		id, partition, site, path       string
		downloaded, peer, web, cellular int64
	}{
		{"DEV-001", "a", "alpha", "p2p_primary", 100, 80, 20, 17},
		{"DEV-002", "b", "beta", "http_fallback", 900, 50, 40, 319},
		{"DEV-003", "b", "alpha", "p2p_primary", 120, 11, 3, 22},
	} {
		mustUpsertTestDeviceLabel(t, s, d.id, "partition", d.partition)
		mustUpsertTestDeviceLabel(t, s, d.id, "site", d.site)
		s.batchDevices = append(s.batchDevices, ReleaseBatchDevice{
			DeviceID: d.id, BatchID: "business", Status: "downloaded", CompletionPath: d.path,
			DownloadedBytes: d.downloaded, PeerBytes: d.peer, WebSeedBytes: d.web, UpdatedAt: now,
		})
		if _, err := s.AccumulateDeviceP2PUpload(t.Context(), d.id, d.cellular, d.cellular); err != nil {
			t.Fatal(err)
		}
	}
	s.batchDevices = append(s.batchDevices, ReleaseBatchDevice{DeviceID: "DEV-001", BatchID: "seed",
		Status: "installed", CompletionPath: "p2p_primary", PeerBytes: 998, UpdatedAt: now})
	a := UserLabelGrant{Key: "partition", Value: "a"}
	b := UserLabelGrant{Key: "partition", Value: "b"}
	alpha := UserLabelGrant{Key: "site", Value: "alpha"}
	for _, tc := range []struct {
		name                          string
		grants                        []UserLabelGrant
		labels                        map[string]string
		count                         int
		peer, estimate, cellularBytes int64
	}{
		{"restricted", []UserLabelGrant{a}, nil, 1, 80, 100, 17},
		{"multi-scope", []UserLabelGrant{a, b}, nil, 3, 141, 220, 358},
		{"union-overlap-and-explicit-filter", []UserLabelGrant{a, b, alpha}, map[string]string{"site": "alpha"}, 2, 91, 220, 39},
		{"wildcard", []UserLabelGrant{{Key: "site"}}, map[string]string{"site": "beta"}, 1, 50, 0, 319},
		{"empty", []UserLabelGrant{}, nil, 0, 0, 0, 0},
		{"no-matching-devices", []UserLabelGrant{{Key: "partition", Value: "c"}}, nil, 0, 0, 0, 0},
		{"global", nil, nil, 3, 141, 220, 358},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stats, err := s.GetP2PStats(t.Context(), P2PStatsQuery{
				From: now.Add(-time.Hour), To: now.Add(time.Hour), LabelSelector: tc.labels, LabelGrants: tc.grants,
			})
			offenders, guardErr := s.GetCellularUploadOffenders(t.Context(), tc.labels, tc.grants...)
			var cellBytes int64
			for _, o := range offenders {
				cellBytes += o.Bytes
			}
			if err != nil || guardErr != nil || stats.TotalCompleted != tc.count || stats.SavedBytesExact.Bytes != tc.peer ||
				stats.SavedBytesEstimate.Bytes != tc.estimate || cellBytes != tc.cellularBytes || len(offenders) != tc.count {
				t.Fatalf("KPI=%+v guard=%+v errors=%v/%v", stats, offenders, err, guardErr)
			}
		})
	}
}
