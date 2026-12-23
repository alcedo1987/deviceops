package store

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"
)

const (
	p2pCompletionPathPrimary = "p2p_primary"
	p2pStatsExactBasis       = "sum(peer_bytes) reported by device ReleaseStatusRequest"
	p2pStatsEstimateBasis    = "sum(downloaded_bytes) where completion_path=p2p_primary; upper-bound estimate until peer_bytes is reported"
)

func normalizeCompletionPath(path string) string {
	return strings.ToLower(strings.TrimSpace(path))
}

func NormalizeP2PCompletionPathLabel(path string) string {
	path = normalizeCompletionPath(path)
	if path == "" {
		return "unspecified"
	}
	return path
}

func isP2PStatsCompletedStatus(status string) bool {
	switch status {
	case "downloaded", "installed":
		return true
	default:
		return false
	}
}

func normalizeP2PStatsQuery(q P2PStatsQuery) P2PStatsQuery {
	if q.To.IsZero() {
		q.To = time.Now()
	}
	if q.From.IsZero() {
		q.From = q.To.Add(-24 * time.Hour)
	}
	labels := make(map[string]string, len(q.LabelSelector))
	for key, value := range q.LabelSelector {
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key != "" && value != "" {
			labels[key] = value
		}
	}
	q.LabelSelector = labels
	return q
}

// p2pDeviceConditions applies the same device predicate to completion rows and
// cellular buckets before either query groups, sums, or limits its results.
func p2pDeviceConditions(where []string, args []interface{}, deviceID string, labels map[string]string, grants []UserLabelGrant) ([]string, []interface{}) {
	if grants != nil {
		keys := make([]string, 0, len(grants))
		values := make([]string, 0, len(grants))
		for _, grant := range grants {
			if grant.Key != "" {
				keys = append(keys, grant.Key)
				values = append(values, grant.Value)
			}
		}
		where = append(where, fmt.Sprintf(`EXISTS (
			SELECT 1 FROM fleet.device_labels dl
			JOIN unnest($%d::text[], $%d::text[]) AS g(key, value)
			  ON dl.key = g.key AND (g.value = '' OR dl.value = g.value)
			WHERE dl.device_id = %s)`, len(args)+1, len(args)+2, deviceID))
		args = append(args, pq.Array(keys), pq.Array(values))
	}
	keys := make([]string, 0, len(labels))
	for key := range labels {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		where = append(where, fmt.Sprintf(`EXISTS (SELECT 1 FROM fleet.device_labels dl
			WHERE dl.device_id = %s AND dl.key = $%d AND dl.value = $%d)`, deviceID, len(args)+1, len(args)+2))
		args = append(args, key, labels[key])
	}
	return where, args
}

func p2pReportConditions(where []string, args []any, deviceID string, q P2PStatsQuery) ([]string, []any, error) {
	where, args = p2pDeviceConditions(where, args, deviceID, q.LabelSelector, q.LabelGrants)
	if q.NodeScope == nil || q.NodeScope.Global {
		return where, args, nil
	}
	nodes, err := marshalRBACSelectors(q.NodeScope.Nodes)
	if err != nil {
		return nil, nil, err
	}
	return append(where, rbacNodePredicate(deviceID, len(args)+1)), append(args, nodes), nil
}

func (s *PGStore) GetP2PStats(ctx context.Context, q P2PStatsQuery) (P2PStats, error) {
	q = normalizeP2PStatsQuery(q)
	if !q.From.Before(q.To) {
		return P2PStats{}, fmt.Errorf("from must be before to")
	}

	where := []string{
		"rbd.status IN ('downloaded', 'installed')",
		"COALESCE(rb.is_seed_batch, false) = false",
		"rbd.updated_at >= $1",
		"rbd.updated_at < $2",
	}
	args := []interface{}{q.From, q.To}
	where, args, err := p2pReportConditions(where, args, "rbd.device_id", q)
	if err != nil {
		return P2PStats{}, err
	}

	query := fmt.Sprintf(`
		SELECT LOWER(COALESCE(NULLIF(rbd.completion_path, ''), 'unspecified')) AS path,
		       COUNT(*)::BIGINT,
		       COALESCE(SUM(rbd.peer_bytes), 0)::BIGINT,
		       COALESCE(SUM(rbd.downloaded_bytes), 0)::BIGINT,
		       COALESCE(SUM(rbd.web_seed_bytes), 0)::BIGINT
		FROM delivery.release_batch_devices rbd
		JOIN delivery.release_batches rb ON rb.batch_id = rbd.batch_id
		WHERE %s
		GROUP BY LOWER(COALESCE(NULLIF(rbd.completion_path, ''), 'unspecified'))
		ORDER BY path`, strings.Join(where, " AND "))

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return P2PStats{}, err
	}
	defer rows.Close()

	stats := P2PStats{
		From:               q.From,
		To:                 q.To,
		LabelSelector:      q.LabelSelector,
		SavedBytesExact:    P2PSavedBytesExact{Estimate: false, Basis: p2pStatsExactBasis},
		SavedBytesEstimate: P2PSavedBytesEstimate{Estimate: true, Basis: p2pStatsEstimateBasis},
	}
	for rows.Next() {
		var item P2PCompletionPathStat
		var count int64
		if err := rows.Scan(&item.Path, &count, &item.PeerBytes, &item.DownloadedBytes, &item.WebSeedBytes); err != nil {
			return P2PStats{}, err
		}
		item.Count = int(count)
		stats.TotalCompleted += item.Count
		if item.Path == p2pCompletionPathPrimary {
			stats.SavedBytesEstimate.Bytes = item.DownloadedBytes
		}
		stats.SavedBytesExact.Bytes += item.PeerBytes
		stats.Paths = append(stats.Paths, item)
	}
	if err := rows.Err(); err != nil {
		return P2PStats{}, err
	}
	fillP2PStatsRatios(&stats)
	return stats, nil
}

func aggregateP2PStats(
	q P2PStatsQuery,
	devices []ReleaseBatchDevice,
	batchByID func(string) (ReleaseBatch, bool),
	deviceMatchesScope func(string, map[string]string, []UserLabelGrant) bool,
) P2PStats {
	q = normalizeP2PStatsQuery(q)
	stats := P2PStats{
		From:               q.From,
		To:                 q.To,
		LabelSelector:      q.LabelSelector,
		SavedBytesExact:    P2PSavedBytesExact{Estimate: false, Basis: p2pStatsExactBasis},
		SavedBytesEstimate: P2PSavedBytesEstimate{Estimate: true, Basis: p2pStatsEstimateBasis},
	}
	byPath := map[string]*P2PCompletionPathStat{}
	for _, d := range devices {
		if !isP2PStatsCompletedStatus(d.Status) {
			continue
		}
		if d.UpdatedAt.Before(q.From) || !d.UpdatedAt.Before(q.To) {
			continue
		}
		batch, ok := batchByID(d.BatchID)
		if !ok || batch.IsSeedBatch {
			continue
		}
		if !deviceMatchesScope(d.DeviceID, q.LabelSelector, q.LabelGrants) {
			continue
		}
		path := normalizeCompletionPath(d.CompletionPath)
		if path == "" {
			path = "unspecified"
		}
		item := byPath[path]
		if item == nil {
			item = &P2PCompletionPathStat{Path: path}
			byPath[path] = item
		}
		item.Count++
		item.DownloadedBytes += d.DownloadedBytes
		item.PeerBytes += d.PeerBytes
		item.WebSeedBytes += d.WebSeedBytes
		stats.TotalCompleted++
		if path == p2pCompletionPathPrimary {
			stats.SavedBytesEstimate.Bytes += d.DownloadedBytes
		}
		stats.SavedBytesExact.Bytes += d.PeerBytes
	}
	for _, item := range byPath {
		stats.Paths = append(stats.Paths, *item)
	}
	sort.Slice(stats.Paths, func(i, j int) bool { return stats.Paths[i].Path < stats.Paths[j].Path })
	fillP2PStatsRatios(&stats)
	return stats
}

func fillP2PStatsRatios(stats *P2PStats) {
	if stats.TotalCompleted == 0 {
		return
	}
	for i := range stats.Paths {
		stats.Paths[i].Ratio = float64(stats.Paths[i].Count) / float64(stats.TotalCompleted)
		if stats.Paths[i].Path == p2pCompletionPathPrimary {
			stats.P2PHitRate = stats.Paths[i].Ratio
		}
	}
}
