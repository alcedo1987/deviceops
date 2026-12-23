package store

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

func parseReleaseTargetLabels(value string) (map[string]string, error) {
	labels := map[string]string{}
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 || strings.TrimSpace(kv[0]) == "" || strings.TrimSpace(kv[1]) == "" {
			return nil, fmt.Errorf("invalid label target: %s", part)
		}
		labels[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
	}
	return labels, nil
}

// FindSuperSeeds returns role=super_seed devices matching the release target.
func (s *PGStore) FindSuperSeeds(target ReleaseTarget) ([]string, error) {
	labels := map[string]string{}
	switch target.Type {
	case "label":
		parsed, err := parseReleaseTargetLabels(target.Value)
		if err != nil {
			return nil, err
		}
		labels = parsed
	case "region":
		if strings.TrimSpace(target.Value) != "" {
			labels["region"] = strings.TrimSpace(target.Value)
		}
	case "ids", "all", "":
		// ids/all intentionally prefetch through every super seed.
	default:
		return nil, nil
	}

	args := []interface{}{SuperSeedRoleKey, SuperSeedRoleValue}
	where := []string{"role.device_id IS NOT NULL"}
	for key, value := range labels {
		args = append(args, key, value)
		idx := len(args)
		where = append(where, fmt.Sprintf(`EXISTS (
			SELECT 1 FROM fleet.device_labels dl
			WHERE dl.device_id = d.id AND dl.key = $%d AND dl.value = $%d
		)`, idx-1, idx))
	}

	query := fmt.Sprintf(`
		SELECT d.id
		FROM fleet.devices d
		JOIN fleet.device_labels role
		  ON role.device_id = d.id AND role.key = $1 AND role.value = $2
		WHERE %s
		ORDER BY d.id
	`, strings.Join(where, " AND "))

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func SortedUniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// FilterSuperSeedsByLanAffinity:Super Seed lan 亲和(ADR-20260612-01 D4)。
// 在已匹配的 seeds 之上:若该 task 的 target 设备(非 seed 批次)存在 lan 标签,
// 优先只留「与任一 target 设备同 lan」的 seed,跨现场 seed 不再白预取;
// target 无 lan 信息 或 没有任何同 lan seed → 回退原列表(行为与不过滤一致)。
// 调用时机:release 批次/设备已落库之后(dispatchSuperSeedPrefetch)。
func (s *PGStore) FilterSuperSeedsByLanAffinity(ctx context.Context, taskID string, seedIDs []string) ([]string, error) {
	if len(seedIDs) == 0 {
		return seedIDs, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT dl.value
		FROM fleet.device_labels dl
		JOIN delivery.release_batch_devices rbd ON rbd.device_id = dl.device_id
		JOIN delivery.release_batches rb ON rb.batch_id = rbd.batch_id
		WHERE rb.task_id = $1 AND COALESCE(rb.is_seed_batch, false) = false AND dl.key = 'lan'`, taskID)
	if err != nil {
		return nil, err
	}
	targetLans := map[string]bool{}
	for rows.Next() {
		var lan string
		if err := rows.Scan(&lan); err != nil {
			rows.Close()
			return nil, err
		}
		targetLans[lan] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(targetLans) == 0 {
		return seedIDs, nil // target 无 lan 信息 → 回退
	}

	placeholders := make([]string, 0, len(seedIDs))
	args := make([]interface{}, 0, len(seedIDs))
	for i, id := range seedIDs {
		placeholders = append(placeholders, fmt.Sprintf("$%d", i+1))
		args = append(args, id)
	}
	seedRows, err := s.db.QueryContext(ctx,
		`SELECT device_id, value FROM fleet.device_labels WHERE key = 'lan' AND device_id IN (`+
			strings.Join(placeholders, ", ")+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer seedRows.Close()
	seedLan := map[string]string{}
	for seedRows.Next() {
		var deviceID, lan string
		if err := seedRows.Scan(&deviceID, &lan); err != nil {
			return nil, err
		}
		seedLan[deviceID] = lan
	}
	if err := seedRows.Err(); err != nil {
		return nil, err
	}

	filtered := make([]string, 0, len(seedIDs))
	for _, id := range seedIDs {
		if lan, ok := seedLan[id]; ok && targetLans[lan] {
			filtered = append(filtered, id)
		}
	}
	if len(filtered) == 0 {
		return seedIDs, nil // 无同 lan seed → 回退
	}
	return filtered, nil
}
