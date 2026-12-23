package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	yaml "go.yaml.in/yaml/v2"
)

const (
	P2PPolicyNetworkAny      = "any"
	P2PPolicyNetworkCellular = "cellular"
	P2PPolicyNetworkWiFi     = "wifi"
	P2PPolicyNetworkEthernet = "ethernet"
)

type p2pPolicyReader interface {
	ListP2PPolicies(ctx context.Context) ([]P2PPolicy, error)
	ListDeviceLabels(ctx context.Context, deviceID string) ([]DeviceLabel, error)
	GetDeviceNetworkInfo(ctx context.Context, deviceID string) (*DeviceNetworkInfo, error)
}

type p2pPolicyImporter interface {
	CreateP2PPolicy(ctx context.Context, policy P2PPolicy) (P2PPolicy, error)
	UpdateP2PPolicy(ctx context.Context, policy P2PPolicy) (P2PPolicy, error)
	DeleteP2PPolicy(ctx context.Context, id int64) error
	ListP2PPolicies(ctx context.Context) ([]P2PPolicy, error)
}

func (s *PGStore) CreateP2PPolicy(ctx context.Context, policy P2PPolicy) (P2PPolicy, error) {
	if err := validateP2PPolicy(&policy); err != nil {
		return P2PPolicy{}, err
	}
	if err := s.validateP2PPolicySelectorValues(ctx, policy); err != nil {
		return P2PPolicy{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return P2PPolicy{}, err
	}
	defer tx.Rollback()

	if err := tx.QueryRowContext(ctx, `
		INSERT INTO delivery.p2p_policies (
			name, priority, network, enabled,
			seeding_ttl_seconds, max_share_ratio,
			cellular_seeding_enabled, max_upload_kbps,
			p2p_enabled, seeding_enabled, max_upload_peers,
			lan_upload_enabled, wan_upload_enabled, cellular_download_enabled,
			min_file_size_mb_for_p2p, updated_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, NOW())
		RETURNING id, updated_at
	`, policy.Name, policy.Priority, policy.Network, policy.Enabled,
		nullableInt(policy.Config.SeedingTTLSeconds),
		nullableFloat(policy.Config.MaxShareRatio),
		nullableBool(policy.Config.CellularSeedingEnabled),
		nullableInt(policy.Config.MaxUploadKbps),
		nullableBool(policy.Config.P2PEnabled),
		nullableBool(policy.Config.SeedingEnabled),
		nullableInt(policy.Config.MaxUploadPeers),
		nullableBool(policy.Config.LANUploadEnabled),
		nullableBool(policy.Config.WANUploadEnabled),
		nullableBool(policy.Config.CellularDownloadEnabled),
		nullableInt(policy.Config.MinFileSizeMBForP2P),
	).Scan(&policy.ID, &policy.UpdatedAt); err != nil {
		return P2PPolicy{}, err
	}
	if err := replaceP2PPolicySelectors(ctx, tx, policy.ID, policy.Selectors); err != nil {
		return P2PPolicy{}, err
	}
	if err := tx.Commit(); err != nil {
		return P2PPolicy{}, err
	}
	return policy, nil
}

func (s *PGStore) UpdateP2PPolicy(ctx context.Context, policy P2PPolicy) (P2PPolicy, error) {
	if policy.ID <= 0 {
		return P2PPolicy{}, fmt.Errorf("policy id is required")
	}
	if err := validateP2PPolicy(&policy); err != nil {
		return P2PPolicy{}, err
	}
	if err := s.validateP2PPolicySelectorValues(ctx, policy); err != nil {
		return P2PPolicy{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return P2PPolicy{}, err
	}
	defer tx.Rollback()

	if err := tx.QueryRowContext(ctx, `
		UPDATE delivery.p2p_policies SET
			name = $2,
			priority = $3,
			network = $4,
			enabled = $5,
			seeding_ttl_seconds = $6,
			max_share_ratio = $7,
			cellular_seeding_enabled = $8,
			max_upload_kbps = $9,
			p2p_enabled = $10,
			seeding_enabled = $11,
			max_upload_peers = $12,
			lan_upload_enabled = $13,
			wan_upload_enabled = $14,
			cellular_download_enabled = $15,
			min_file_size_mb_for_p2p = $16,
			updated_at = NOW()
		WHERE id = $1
		RETURNING updated_at
	`, policy.ID, policy.Name, policy.Priority, policy.Network, policy.Enabled,
		nullableInt(policy.Config.SeedingTTLSeconds),
		nullableFloat(policy.Config.MaxShareRatio),
		nullableBool(policy.Config.CellularSeedingEnabled),
		nullableInt(policy.Config.MaxUploadKbps),
		nullableBool(policy.Config.P2PEnabled),
		nullableBool(policy.Config.SeedingEnabled),
		nullableInt(policy.Config.MaxUploadPeers),
		nullableBool(policy.Config.LANUploadEnabled),
		nullableBool(policy.Config.WANUploadEnabled),
		nullableBool(policy.Config.CellularDownloadEnabled),
		nullableInt(policy.Config.MinFileSizeMBForP2P),
	).Scan(&policy.UpdatedAt); err != nil {
		return P2PPolicy{}, err
	}
	if err := replaceP2PPolicySelectors(ctx, tx, policy.ID, policy.Selectors); err != nil {
		return P2PPolicy{}, err
	}
	if err := tx.Commit(); err != nil {
		return P2PPolicy{}, err
	}
	return policy, nil
}

func (s *PGStore) DeleteP2PPolicy(ctx context.Context, id int64) error {
	if id <= 0 {
		return fmt.Errorf("policy id is required")
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM delivery.p2p_policies WHERE id = $1`, id)
	return err
}

func (s *PGStore) GetP2PPolicy(ctx context.Context, id int64) (*P2PPolicy, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, priority, network, enabled,
		       seeding_ttl_seconds, max_share_ratio,
		       cellular_seeding_enabled, max_upload_kbps,
		       p2p_enabled, seeding_enabled, max_upload_peers,
		       lan_upload_enabled, wan_upload_enabled, cellular_download_enabled,
		       min_file_size_mb_for_p2p, updated_at
		FROM delivery.p2p_policies
		WHERE id = $1
	`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	policies, err := scanP2PPolicyRows(rows)
	if err != nil {
		return nil, err
	}
	if len(policies) == 0 {
		return nil, sql.ErrNoRows
	}
	if err := s.loadP2PPolicySelectors(ctx, policies); err != nil {
		return nil, err
	}
	return &policies[0], nil
}

func (s *PGStore) ListP2PPolicies(ctx context.Context) ([]P2PPolicy, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, priority, network, enabled,
		       seeding_ttl_seconds, max_share_ratio,
		       cellular_seeding_enabled, max_upload_kbps,
		       p2p_enabled, seeding_enabled, max_upload_peers,
		       lan_upload_enabled, wan_upload_enabled, cellular_download_enabled,
		       min_file_size_mb_for_p2p, updated_at
		FROM delivery.p2p_policies
		ORDER BY priority ASC, id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	policies, err := scanP2PPolicyRows(rows)
	if err != nil {
		return nil, err
	}
	if err := s.loadP2PPolicySelectors(ctx, policies); err != nil {
		return nil, err
	}
	return policies, nil
}

func (s *PGStore) ResolveP2PPolicy(ctx context.Context, deviceID string) (P2PConfig, error) {
	return resolveP2PPolicy(ctx, s, deviceID)
}

func (s *PGStore) PreviewP2PPolicy(ctx context.Context, deviceID string) (P2PPolicyResolvePreview, error) {
	options, err := s.ListP2PPolicySelectorOptions(ctx)
	if err != nil {
		return P2PPolicyResolvePreview{}, err
	}
	return previewP2PPolicy(ctx, s, deviceID, options)
}

func (s *PGStore) ListP2PPolicySelectorOptions(ctx context.Context) ([]P2PPolicySelectorOption, error) {
	keys, err := s.ListLabelKeys(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]P2PPolicySelectorOption, 0, len(keys))
	for _, key := range keys {
		values, err := s.ListLabelValues(ctx, key.Key)
		if err != nil {
			return nil, err
		}
		out = append(out, P2PPolicySelectorOption{
			Key:         key.Key,
			Kind:        key.Kind,
			Controlled:  key.Controlled,
			Description: key.Description,
			Values:      values,
		})
	}
	return out, nil
}

func (s *MockStore) CreateP2PPolicy(ctx context.Context, policy P2PPolicy) (P2PPolicy, error) {
	if err := validateP2PPolicy(&policy); err != nil {
		return P2PPolicy{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.validateP2PPolicySelectorValuesLocked(policy); err != nil {
		return P2PPolicy{}, err
	}
	policy.ID = s.nextP2PPolicyID
	s.nextP2PPolicyID++
	policy.UpdatedAt = nowIfZero(policy.UpdatedAt)
	s.p2pPolicies[policy.ID] = cloneP2PPolicy(policy)
	return cloneP2PPolicy(policy), nil
}

func (s *MockStore) UpdateP2PPolicy(ctx context.Context, policy P2PPolicy) (P2PPolicy, error) {
	if policy.ID <= 0 {
		return P2PPolicy{}, fmt.Errorf("policy id is required")
	}
	if err := validateP2PPolicy(&policy); err != nil {
		return P2PPolicy{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.validateP2PPolicySelectorValuesLocked(policy); err != nil {
		return P2PPolicy{}, err
	}
	if _, ok := s.p2pPolicies[policy.ID]; !ok {
		return P2PPolicy{}, sql.ErrNoRows
	}
	policy.UpdatedAt = time.Now()
	s.p2pPolicies[policy.ID] = cloneP2PPolicy(policy)
	return cloneP2PPolicy(policy), nil
}

func (s *MockStore) DeleteP2PPolicy(ctx context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.p2pPolicies, id)
	return nil
}

func (s *MockStore) GetP2PPolicy(ctx context.Context, id int64) (*P2PPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	policy, ok := s.p2pPolicies[id]
	if !ok {
		return nil, sql.ErrNoRows
	}
	copy := cloneP2PPolicy(policy)
	return &copy, nil
}

func (s *MockStore) ListP2PPolicies(ctx context.Context) ([]P2PPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]P2PPolicy, 0, len(s.p2pPolicies))
	for _, policy := range s.p2pPolicies {
		out = append(out, cloneP2PPolicy(policy))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *MockStore) ResolveP2PPolicy(ctx context.Context, deviceID string) (P2PConfig, error) {
	return resolveP2PPolicy(ctx, s, deviceID)
}

func (s *MockStore) PreviewP2PPolicy(ctx context.Context, deviceID string) (P2PPolicyResolvePreview, error) {
	options, err := s.ListP2PPolicySelectorOptions(ctx)
	if err != nil {
		return P2PPolicyResolvePreview{}, err
	}
	return previewP2PPolicy(ctx, s, deviceID, options)
}

func (s *MockStore) ListP2PPolicySelectorOptions(ctx context.Context) ([]P2PPolicySelectorOption, error) {
	keys, err := s.ListLabelKeys(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]P2PPolicySelectorOption, 0, len(keys))
	for _, key := range keys {
		values, err := s.ListLabelValues(ctx, key.Key)
		if err != nil {
			return nil, err
		}
		out = append(out, P2PPolicySelectorOption{
			Key:         key.Key,
			Kind:        key.Kind,
			Controlled:  key.Controlled,
			Description: key.Description,
			Values:      values,
		})
	}
	return out, nil
}

func ImportP2PPolicies(ctx context.Context, s p2pPolicyImporter, req P2PPolicyImportRequest) (P2PPolicyImportResult, error) {
	if len(req.Policies) == 0 {
		return P2PPolicyImportResult{}, fmt.Errorf("policies must not be empty")
	}
	result := P2PPolicyImportResult{}
	if req.Replace {
		existing, err := s.ListP2PPolicies(ctx)
		if err != nil {
			return P2PPolicyImportResult{}, err
		}
		for _, policy := range existing {
			if err := s.DeleteP2PPolicy(ctx, policy.ID); err != nil {
				return P2PPolicyImportResult{}, err
			}
			result.Deleted++
		}
	}
	for _, policy := range req.Policies {
		var saved P2PPolicy
		var err error
		if !req.Replace && policy.ID > 0 {
			saved, err = s.UpdateP2PPolicy(ctx, policy)
			if err == nil {
				result.Updated++
			}
		} else {
			policy.ID = 0
			saved, err = s.CreateP2PPolicy(ctx, policy)
			if err == nil {
				result.Created++
			}
		}
		if err != nil {
			return P2PPolicyImportResult{}, err
		}
		result.Policies = append(result.Policies, saved)
	}
	return result, nil
}

func DecodeP2PPolicyImport(body []byte, contentType string) (P2PPolicyImportRequest, error) {
	if len(strings.TrimSpace(string(body))) == 0 {
		return P2PPolicyImportRequest{}, fmt.Errorf("请求体不能为空")
	}
	var req P2PPolicyImportRequest
	if strings.Contains(contentType, "yaml") || strings.Contains(contentType, "x-yaml") {
		if err := yaml.Unmarshal(body, &req); err != nil {
			return P2PPolicyImportRequest{}, fmt.Errorf("解析策略 YAML 失败: %w", err)
		}
		return req, nil
	}
	if err := json.Unmarshal(body, &req); err == nil && len(req.Policies) > 0 {
		return req, nil
	}
	var policies []P2PPolicy
	if err := json.Unmarshal(body, &policies); err == nil {
		req.Policies = policies
		return req, nil
	}
	if err := yaml.Unmarshal(body, &req); err == nil && len(req.Policies) > 0 {
		return req, nil
	}
	if err := yaml.Unmarshal(body, &policies); err == nil {
		req.Policies = policies
		return req, nil
	}
	return P2PPolicyImportRequest{}, fmt.Errorf("解析策略 import 失败: 需要 policies 列表")
}

func replaceP2PPolicySelectors(ctx context.Context, tx *sql.Tx, policyID int64, selectors []P2PPolicySelector) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM delivery.p2p_policy_selectors WHERE policy_id = $1`, policyID); err != nil {
		return err
	}
	for _, selector := range selectors {
		if err := validateP2PPolicySelector(selector); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO delivery.p2p_policy_selectors (policy_id, key, value)
			VALUES ($1, $2, $3)
			ON CONFLICT (policy_id, key, value) DO NOTHING
		`, policyID, strings.TrimSpace(selector.Key), strings.TrimSpace(selector.Value)); err != nil {
			return err
		}
	}
	return nil
}

func scanP2PPolicyRows(rows *sql.Rows) ([]P2PPolicy, error) {
	var out []P2PPolicy
	for rows.Next() {
		var p P2PPolicy
		var ttl sql.NullInt64
		var ratio sql.NullFloat64
		var cellular sql.NullBool
		var upload sql.NullInt64
		var p2pEnabled sql.NullBool
		var seedingEnabled sql.NullBool
		var uploadPeers sql.NullInt64
		var lanUpload sql.NullBool
		var wanUpload sql.NullBool
		var cellularDownload sql.NullBool
		var minFileSize sql.NullInt64
		if err := rows.Scan(&p.ID, &p.Name, &p.Priority, &p.Network, &p.Enabled,
			&ttl, &ratio, &cellular, &upload, &p2pEnabled, &seedingEnabled,
			&uploadPeers, &lanUpload, &wanUpload, &cellularDownload, &minFileSize,
			&p.UpdatedAt); err != nil {
			return nil, err
		}
		if ttl.Valid {
			v := int(ttl.Int64)
			p.Config.SeedingTTLSeconds = &v
		}
		if ratio.Valid {
			v := ratio.Float64
			p.Config.MaxShareRatio = &v
		}
		if cellular.Valid {
			v := cellular.Bool
			p.Config.CellularSeedingEnabled = &v
		}
		if upload.Valid {
			v := int(upload.Int64)
			p.Config.MaxUploadKbps = &v
		}
		if p2pEnabled.Valid {
			v := p2pEnabled.Bool
			p.Config.P2PEnabled = &v
		}
		if seedingEnabled.Valid {
			v := seedingEnabled.Bool
			p.Config.SeedingEnabled = &v
		}
		if uploadPeers.Valid {
			v := int(uploadPeers.Int64)
			p.Config.MaxUploadPeers = &v
		}
		if lanUpload.Valid {
			v := lanUpload.Bool
			p.Config.LANUploadEnabled = &v
		}
		if wanUpload.Valid {
			v := wanUpload.Bool
			p.Config.WANUploadEnabled = &v
		}
		if cellularDownload.Valid {
			v := cellularDownload.Bool
			p.Config.CellularDownloadEnabled = &v
		}
		if minFileSize.Valid {
			v := int(minFileSize.Int64)
			p.Config.MinFileSizeMBForP2P = &v
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *PGStore) loadP2PPolicySelectors(ctx context.Context, policies []P2PPolicy) error {
	for i := range policies {
		rows, err := s.db.QueryContext(ctx, `
			SELECT key, value
			FROM delivery.p2p_policy_selectors
			WHERE policy_id = $1
			ORDER BY key, value
		`, policies[i].ID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var selector P2PPolicySelector
			if err := rows.Scan(&selector.Key, &selector.Value); err != nil {
				rows.Close()
				return err
			}
			policies[i].Selectors = append(policies[i].Selectors, selector)
		}
		if err := rows.Close(); err != nil {
			return err
		}
	}
	return nil
}

func resolveP2PPolicy(ctx context.Context, r p2pPolicyReader, deviceID string) (P2PConfig, error) {
	policies, err := r.ListP2PPolicies(ctx)
	if err != nil {
		return P2PConfig{}, err
	}
	labels, err := r.ListDeviceLabels(ctx, deviceID)
	if err != nil {
		return P2PConfig{}, err
	}
	labelMap := map[string]string{}
	for _, label := range labels {
		labelMap[label.Key] = label.Value
	}
	deviceNetwork := P2PPolicyNetworkAny
	if info, err := r.GetDeviceNetworkInfo(ctx, deviceID); err == nil {
		deviceNetwork = normalizeP2PPolicyNetwork(info.NetType)
	} else if !isNotFound(err) {
		return P2PConfig{}, err
	}
	if deviceNetwork == "" {
		deviceNetwork = P2PPolicyNetworkAny
	}

	sort.SliceStable(policies, func(i, j int) bool {
		if policies[i].Priority != policies[j].Priority {
			return policies[i].Priority < policies[j].Priority
		}
		return policies[i].ID < policies[j].ID
	})

	cfg := withP2PConfigDefaults(P2PConfig{})
	for _, policy := range policies {
		if !policy.Enabled || !p2pPolicyNetworkMatches(policy.Network, deviceNetwork) || !p2pPolicySelectorsMatch(policy.Selectors, labelMap) {
			continue
		}
		applyNullableP2PConfig(&cfg, policy.Config)
	}
	return cfg, nil
}

func previewP2PPolicy(ctx context.Context, r p2pPolicyReader, deviceID string, options []P2PPolicySelectorOption) (P2PPolicyResolvePreview, error) {
	policies, err := r.ListP2PPolicies(ctx)
	if err != nil {
		return P2PPolicyResolvePreview{}, err
	}
	labels, err := r.ListDeviceLabels(ctx, deviceID)
	if err != nil {
		return P2PPolicyResolvePreview{}, err
	}
	labelMap := map[string]string{}
	for _, label := range labels {
		labelMap[label.Key] = label.Value
	}
	deviceNetwork := P2PPolicyNetworkAny
	if info, err := r.GetDeviceNetworkInfo(ctx, deviceID); err == nil {
		deviceNetwork = normalizeP2PPolicyNetwork(info.NetType)
	} else if !isNotFound(err) {
		return P2PPolicyResolvePreview{}, err
	}
	if deviceNetwork == "" {
		deviceNetwork = P2PPolicyNetworkAny
	}

	sort.SliceStable(policies, func(i, j int) bool {
		if policies[i].Priority != policies[j].Priority {
			return policies[i].Priority < policies[j].Priority
		}
		return policies[i].ID < policies[j].ID
	})

	cfg := withP2PConfigDefaults(P2PConfig{})
	items := make([]P2PPolicyPreviewItem, 0, len(policies))
	for _, policy := range policies {
		selectorMatches := p2pPolicySelectorMatches(policy.Selectors, labelMap)
		selectorsMatched := selectorsAllMatched(selectorMatches)
		networkMatched := p2pPolicyNetworkMatches(policy.Network, deviceNetwork)
		matched := policy.Enabled && networkMatched && selectorsMatched
		if matched {
			applyNullableP2PConfig(&cfg, policy.Config)
		}
		items = append(items, P2PPolicyPreviewItem{
			Policy:           cloneP2PPolicy(policy),
			NetworkMatched:   networkMatched,
			SelectorsMatched: selectorsMatched,
			Matched:          matched,
			Applied:          matched,
			SelectorMatches:  selectorMatches,
		})
	}
	return P2PPolicyResolvePreview{
		DeviceID:        deviceID,
		Network:         deviceNetwork,
		Labels:          labels,
		Config:          cfg,
		Policies:        items,
		SelectorOptions: append([]P2PPolicySelectorOption(nil), options...),
	}, nil
}

func validateP2PPolicy(policy *P2PPolicy) error {
	policy.Name = strings.TrimSpace(policy.Name)
	originalNetwork := policy.Network
	policy.Network = normalizeP2PPolicyNetwork(policy.Network)
	if policy.Network == "" {
		return fmt.Errorf("invalid network: %s", originalNetwork)
	}
	if policy.Config.SeedingTTLSeconds != nil && *policy.Config.SeedingTTLSeconds <= 0 {
		return fmt.Errorf("seeding_ttl_seconds must be > 0")
	}
	if policy.Config.MaxShareRatio != nil && *policy.Config.MaxShareRatio <= 0 {
		return fmt.Errorf("max_share_ratio must be > 0")
	}
	if policy.Config.MaxUploadKbps != nil && *policy.Config.MaxUploadKbps < 0 {
		return fmt.Errorf("max_upload_kbps must be >= 0")
	}
	if policy.Config.MaxUploadPeers != nil && *policy.Config.MaxUploadPeers < 0 {
		return fmt.Errorf("max_upload_peers must be >= 0")
	}
	if policy.Config.MinFileSizeMBForP2P != nil && *policy.Config.MinFileSizeMBForP2P < 0 {
		return fmt.Errorf("min_file_size_mb_for_p2p must be >= 0")
	}
	for i := range policy.Selectors {
		policy.Selectors[i].Key = strings.TrimSpace(policy.Selectors[i].Key)
		policy.Selectors[i].Value = strings.TrimSpace(policy.Selectors[i].Value)
		if err := validateP2PPolicySelector(policy.Selectors[i]); err != nil {
			return err
		}
	}
	return nil
}

func validateP2PPolicySelector(selector P2PPolicySelector) error {
	if strings.TrimSpace(selector.Key) == "" || strings.TrimSpace(selector.Value) == "" {
		return fmt.Errorf("selector key and value are required")
	}
	return nil
}

func (s *PGStore) validateP2PPolicySelectorValues(ctx context.Context, policy P2PPolicy) error {
	for _, selector := range policy.Selectors {
		if err := s.validateControlledLabelValue(ctx, strings.TrimSpace(selector.Key), strings.TrimSpace(selector.Value)); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	return nil
}

func (s *MockStore) validateP2PPolicySelectorValuesLocked(policy P2PPolicy) error {
	for _, selector := range policy.Selectors {
		if err := s.validateControlledLabelValue(strings.TrimSpace(selector.Key), strings.TrimSpace(selector.Value)); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	return nil
}

func normalizeP2PPolicyNetwork(network string) string {
	n := strings.ToLower(strings.TrimSpace(network))
	n = strings.TrimPrefix(n, "net_")
	switch n {
	case "", "unknown":
		return P2PPolicyNetworkAny
	case P2PPolicyNetworkAny, P2PPolicyNetworkCellular, P2PPolicyNetworkWiFi, P2PPolicyNetworkEthernet:
		return n
	default:
		return ""
	}
}

func p2pPolicyNetworkMatches(policyNetwork, deviceNetwork string) bool {
	policyNetwork = normalizeP2PPolicyNetwork(policyNetwork)
	deviceNetwork = normalizeP2PPolicyNetwork(deviceNetwork)
	return policyNetwork == P2PPolicyNetworkAny || policyNetwork == deviceNetwork
}

func p2pPolicySelectorsMatch(selectors []P2PPolicySelector, labels map[string]string) bool {
	for _, selector := range selectors {
		if labels[selector.Key] != selector.Value {
			return false
		}
	}
	return true
}

func p2pPolicySelectorMatches(selectors []P2PPolicySelector, labels map[string]string) []P2PPolicySelectorMatch {
	out := make([]P2PPolicySelectorMatch, 0, len(selectors))
	for _, selector := range selectors {
		deviceValue := labels[selector.Key]
		out = append(out, P2PPolicySelectorMatch{
			Key:         selector.Key,
			Value:       selector.Value,
			DeviceValue: deviceValue,
			Matched:     deviceValue == selector.Value,
		})
	}
	return out
}

func selectorsAllMatched(matches []P2PPolicySelectorMatch) bool {
	for _, match := range matches {
		if !match.Matched {
			return false
		}
	}
	return true
}

func applyNullableP2PConfig(cfg *P2PConfig, patch NullableP2PConfig) {
	if patch.SeedingTTLSeconds != nil {
		cfg.SeedingTTLSeconds = *patch.SeedingTTLSeconds
	}
	if patch.MaxShareRatio != nil {
		cfg.MaxShareRatio = *patch.MaxShareRatio
	}
	if patch.CellularSeedingEnabled != nil {
		cfg.CellularSeedingEnabled = *patch.CellularSeedingEnabled
	}
	if patch.MaxUploadKbps != nil {
		cfg.MaxUploadKbps = *patch.MaxUploadKbps
	}
	if patch.P2PEnabled != nil {
		cfg.P2PEnabled = *patch.P2PEnabled
	}
	if patch.SeedingEnabled != nil {
		cfg.SeedingEnabled = *patch.SeedingEnabled
	}
	if patch.MaxUploadPeers != nil {
		cfg.MaxUploadPeers = *patch.MaxUploadPeers
	}
	if patch.LANUploadEnabled != nil {
		cfg.LANUploadEnabled = *patch.LANUploadEnabled
	}
	if patch.WANUploadEnabled != nil {
		cfg.WANUploadEnabled = *patch.WANUploadEnabled
	}
	if patch.CellularDownloadEnabled != nil {
		cfg.CellularDownloadEnabled = *patch.CellularDownloadEnabled
	}
	if patch.MinFileSizeMBForP2P != nil {
		cfg.MinFileSizeMBForP2P = *patch.MinFileSizeMBForP2P
	}
}

func isNotFound(err error) bool {
	return err == sql.ErrNoRows || strings.Contains(err.Error(), "不存在")
}

func nullableInt(v *int) interface{} {
	if v == nil {
		return nil
	}
	return *v
}

func nullableFloat(v *float64) interface{} {
	if v == nil {
		return nil
	}
	return *v
}

func nullableBool(v *bool) interface{} {
	if v == nil {
		return nil
	}
	return *v
}

func cloneP2PPolicy(policy P2PPolicy) P2PPolicy {
	policy.Selectors = append([]P2PPolicySelector(nil), policy.Selectors...)
	return policy
}

func nowIfZero(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now()
	}
	return t
}
