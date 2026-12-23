package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/capability"
)

// A bound policy cannot fall back to the whole organization. For a registered
// node, both the stored path and the device's current ordered prefix must still
// satisfy the same project and dictionary.
func filePullPolicyApplies(policy *TerminalFilePullPolicy, projectID, pathNodeID *string, registered []LabelValue,
	labels map[string]string, projects map[string]Project, dimensions map[string]organizationDimension) bool {
	if policy.OrgNodeID == nil {
		return projectID == nil && pathNodeID == nil
	}
	if projectID == nil {
		return false
	}
	project, exists := projects[*projectID]
	if !exists {
		return false
	}
	node := *policy.OrgNodeID
	if pathNodeID == nil {
		if node != OrganizationNodeID(project.ID, nil) || len(project.Dimensions) == 0 {
			return false
		}
		key := project.Dimensions[0]
		prefix := []LabelValue{{Key: key, Value: labels[key]}}
		return validateOrganizationPathShape(project, prefix) == nil && organizationPathAllowed(dimensions, prefix)
	}
	if *pathNodeID != node || node != OrganizationNodeID(project.ID, registered) ||
		validateOrganizationPathShape(project, registered) != nil || !organizationPathAllowed(dimensions, registered) {
		return false
	}
	return !slices.ContainsFunc(registered, func(part LabelValue) bool { return labels[part.Key] != part.Value })
}

func (s *PGStore) ListApplicableFilePullPolicies(ctx context.Context, actorID, deviceID string, q TerminalPolicyQuery) (ApplicableFilePullPolicyPage, error) {
	q, err := normalizeTerminalPolicyQuery(q)
	if err != nil {
		return ApplicableFilePullPolicyPage{}, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return ApplicableFilePullPolicyPage{}, err
	}
	defer tx.Rollback()
	items, err := applicableFilePullPoliciesTx(ctx, tx, actorID, "terminal_policy.applicable.read", deviceID, "")
	if err != nil {
		return ApplicableFilePullPolicyPage{}, err
	}
	if err := tx.Commit(); err != nil {
		return ApplicableFilePullPolicyPage{}, err
	}
	return projectFilePullPolicies(items, q), nil
}

// ApplicableFilePullPolicyTx resolves one authoritative policy inside the
// caller's transaction. The caller owns ScopeAuthority and the transaction;
// HTTP projections use ListApplicableFilePullPolicies and expose a narrower DTO.
func (s *PGStore) ApplicableFilePullPolicyTx(ctx context.Context, tx *sql.Tx, actorID, deviceID, policyID string) (*TerminalFilePullPolicy, error) {
	if !canonicalAccountUUID(policyID) {
		return nil, ErrTerminalPolicyNotFound
	}
	items, err := applicableFilePullPoliciesTx(ctx, tx, actorID, "device.read", deviceID, policyID)
	if err != nil {
		return nil, err
	}
	if len(items) != 1 {
		return nil, ErrTerminalPolicyNotFound
	}
	return items[0], nil
}

func applicableFilePullPoliciesTx(ctx context.Context, tx *sql.Tx, actorID, action, deviceID, policyID string) ([]*TerminalFilePullPolicy, error) {
	authority, err := ReadRBACActionAuthorityTx(ctx, tx, actorID, action, []string{deviceID})
	if err != nil {
		return nil, err
	}
	if !authority.Allowed {
		return nil, ErrTerminalPolicyDeviceNotFound
	}
	platform, labels, err := terminalPolicyDevice(ctx, tx, deviceID)
	if err != nil {
		return nil, err
	}
	if platform == capability.PlatformUnknown {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT `+terminalPolicySelect(TerminalPolicyPull)+`,
		       p.org_project_id, p.org_path_node_id, op.path
		FROM ops.terminal_file_pull_policies p
		LEFT JOIN fleet.project_organization_paths op
		  ON op.project_id=p.org_project_id AND op.node_id=p.org_path_node_id
		WHERE p.deleted_at IS NULL AND p.enabled AND p.platform=$1
		  AND (NULLIF($2,'')::uuid IS NULL OR p.id=NULLIF($2,'')::uuid)
		ORDER BY p.name COLLATE "C", p.id`, platform, policyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type candidate struct {
		policy                *TerminalFilePullPolicy
		projectID, pathNodeID *string
		registered            []LabelValue
	}
	var candidates []candidate
	var hasBinding bool
	for rows.Next() {
		var raw, registered []byte
		var row candidate
		if err := rows.Scan(&raw, &row.projectID, &row.pathNodeID, &registered); err != nil {
			return nil, err
		}
		item, err := decodeTerminalPolicy(TerminalPolicyPull, raw)
		if err != nil {
			return nil, err
		}
		row.policy = item.(*TerminalFilePullPolicy)
		hasBinding = hasBinding || row.policy.OrgNodeID != nil
		if len(registered) != 0 && json.Unmarshal(registered, &row.registered) != nil {
			continue // A malformed legacy path grants nothing.
		}
		candidates = append(candidates, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var projects map[string]Project
	var dimensions map[string]organizationDimension
	if hasBinding {
		projects, err = readOrganizationProjects(ctx, tx)
		if err != nil {
			return nil, err
		}
		dimensions, err = readOrganizationDimensions(ctx, tx)
		if err != nil {
			return nil, err
		}
	}
	var policies []*TerminalFilePullPolicy
	for _, candidate := range candidates {
		if filePullPolicyApplies(candidate.policy, candidate.projectID, candidate.pathNodeID, candidate.registered, labels, projects, dimensions) {
			policies = append(policies, candidate.policy)
		}
	}
	return policies, nil
}

func terminalPolicyDevice(ctx context.Context, tx *sql.Tx, deviceID string) (capability.Platform, map[string]string, error) {
	var platform sql.NullString
	var raw []byte
	err := tx.QueryRowContext(ctx, `
		SELECT d.platform, COALESCE((SELECT jsonb_object_agg(l.key,l.value)
			FROM fleet.device_labels l WHERE l.device_id=d.id),'{}'::jsonb)
		FROM fleet.devices d WHERE d.id=$1`, deviceID).Scan(&platform, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrTerminalPolicyDeviceNotFound
	}
	if err != nil {
		return capability.PlatformUnknown, nil, err
	}
	var labels map[string]string
	err = json.Unmarshal(raw, &labels)
	return capability.NormalizePlatform(platform.String), labels, err
}

type ApplicableAppConfigProfilePage struct {
	Profiles []*TerminalAppConfigProfile
	Page     int
	PageSize int
	Total    int
}

func (s *PGStore) ListApplicableAppConfigProfiles(ctx context.Context, actorID, deviceID string, q TerminalPolicyQuery) (ApplicableAppConfigProfilePage, error) {
	q, err := normalizeTerminalPolicyQuery(q)
	if err != nil {
		return ApplicableAppConfigProfilePage{}, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return ApplicableAppConfigProfilePage{}, err
	}
	defer tx.Rollback()
	rows, err := applicableAppConfigProfilesTx(ctx, tx, actorID, deviceID, "")
	if err != nil {
		return ApplicableAppConfigProfilePage{}, err
	}
	if err := tx.Commit(); err != nil {
		return ApplicableAppConfigProfilePage{}, err
	}
	results := make([]*TerminalAppConfigProfile, 0, len(rows))
	for _, profile := range rows {
		if q.Search == "" || strings.Contains(strings.ToLower(profile.Name), strings.ToLower(q.Search)) {
			results = append(results, profile)
		}
	}
	return ApplicableAppConfigProfilePage{
		Profiles: terminalPolicyPageSlice(results, q), Page: q.Page, PageSize: q.PageSize, Total: len(results),
	}, nil
}

func (s *PGStore) ApplicableAppConfigProfile(ctx context.Context, actorID, deviceID, profileID string) (*TerminalAppConfigProfile, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	profile, err := s.ApplicableAppConfigProfileTx(ctx, tx, actorID, deviceID, profileID)
	if err != nil {
		return nil, err
	}
	return profile, tx.Commit()
}

func (s *PGStore) ApplicableAppConfigProfileTx(ctx context.Context, tx *sql.Tx, actorID, deviceID, profileID string) (*TerminalAppConfigProfile, error) {
	if !canonicalAccountUUID(profileID) {
		return nil, ErrTerminalPolicyNotFound
	}
	items, err := applicableAppConfigProfilesTx(ctx, tx, actorID, deviceID, profileID)
	if err != nil {
		return nil, err
	}
	if len(items) != 1 {
		return nil, ErrTerminalPolicyNotFound
	}
	return items[0], nil
}

func applicableAppConfigProfilesTx(ctx context.Context, tx *sql.Tx, actorID, deviceID, profileID string) ([]*TerminalAppConfigProfile, error) {
	authority, err := ReadRBACActionAuthorityTx(ctx, tx, actorID, "device.read", []string{deviceID})
	if err != nil {
		return nil, err
	}
	if !authority.Allowed {
		return nil, ErrTerminalPolicyDeviceNotFound
	}
	platform, labels, err := terminalPolicyDevice(ctx, tx, deviceID)
	if err != nil {
		return nil, err
	}
	if !capability.TerminalConfigBusinessPlatform(string(platform)) {
		return nil, nil
	}
	project, enrollmentPath, err := configEnrollmentPath(ctx, tx, deviceID, labels)
	if err != nil || project == "" {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT `+terminalPolicySelect(TerminalPolicyApps)+`, p.org_path_node_id, op.path
		FROM ops.terminal_app_config_profiles p
		LEFT JOIN fleet.project_organization_paths op ON op.project_id=p.org_project_id AND op.node_id=p.org_path_node_id
		WHERE p.enabled AND p.deleted_at IS NULL AND p.platform=$1 AND p.org_project_id=$2
		  AND ($3='' OR p.id=NULLIF($3,'')::uuid)
		ORDER BY p.name COLLATE "C",p.id`, platform, project, profileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]*TerminalAppConfigProfile, 0)
	for rows.Next() {
		var raw, pathRaw []byte
		var pathID *string
		if err := rows.Scan(&raw, &pathID, &pathRaw); err != nil {
			return nil, err
		}
		var path []LabelValue
		if pathID != nil && (json.Unmarshal(pathRaw, &path) != nil || len(path) == 0 || *pathID != OrganizationNodeID(project, path)) {
			continue
		}
		item, err := decodeTerminalPolicy(TerminalPolicyApps, raw)
		if err != nil {
			return nil, err
		}
		profile := item.(*TerminalAppConfigProfile)
		if profile.OrgNodeID == nil || *profile.OrgNodeID != OrganizationNodeID(project, path) ||
			len(enrollmentPath) < len(path) || !slices.Equal(enrollmentPath[:len(path)], path) {
			continue
		}
		results = append(results, profile)
	}
	return results, rows.Err()
}

func configEnrollmentPath(ctx context.Context, tx *sql.Tx, deviceID string, labels map[string]string) (string, []LabelValue, error) {
	var project string
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(target_org_project_id,''), target_org_labels
		FROM fleet.device_enrollments WHERE device_id=$1 AND status='active'`, deviceID).Scan(&project, &raw)
	if errors.Is(err, sql.ErrNoRows) || err == nil && project == "" {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	var path []LabelValue
	if json.Unmarshal(raw, &path) != nil || len(path) == 0 ||
		slices.ContainsFunc(path, func(part LabelValue) bool { return labels[part.Key] != part.Value }) {
		return "", nil, nil
	}
	projects, err := readOrganizationProjects(ctx, tx)
	if err != nil {
		return "", nil, err
	}
	dimensions, err := readOrganizationDimensions(ctx, tx)
	if err != nil {
		return "", nil, err
	}
	p, exists := projects[project]
	if !exists || validateOrganizationPathShape(p, path) != nil || !organizationPathAllowed(dimensions, path) {
		return "", nil, nil
	}
	var registered bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM fleet.project_organization_paths
		WHERE project_id=$1 AND node_id=$2 AND path=$3::jsonb)`, project, OrganizationNodeID(project, path), string(raw)).
		Scan(&registered)
	if err != nil || !registered {
		return "", nil, err
	}
	return project, path, nil
}

func (s *MockStore) ListApplicableFilePullPolicies(ctx context.Context, actorID, deviceID string, q TerminalPolicyQuery) (ApplicableFilePullPolicyPage, error) {
	q, err := normalizeTerminalPolicyQuery(q)
	if err != nil {
		return ApplicableFilePullPolicyPage{}, err
	}
	if err := ctx.Err(); err != nil {
		return ApplicableFilePullPolicyPage{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	actor, err := s.mockTerminalPolicyActorLocked(actorID)
	if err != nil {
		return ApplicableFilePullPolicyPage{}, err
	}
	scope, err := terminalPolicyActorScope(actor)
	if err != nil {
		return ApplicableFilePullPolicyPage{}, err
	}
	device, err := s.getDeviceLocked(deviceID)
	if err != nil {
		return ApplicableFilePullPolicyPage{}, ErrTerminalPolicyDeviceNotFound
	}
	actual := make(map[string]string, len(s.deviceLabels[deviceID]))
	for key, label := range s.deviceLabels[deviceID] {
		actual[key] = label.Value
	}
	visible := scope.AllowsLabels(actual)
	// The existing device navigation allows legacy mock region membership.
	// Policy matching uses actual labels only.
	if _, hasRegion := actual["region"]; !visible && !hasRegion && device.Region != "" {
		for _, grant := range scope.Grants {
			if grant.Key == "region" && (grant.Value == "" || grant.Value == device.Region) {
				visible = true
				break
			}
		}
	}
	if !visible {
		return ApplicableFilePullPolicyPage{}, ErrTerminalPolicyDeviceNotFound
	}
	platform := capability.NormalizePlatform(device.Platform)
	if platform == capability.PlatformUnknown {
		return projectFilePullPolicies(nil, q), nil
	}
	dimensions := s.organizationDimensionsLocked()
	var policies []*TerminalFilePullPolicy
	for _, record := range s.terminalPolicies[TerminalPolicyPull] {
		policy := record.item.(*TerminalFilePullPolicy)
		if record.deleted || !policy.Enabled || policy.Platform != string(platform) {
			continue
		}
		var registered []LabelValue
		binding := record.binding
		if binding.projectID != nil && binding.pathNodeID != nil {
			registered = s.organizationPaths[*binding.projectID][*binding.pathNodeID]
		}
		if filePullPolicyApplies(policy, binding.projectID, binding.pathNodeID, registered, actual, s.projects, dimensions) {
			policies = append(policies, policy)
		}
	}
	slices.SortFunc(policies, func(a, b *TerminalFilePullPolicy) int {
		if byName := strings.Compare(a.Name, b.Name); byName != 0 {
			return byName
		}
		return strings.Compare(a.ID, b.ID)
	})
	return projectFilePullPolicies(policies, q), nil
}
