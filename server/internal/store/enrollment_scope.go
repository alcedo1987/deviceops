package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/lib/pq"
)

const enrollmentLabelSource = "enroll"

var (
	ErrEnrollmentForbidden            = errors.New("enrollment scope forbidden")
	ErrEnrollmentOrgInvalid           = errors.New("invalid enrollment organization")
	ErrEnrollmentStateChanged         = errors.New("enrollment state changed")
	ErrEnrollmentAuthorityUnavailable = errors.New("enrollment authority unavailable")
)

type enrollmentApprovalAudit struct {
	enrollmentID int64
	deviceID     string
	actorID      string
	actorName    string
	oldOrg       EnrollmentOrganization
	newOrg       EnrollmentOrganization
	createdAt    time.Time
}

func enrollmentActorScope(actor User, write bool) (OrganizationScope, error) {
	scope := OrganizationScope{Global: actor.ScopeMode == ScopeGlobal, Grants: actor.LabelGrants}
	switch actor.Role {
	case "admin", "operator":
	case "viewer":
		if write {
			return OrganizationScope{}, ErrEnrollmentForbidden
		}
	default:
		return OrganizationScope{}, ErrEnrollmentForbidden
	}
	if actor.PrincipalKind != PrincipalHuman || (!scope.Global && len(scope.Grants) == 0) {
		return OrganizationScope{}, ErrEnrollmentForbidden
	}
	return scope, nil
}

func readEnrollmentActor(ctx context.Context, tx *sql.Tx, id string, lock bool) (User, error) {
	userQuery := "SELECT username, role, scope_mode, principal_kind FROM iam.users WHERE id=$1 AND rbac_disabled_at IS NULL"
	if lock {
		userQuery += " FOR UPDATE"
	}
	actor := User{ID: id}
	if err := tx.QueryRowContext(ctx, userQuery, id).Scan(&actor.Username, &actor.Role, &actor.ScopeMode, &actor.PrincipalKind); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrEnrollmentForbidden
		}
		return User{}, fmt.Errorf("%w: %w", ErrEnrollmentAuthorityUnavailable, err)
	}
	return actor, nil
}

func enrollmentLabelMap(path []LabelValue) map[string]string {
	labels := make(map[string]string, len(path))
	for _, p := range path {
		if p.Key != "" && p.Value != "" {
			labels[p.Key] = p.Value
		}
	}
	return labels
}

func enrollmentTarget(rec EnrollmentRecord) EnrollmentOrganization {
	if rec.TargetOrg != nil {
		return *rec.TargetOrg
	}
	target := EnrollmentOrganization{Path: []LabelValue{}}
	if rec.LabelKey != "" && rec.LabelValue != "" {
		target.Path = append(target.Path, LabelValue{Key: rec.LabelKey, Value: rec.LabelValue})
	}
	return target
}

func decodeEnrollmentTarget(projectID string, raw []byte) (*EnrollmentOrganization, error) {
	if projectID == "" && len(raw) == 0 {
		return nil, nil
	}
	target := &EnrollmentOrganization{ProjectID: projectID}
	if err := json.Unmarshal(raw, &target.Path); err != nil {
		return nil, err
	}
	if target.ProjectID == "" || len(target.Path) == 0 {
		return nil, errors.New("incomplete stored enrollment organization")
	}
	target.NodeID = OrganizationNodeID(projectID, target.Path)
	return target, nil
}

func enrollmentProjectionPage() ScopedEnrollmentPage {
	return ScopedEnrollmentPage{
		Records: []ScopedEnrollmentRecord{},
		Counts: map[string]int{
			EnrollmentStatusPending: 0, EnrollmentStatusActive: 0,
			EnrollmentStatusRejected: 0, EnrollmentStatusRevoked: 0,
		},
	}
}

func enrollmentPageBounds(filter ScopedEnrollmentFilter) (int, int) {
	size := filter.PageSize
	if size != 10 && size != 20 && size != 50 {
		size = 10
	}
	return (min(100000, max(1, filter.Page)) - 1) * size, size
}

func enrollmentNodeMatches(target EnrollmentOrganization, node OrganizationNode) bool {
	if target.ProjectID != "" && target.ProjectID != node.ProjectID {
		return false
	}
	labels := enrollmentLabelMap(target.Path)
	if len(node.Path) == 0 {
		for _, dimension := range node.Dimensions {
			if labels[dimension] != "" {
				return true
			}
		}
		return false
	}
	return len(target.Path) >= len(node.Path) && slices.Equal(target.Path[:len(node.Path)], node.Path)
}

func (page *ScopedEnrollmentPage) project(rec EnrollmentRecord, exists bool, labels map[string]string,
	scope OrganizationScope, filter ScopedEnrollmentFilter, node *OrganizationNode, offset, size int) {
	target := enrollmentTarget(rec)
	targetVisible := scope.AllowsPath(target.ProjectID, target.Path)
	approved := rec.Status == EnrollmentStatusActive || rec.Status == EnrollmentStatusRevoked
	deviceVisible := exists && (scope.Nodes != nil || scope.AllowsLabels(labels))
	if !scope.Global && (approved && !deviceVisible || !approved && !targetVisible) {
		return
	}
	if node != nil && (!targetVisible || !enrollmentNodeMatches(target, *node)) {
		return
	}
	if !targetVisible {
		rec.TargetOrg = nil
		rec.LabelKey, rec.LabelValue = "", ""
	}
	if (filter.LabelKey != "" && filter.LabelKey != rec.LabelKey) ||
		(filter.LabelValue != "" && filter.LabelValue != rec.LabelValue) {
		return
	}
	if _, valid := page.Counts[rec.Status]; !valid {
		return
	}
	page.Counts[rec.Status]++
	if filter.Status != "" && filter.Status != rec.Status {
		return
	}
	page.Total++
	if page.Total <= offset || len(page.Records) == size {
		return
	}
	// Neither the legacy device credential nor an inaccessible historical
	// organization participates in the dashboard projection.
	rec.DeviceToken = ""
	if !scope.Global {
		rec.HardwareFingerprintHash = ""
	}
	page.Records = append(page.Records, ScopedEnrollmentRecord{EnrollmentRecord: rec, DeviceVisible: approved && deviceVisible})
}

func (s *PGStore) ListScopedEnrollments(ctx context.Context, actorID string, filter ScopedEnrollmentFilter) (ScopedEnrollmentPage, error) {
	page := enrollmentProjectionPage()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return page, fmt.Errorf("%w: %w", ErrEnrollmentAuthorityUnavailable, err)
	}
	defer tx.Rollback()
	_, scope, err := readDomainRBACActor(ctx, tx, actorID, "enrollment.read", false)
	if err != nil {
		return page, err
	}
	var node *OrganizationNode
	if filter.OrgNodeID != "" {
		snapshot, err := loadOrganizationSnapshot(ctx, tx, scope)
		if err != nil {
			return page, fmt.Errorf("%w: %w", ErrEnrollmentAuthorityUnavailable, err)
		}
		projected := snapshot.nodes[filter.OrgNodeID]
		if projected == nil {
			return page, nil
		}
		node = &projected.node
	}

	nodes, err := marshalRBACSelectors(scope.Nodes)
	if err != nil {
		return page, err
	}
	deviceVisible := "(d.id IS NOT NULL AND ($5 OR " + rbacNodePredicate("d.id", 6) + "))"
	pendingVisible := rbacPathPredicate("e.target_org_project_id", "e.target_org_labels", 6)
	rows, err := tx.QueryContext(ctx, `
		SELECT e.id, e.device_id, CASE WHEN $5 THEN e.hardware_fingerprint_hash ELSE '' END,
			e.installer_key_id, e.status, e.short_code, e.hostname, e.platform, e.os_arch, e.agent_version, e.client_ip,
			e.batch_label, e.label_key, e.label_value, '', e.decision_mode, e.first_seen_at, e.updated_at,
			e.approved_at, e.approved_by, e.rejected_at, e.rejected_by, e.revoked_at, e.revoked_by, e.reason,
			COALESCE(e.target_org_project_id, ''), e.target_org_labels,
			`+deviceVisible+`, labels.label_map
		FROM fleet.device_enrollments e
		JOIN fleet.enrollment_installer_keys k ON k.id=e.installer_key_id AND k.key_origin='manual'
		LEFT JOIN fleet.devices d ON d.id=e.device_id
		LEFT JOIN LATERAL (
			SELECT COALESCE(jsonb_object_agg(l.key, l.value), '{}'::jsonb) AS label_map
			FROM fleet.device_labels l WHERE l.device_id=d.id
		) labels ON true
		WHERE ($1='' OR e.device_id=$1) AND ($2='' OR e.installer_key_id=$2)
			AND ($3='' OR e.batch_label=$3)
			AND ($4='' OR strpos(lower(e.device_id), lower($4))>0 OR strpos(lower(e.hostname), lower($4))>0)
			AND ($5 OR CASE WHEN e.status IN ('active','revoked') THEN `+deviceVisible+`
				ELSE `+pendingVisible+` END)
		ORDER BY e.first_seen_at DESC, e.device_id`,
		filter.DeviceID, filter.InstallerKeyID, filter.BatchLabel, filter.Query, scope.Global, nodes)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	offset, size := enrollmentPageBounds(filter)
	for rows.Next() {
		var project string
		var targetJSON, labelsJSON []byte
		var exists bool
		rec, err := scanEnrollment(rows, &project, &targetJSON, &exists, &labelsJSON)
		if err != nil {
			return page, err
		}
		rec.TargetOrg, err = decodeEnrollmentTarget(project, targetJSON)
		if err != nil {
			return page, err
		}
		var labels map[string]string
		if err := json.Unmarshal(labelsJSON, &labels); err != nil {
			return page, err
		}
		page.project(rec, exists, labels, scope, filter, node, offset, size)
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	return page, tx.Commit()
}

func validateScopedApproval(scope OrganizationScope, selector EnrollmentSelector, override *EnrollmentOrganization) error {
	if !scope.Global && (len(selector.DeviceIDs) == 0 || selector.InstallerKeyID != "" ||
		selector.BatchLabel != "" || selector.LabelKey != "" || selector.LabelValue != "") {
		return ErrEnrollmentForbidden
	}
	if override != nil && (override.ProjectID == "" || len(override.Path) == 0 || len(selector.DeviceIDs) != 1 ||
		selector.InstallerKeyID != "" || selector.BatchLabel != "" || selector.LabelKey != "" || selector.LabelValue != "") {
		return ErrEnrollmentOrgInvalid
	}
	return nil
}

func approveScopeAllowed(scope OrganizationScope, rec EnrollmentRecord, deviceExists bool, labels map[string]string) bool {
	return scope.AllowsLabels(enrollmentLabelMap(enrollmentTarget(rec).Path)) &&
		(!deviceExists || scope.AllowsLabels(labels))
}

func authorizePendingEnrollment(ctx context.Context, tx *sql.Tx, actorID string, scope OrganizationScope, rec EnrollmentRecord, exists bool) error {
	target := enrollmentTarget(rec)
	if !scope.AllowsPath(target.ProjectID, target.Path) {
		return ErrEnrollmentForbidden
	}
	if exists {
		allowed, err := scope.allowsDevice(ctx, tx, rec.DeviceID)
		if err != nil {
			return err
		}
		inventory, err := ReadRBACActionAuthorityTx(ctx, tx, actorID, "device.read", []string{rec.DeviceID})
		if err != nil {
			return err
		}
		if !allowed || !inventory.Allowed {
			return ErrEnrollmentForbidden
		}
	}
	return nil
}

func lockEnrollmentDevice(ctx context.Context, tx *sql.Tx, deviceID string) (bool, map[string]string, error) {
	var id string
	err := tx.QueryRowContext(ctx, "SELECT id FROM fleet.devices WHERE id=$1 FOR UPDATE", deviceID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT key, value FROM fleet.device_labels WHERE device_id=$1 ORDER BY key FOR UPDATE", deviceID)
	if err != nil {
		return false, nil, err
	}
	defer rows.Close()
	labels := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return false, nil, err
		}
		labels[key] = value
	}
	return true, labels, rows.Err()
}

func lockEnrollmentTarget(ctx context.Context, tx *sql.Tx, rec *EnrollmentRecord) error {
	var project string
	var raw []byte
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(target_org_project_id,''), target_org_labels FROM fleet.device_enrollments WHERE id=$1`,
		rec.ID).Scan(&project, &raw); err != nil {
		return err
	}
	var err error
	rec.TargetOrg, err = decodeEnrollmentTarget(project, raw)
	return err
}

// lockExistingEnrollmentPath checks the already validated project prefix
// against the two B-1 sources. Hold evidence rows until approval commits.
func lockExistingEnrollmentPath(ctx context.Context, tx *sql.Tx, target EnrollmentOrganization) error {
	raw, err := json.Marshal(target.Path)
	if err != nil {
		return err
	}
	var exists int
	err = tx.QueryRowContext(ctx, `
		SELECT 1 FROM fleet.project_organization_paths
		WHERE project_id=$1 AND node_id=$2 AND path=$3::jsonb FOR SHARE`,
		target.ProjectID, OrganizationNodeID(target.ProjectID, target.Path), string(raw)).Scan(&exists)
	if err == nil || !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	keys := make([]string, len(target.Path))
	values := make([]string, len(target.Path))
	for i, label := range target.Path {
		keys[i], values[i] = label.Key, label.Value
	}
	rows, err := tx.QueryContext(ctx, `
		WITH candidate AS (
			SELECT l.device_id FROM fleet.device_labels l
			JOIN unnest($1::text[], $2::text[]) AS target(key, value)
				ON l.key=target.key AND l.value=target.value
			GROUP BY l.device_id HAVING COUNT(*)=$3
			ORDER BY l.device_id LIMIT 1
		)
		SELECT l.key, l.value FROM fleet.device_labels l JOIN candidate c ON c.device_id=l.device_id
		WHERE l.key=ANY($1::text[]) ORDER BY l.key FOR SHARE OF l`, pq.Array(keys), pq.Array(values), len(keys))
	if err != nil {
		return err
	}
	defer rows.Close()
	lockedLabels := make(map[string]string, len(keys))
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return err
		}
		lockedLabels[key] = value
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, label := range target.Path {
		if lockedLabels[label.Key] != label.Value {
			return ErrEnrollmentOrgInvalid
		}
	}
	return nil
}

func enrollmentRemovedLabels(old, next EnrollmentOrganization, project Project) []LabelValue {
	var remove []LabelValue
	// An old standalone label never proves which project owns it.
	if old.ProjectID == "" || old.ProjectID != next.ProjectID {
		return remove
	}
	kept := enrollmentLabelMap(next.Path)
	for _, value := range old.Path {
		if kept[value.Key] == "" && slices.Contains(project.Dimensions, value.Key) {
			remove = append(remove, value)
		}
	}
	return remove
}

func enrollmentRequest(rec EnrollmentRecord) EnrollmentRequest {
	return EnrollmentRequest{
		DeviceID: rec.DeviceID, HardwareFingerprintHash: rec.HardwareFingerprintHash,
		Hostname: rec.Hostname, Platform: rec.Platform, OSArch: rec.OSArch,
		AgentVersion: rec.AgentVersion, ClientIP: rec.ClientIP,
	}
}

// ApproveEnrollmentsScoped reuses the request's exclusive ScopeAuthority lease.
// Lock order is advisory, process, authority row, then actor and pending rows.
func (s *PGStore) ApproveEnrollmentsScoped(ctx context.Context, actorID string, selector EnrollmentSelector, override *EnrollmentOrganization) (int, error) {
	var count int
	err := withRBACMutation(ctx, s.db, func(tx *sql.Tx) error {
		var err error
		count, err = approveEnrollmentsScopedTx(ctx, tx, actorID, selector, override)
		return err
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

func approveEnrollmentsScopedTx(ctx context.Context, tx *sql.Tx, actorID string, selector EnrollmentSelector, override *EnrollmentOrganization) (int, error) {
	actor, scope, err := readDomainRBACActor(ctx, tx, actorID, "enrollment.approve", true)
	if err != nil {
		return 0, err
	}
	if err := validateScopedApproval(scope, selector, override); err != nil {
		return 0, err
	}
	shortCode := selector.ShortCode
	selector.ShortCode = ""
	records, err := pgSelectEnrollmentsForTransitionTx(ctx, tx, selector, EnrollmentStatusActive)
	if err != nil {
		return 0, err
	}
	for i := range records {
		if err := lockEnrollmentTarget(ctx, tx, &records[i]); err != nil {
			return 0, err
		}
		exists, _, err := lockEnrollmentDevice(ctx, tx, records[i].DeviceID)
		if err != nil {
			return 0, fmt.Errorf("%w: %w", ErrEnrollmentAuthorityUnavailable, err)
		}
		if err := authorizePendingEnrollment(ctx, tx, actorID, scope, records[i], exists); err != nil {
			return 0, err
		}
	}
	if len(records) == 0 || len(selector.DeviceIDs) > 0 && len(records) != len(selector.DeviceIDs) {
		return 0, ErrEnrollmentStateChanged
	}
	if shortCode != "" && (len(records) != 1 || records[0].ShortCode != shortCode) {
		return 0, ErrEnrollmentStateChanged
	}
	var project Project
	if override != nil {
		// Do not reveal dictionary existence to callers outside target scope.
		if !scope.AllowsPath(override.ProjectID, override.Path) {
			return 0, ErrEnrollmentForbidden
		}
		project, err = lockOrganizationPath(ctx, tx, override.ProjectID, override.Path)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) || errors.Is(err, ErrInvalidOrganizationPath) || errors.Is(err, ErrControlledLabelValue) {
				return 0, ErrEnrollmentOrgInvalid
			}
			return 0, fmt.Errorf("%w: %w", ErrEnrollmentAuthorityUnavailable, err)
		}
		if err := lockExistingEnrollmentPath(ctx, tx, *override); err != nil {
			if errors.Is(err, ErrEnrollmentOrgInvalid) {
				return 0, err
			}
			return 0, fmt.Errorf("%w: %w", ErrEnrollmentAuthorityUnavailable, err)
		}
	}
	now := time.Now()
	var scopeShrank bool
	for _, rec := range records {
		if err := recordScopedEnrollmentApproval(ctx, tx, actor, rec, override, project, now, &scopeShrank); err != nil {
			return 0, err
		}
	}
	if scopeShrank {
		if err := bumpRBACVersion(ctx, tx); err != nil {
			return 0, err
		}
	}
	return len(records), nil
}

func recordScopedEnrollmentApproval(ctx context.Context, tx *sql.Tx, actor User, rec EnrollmentRecord,
	override *EnrollmentOrganization, project Project, now time.Time, scopeShrank *bool) error {
	old := enrollmentTarget(rec)
	next := old
	token := rec.DeviceToken
	if token == "" {
		var err error
		token, err = GenerateDeviceToken()
		if err != nil {
			return err
		}
	}
	key := EnrollmentInstallerKey{BatchLabel: rec.BatchLabel, LabelKey: rec.LabelKey, LabelValue: rec.LabelValue}
	if override != nil {
		next = EnrollmentOrganization{ProjectID: override.ProjectID, Path: override.Path}
		next.NodeID = OrganizationNodeID(next.ProjectID, next.Path)
		key.LabelKey, key.LabelValue = "", ""
	}
	if rec.DeviceToken == "" || override != nil {
		if err := pgUpsertDeviceForEnrollmentTx(ctx, tx, enrollmentRequest(rec), key, token, scopeShrank); err != nil {
			return err
		}
	}
	if override != nil {
		var before map[string][]LabelValue
		if scopeShrank != nil {
			var err error
			before, err = readEnrollmentMemberships(ctx, tx, rec.DeviceID)
			if err != nil {
				return err
			}
		}
		for _, label := range enrollmentRemovedLabels(old, next, project) {
			if _, err := tx.ExecContext(ctx, `DELETE FROM fleet.device_labels
				WHERE device_id=$1 AND key=$2 AND value=$3 AND source='enroll'`, rec.DeviceID, label.Key, label.Value); err != nil {
				return err
			}
		}
		for _, label := range next.Path {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO fleet.device_labels (device_id, key, value, source, locked, updated_at)
				VALUES ($1,$2,$3,'enroll',true,$4)
				ON CONFLICT (device_id,key) DO UPDATE SET
					value=EXCLUDED.value, source=EXCLUDED.source, locked=EXCLUDED.locked, updated_at=EXCLUDED.updated_at`,
				rec.DeviceID, label.Key, label.Value, now); err != nil {
				return err
			}
		}
		if scopeShrank != nil {
			if err := recordEnrollmentMembershipShrink(ctx, tx, rec.DeviceID, before, scopeShrank); err != nil {
				return err
			}
		}
		pathJSON, err := json.Marshal(next.Path)
		if err != nil {
			return err
		}
		leaf := next.Path[len(next.Path)-1]
		if _, err := tx.ExecContext(ctx, `
			UPDATE fleet.device_enrollments SET target_org_project_id=$2, target_org_labels=$3::jsonb,
				label_key=$4,label_value=$5 WHERE id=$1`, rec.ID, next.ProjectID, string(pathJSON), leaf.Key, leaf.Value); err != nil {
			return err
		}
	}
	if err := pgUpdateEnrollmentStatusTx(ctx, tx, rec.DeviceID, EnrollmentStatusActive, token, actor.Username, "", now); err != nil {
		return err
	}
	oldJSON, err := json.Marshal(old)
	if err != nil {
		return err
	}
	newJSON, err := json.Marshal(next)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO fleet.device_enrollment_approval_audit
			(enrollment_id, device_id, actor_user_id, actor_username, old_org, new_org, created_at)
		VALUES($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7)`,
		rec.ID, rec.DeviceID, actor.ID, actor.Username, string(oldJSON), string(newJSON), now)
	return err
}
