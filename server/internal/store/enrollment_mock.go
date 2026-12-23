package store

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

func (s *MockStore) CreateInstallerKey(ctx context.Context, key EnrollmentInstallerKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, exists := s.installerKeys[key.ID]; !key.isManual() || exists && !existing.isManual() {
		return sql.ErrNoRows
	}
	key.KeyOrigin = InstallerKeyOriginManual
	if key.CreatedAt.IsZero() {
		key.CreatedAt = time.Now()
	}
	if key.SecretPlaintext != "" {
		key.SecretHash = HashInstallerKey(key.SecretPlaintext)
	}
	s.installerKeys[key.ID] = key
	s.appendInstallerKeyEventLocked(key.ID, "create", key.CreatedBy, "")
	return nil
}

func (s *MockStore) ListInstallerKeys(ctx context.Context, filter EnrollmentInstallerKeyFilter) ([]EnrollmentInstallerKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []EnrollmentInstallerKey
	for _, key := range s.installerKeys {
		if !key.isManual() || filter.ID != "" && key.ID != filter.ID {
			continue
		}
		if filter.BatchLabel != "" && key.BatchLabel != filter.BatchLabel {
			continue
		}
		if filter.LabelKey != "" && key.LabelKey != filter.LabelKey {
			continue
		}
		if filter.LabelValue != "" && key.LabelValue != filter.LabelValue {
			continue
		}
		if filter.Revoked != nil && key.Revoked != *filter.Revoked {
			continue
		}
		out = append(out, key)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *MockStore) RotateInstallerKey(ctx context.Context, oldID string, key EnrollmentInstallerKey, actor, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.installerKeys[oldID]
	if existing, exists := s.installerKeys[key.ID]; !ok || old.Revoked || !old.isManual() ||
		!key.isManual() || exists && !existing.isManual() {
		return sql.ErrNoRows
	}
	key.KeyOrigin = InstallerKeyOriginManual
	old.Revoked = true
	s.installerKeys[oldID] = old
	if key.CreatedAt.IsZero() {
		key.CreatedAt = time.Now()
	}
	if key.SecretPlaintext != "" {
		key.SecretHash = HashInstallerKey(key.SecretPlaintext)
	}
	s.installerKeys[key.ID] = key
	s.appendInstallerKeyEventLocked(oldID, "rotate_old", actor, reason)
	s.appendInstallerKeyEventLocked(key.ID, "rotate_new", actor, "rotated from "+oldID)
	return nil
}

func (s *MockStore) RevokeInstallerKey(ctx context.Context, id, actor, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.installerKeys[id]
	if !ok || key.Revoked || !key.isManual() {
		return sql.ErrNoRows
	}
	key.Revoked = true
	s.installerKeys[id] = key
	s.appendInstallerKeyEventLocked(id, "revoke", actor, reason)
	return nil
}

func (s *MockStore) ListInstallerKeyEvents(ctx context.Context, keyID string, limit int) ([]EnrollmentInstallerKeyEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []EnrollmentInstallerKeyEvent
	for _, ev := range s.installerEvents {
		if !s.manualInstallerKeyLocked(ev.KeyID) || keyID != "" && ev.KeyID != keyID {
			continue
		}
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *MockStore) manualInstallerKeyLocked(id string) bool {
	key, ok := s.installerKeys[id]
	return ok && key.isManual()
}

func (s *MockStore) manualEnrollmentLocked(rec EnrollmentRecord) bool {
	key, ok := s.installerKeys[rec.InstallerKeyID]
	// Existing mock fixtures can seed an enrollment directly without a key row.
	return !ok || key.isManual()
}

func (s *MockStore) appendInstallerKeyEventLocked(keyID, action, actor, reason string) {
	s.installerEvents = append(s.installerEvents, EnrollmentInstallerKeyEvent{
		ID:        int64(len(s.installerEvents) + 1),
		KeyID:     keyID,
		Action:    strings.TrimSpace(action),
		Actor:     strings.TrimSpace(actor),
		Reason:    strings.TrimSpace(reason),
		CreatedAt: time.Now(),
	})
}

func (s *MockStore) EnrollDevice(ctx context.Context, req EnrollmentRequest) (EnrollmentResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req = normalizeEnrollmentRequest(req)
	now := time.Now()
	if err := validateEnrollmentRequest(req, now); err != nil {
		return EnrollmentResult{Status: EnrollmentStatusRejected, Message: err.Error(), DeviceID: req.DeviceID, RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds}, nil
	}
	if rec, ok := s.enrollments[req.DeviceID]; ok {
		if !s.manualEnrollmentLocked(rec) {
			return EnrollmentResult{Status: EnrollmentStatusRejected, Message: "invalid enrollment", DeviceID: req.DeviceID, RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds}, nil
		}
		if rec.HardwareFingerprintHash != req.HardwareFingerprintHash {
			return EnrollmentResult{Status: EnrollmentStatusRejected, Message: "device_id fingerprint mismatch", DeviceID: req.DeviceID, RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds}, nil
		}
		key, ok := s.installerKeys[req.InstallerKeyID]
		if !ok || !key.isManual() {
			return EnrollmentResult{Status: EnrollmentStatusRejected, Message: "installer key not found", DeviceID: req.DeviceID, RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds}, nil
		}
		if err := validateInstallerKey(key, req, now, false); err != nil {
			return EnrollmentResult{Status: EnrollmentStatusRejected, Message: err.Error(), DeviceID: req.DeviceID, RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds}, nil
		}
		nonceKey := req.InstallerKeyID + "\x00" + req.Nonce
		if s.enrollmentNonces[nonceKey] {
			return EnrollmentResult{}, ErrEnrollmentReplay
		}
		s.enrollmentNonces[nonceKey] = true
		if rec.Status == EnrollmentStatusActive {
			return activeEnrollmentResult(rec), nil
		}
		return pendingEnrollmentResult(rec), nil
	}
	key, ok := s.installerKeys[req.InstallerKeyID]
	if !ok || !key.isManual() {
		return EnrollmentResult{Status: EnrollmentStatusRejected, Message: "installer key not found", DeviceID: req.DeviceID, RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds}, nil
	}
	if err := validateInstallerKey(key, req, now, true); err != nil {
		return EnrollmentResult{Status: EnrollmentStatusRejected, Message: err.Error(), DeviceID: req.DeviceID, RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds}, nil
	}
	nonceKey := req.InstallerKeyID + "\x00" + req.Nonce
	if s.enrollmentNonces[nonceKey] {
		return EnrollmentResult{}, ErrEnrollmentReplay
	}
	s.enrollmentNonces[nonceKey] = true

	status := EnrollmentStatusActive
	decision := EnrollmentDecisionAuto
	token := ""
	if key.RequireApproval {
		status = EnrollmentStatusPending
		decision = EnrollmentDecisionApproval
	} else {
		var err error
		token, err = GenerateDeviceToken()
		if err != nil {
			return EnrollmentResult{}, err
		}
		s.upsertMockDeviceFromEnrollment(req, key, token)
	}
	rec := EnrollmentRecord{
		ID:                      int64(len(s.enrollments) + 1),
		DeviceID:                req.DeviceID,
		HardwareFingerprintHash: req.HardwareFingerprintHash,
		InstallerKeyID:          req.InstallerKeyID,
		Status:                  status,
		ShortCode:               req.ShortCode,
		Hostname:                req.Hostname,
		Platform:                req.Platform,
		OSArch:                  req.OSArch,
		AgentVersion:            req.AgentVersion,
		ClientIP:                req.ClientIP,
		BatchLabel:              key.BatchLabel,
		LabelKey:                key.LabelKey,
		LabelValue:              key.LabelValue,
		DeviceToken:             token,
		DecisionMode:            decision,
		FirstSeenAt:             now,
		UpdatedAt:               now,
	}
	s.enrollments[req.DeviceID] = rec
	key.EnrollCount++
	s.installerKeys[key.ID] = key
	if status == EnrollmentStatusActive {
		return EnrollmentResult{Status: status, Accepted: true, Message: "active", DeviceID: req.DeviceID, DeviceToken: token}, nil
	}
	return EnrollmentResult{Status: status, Message: "pending approval", DeviceID: req.DeviceID, RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds}, nil
}

func (s *MockStore) ListEnrollments(ctx context.Context, filter EnrollmentFilter) ([]EnrollmentRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []EnrollmentRecord
	for _, rec := range s.enrollments {
		if filter.ManualOnly && !s.manualEnrollmentLocked(rec) {
			continue
		}
		if filter.Status != "" && rec.Status != filter.Status {
			continue
		}
		if filter.DeviceID != "" && rec.DeviceID != filter.DeviceID {
			continue
		}
		if filter.InstallerKeyID != "" && rec.InstallerKeyID != filter.InstallerKeyID {
			continue
		}
		if filter.BatchLabel != "" && rec.BatchLabel != filter.BatchLabel {
			continue
		}
		if filter.LabelKey != "" && rec.LabelKey != filter.LabelKey {
			continue
		}
		if filter.LabelValue != "" && rec.LabelValue != filter.LabelValue {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FirstSeenAt.After(out[j].FirstSeenAt) })
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *MockStore) ApproveEnrollments(ctx context.Context, selector EnrollmentSelector, actor string) (int, error) {
	return s.transitionMockEnrollments(selector, actor, "", EnrollmentStatusActive)
}

func (s *MockStore) RejectEnrollments(ctx context.Context, selector EnrollmentSelector, actor, reason string) (int, error) {
	return s.transitionMockEnrollments(selector, actor, reason, EnrollmentStatusRejected)
}

func (s *MockStore) RevokeEnrollment(ctx context.Context, deviceID, actor, reason string) error {
	n, err := s.transitionMockEnrollments(EnrollmentSelector{DeviceIDs: []string{deviceID}}, actor, reason, EnrollmentStatusRevoked)
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *MockStore) transitionMockEnrollments(selector EnrollmentSelector, actor, reason, status string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	now := time.Now()
	for id, rec := range s.enrollments {
		if !s.manualEnrollmentLocked(rec) || !selectorMatchesEnrollment(selector, rec) {
			continue
		}
		switch status {
		case EnrollmentStatusActive:
			if rec.Status != EnrollmentStatusPending {
				continue
			}
			if rec.DeviceToken == "" {
				token, err := GenerateDeviceToken()
				if err != nil {
					return 0, err
				}
				rec.DeviceToken = token
			}
			rec.Status = status
			rec.ApprovedAt = &now
			rec.ApprovedBy = actor
			s.upsertMockDeviceFromEnrollment(EnrollmentRequest{
				DeviceID:                rec.DeviceID,
				HardwareFingerprintHash: rec.HardwareFingerprintHash,
				Hostname:                rec.Hostname,
				Platform:                rec.Platform,
				AgentVersion:            rec.AgentVersion,
			}, EnrollmentInstallerKey{LabelKey: rec.LabelKey, LabelValue: rec.LabelValue, BatchLabel: rec.BatchLabel}, rec.DeviceToken)
		case EnrollmentStatusRejected:
			if rec.Status != EnrollmentStatusPending {
				continue
			}
			rec.Status = status
			rec.RejectedAt = &now
			rec.RejectedBy = actor
			rec.Reason = reason
		case EnrollmentStatusRevoked:
			if rec.Status != EnrollmentStatusActive {
				continue
			}
			rec.Status = status
			rec.DeviceToken = ""
			rec.RevokedAt = &now
			rec.RevokedBy = actor
			rec.Reason = reason
			for i := range s.devices {
				if s.devices[i].ID == rec.DeviceID {
					s.devices[i].Token = ""
					s.devices[i].Status = device.StatusOffline
				}
			}
		default:
			return 0, fmt.Errorf("unsupported enrollment status: %s", status)
		}
		rec.UpdatedAt = now
		s.enrollments[id] = rec
		count++
	}
	return count, nil
}

func selectorMatchesEnrollment(selector EnrollmentSelector, rec EnrollmentRecord) bool {
	if selector.ShortCode != "" && selector.ShortCode != rec.ShortCode {
		return false
	}
	if len(selector.DeviceIDs) > 0 {
		found := false
		for _, id := range selector.DeviceIDs {
			if id == rec.DeviceID {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if selector.InstallerKeyID != "" && selector.InstallerKeyID != rec.InstallerKeyID {
		return false
	}
	if selector.BatchLabel != "" && selector.BatchLabel != rec.BatchLabel {
		return false
	}
	if selector.LabelKey != "" && selector.LabelKey != rec.LabelKey {
		return false
	}
	if selector.LabelValue != "" && selector.LabelValue != rec.LabelValue {
		return false
	}
	return true
}

func (s *MockStore) upsertMockDeviceFromEnrollment(req EnrollmentRequest, key EnrollmentInstallerKey, token string) {
	name := req.Hostname
	if name == "" {
		name = req.DeviceID
	}
	devType := req.Platform
	if devType == "" {
		devType = "auto-enrolled"
	}
	for i := range s.devices {
		if s.devices[i].ID == req.DeviceID {
			s.devices[i].Name = name
			s.devices[i].Type = devType
			s.devices[i].Token = token
			s.devices[i].Platform = req.Platform
			s.devices[i].OSArch = req.OSArch
			s.devices[i].AgentVersion = req.AgentVersion
			s.devices[i].Firmware = ""
			return
		}
	}
	s.devices = append(s.devices, device.Device{
		ID:            req.DeviceID,
		Name:          name,
		Type:          devType,
		Address:       key.BatchLabel,
		Status:        device.StatusOffline,
		LastHeartbeat: time.Now(),
		Platform:      req.Platform,
		OSArch:        req.OSArch,
		AgentVersion:  req.AgentVersion,
		InstalledAt:   time.Now(),
		Token:         token,
	})
}

func (s *MockStore) enrollmentActorLocked(id string) (User, error) {
	for _, user := range s.users {
		if user.ID == id {
			user.LabelGrants = s.listUserLabelGrantsLocked(id)
			return user, nil
		}
	}
	return User{}, ErrEnrollmentForbidden
}

func (s *MockStore) enrollmentDeviceLocked(deviceID string) (bool, map[string]string) {
	for _, dev := range s.devices {
		if dev.ID != deviceID {
			continue
		}
		labels := make(map[string]string, len(s.deviceLabels[deviceID])+1)
		for key, label := range s.deviceLabels[deviceID] {
			labels[key] = label.Value
		}
		if _, exists := labels["region"]; !exists && dev.Region != "" {
			labels["region"] = dev.Region
		}
		return true, labels
	}
	return false, nil
}

func (s *MockStore) ListScopedEnrollments(ctx context.Context, actorID string, filter ScopedEnrollmentFilter) (ScopedEnrollmentPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	page := enrollmentProjectionPage()
	actor, err := s.enrollmentActorLocked(actorID)
	if err != nil {
		return page, err
	}
	scope, err := enrollmentActorScope(actor, false)
	if err != nil {
		return page, err
	}
	if err := ctx.Err(); err != nil {
		return page, err
	}
	var node *OrganizationNode
	if filter.OrgNodeID != "" {
		snapshot := s.organizationSnapshotLocked(scope, false)
		projected := snapshot.nodes[filter.OrgNodeID]
		if projected == nil {
			return page, nil
		}
		node = &projected.node
	}
	query := strings.ToLower(filter.Query)
	records := make([]EnrollmentRecord, 0, len(s.enrollments))
	for _, rec := range s.enrollments {
		if !s.manualEnrollmentLocked(rec) ||
			(filter.DeviceID != "" && filter.DeviceID != rec.DeviceID) ||
			(filter.InstallerKeyID != "" && filter.InstallerKeyID != rec.InstallerKeyID) ||
			(filter.BatchLabel != "" && filter.BatchLabel != rec.BatchLabel) ||
			(!strings.Contains(strings.ToLower(rec.DeviceID), query) && !strings.Contains(strings.ToLower(rec.Hostname), query)) {
			continue
		}
		records = append(records, rec)
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].FirstSeenAt.Equal(records[j].FirstSeenAt) {
			return records[i].DeviceID < records[j].DeviceID
		}
		return records[i].FirstSeenAt.After(records[j].FirstSeenAt)
	})
	offset, size := enrollmentPageBounds(filter)
	for _, rec := range records {
		exists, labels := s.enrollmentDeviceLocked(rec.DeviceID)
		if rec.TargetOrg != nil {
			target := *rec.TargetOrg
			target.Path = append([]LabelValue(nil), target.Path...)
			rec.TargetOrg = &target
		}
		page.project(rec, exists, labels, scope, filter, node, offset, size)
	}
	return page, nil
}

func (s *MockStore) ApproveEnrollmentsScoped(ctx context.Context, actorID string, selector EnrollmentSelector, override *EnrollmentOrganization) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	actor, err := s.enrollmentActorLocked(actorID)
	if err != nil {
		return 0, err
	}
	scope, err := enrollmentActorScope(actor, true)
	if err != nil {
		return 0, err
	}
	if err := validateScopedApproval(scope, selector, override); err != nil {
		return 0, err
	}
	shortCode := selector.ShortCode
	selector.ShortCode = ""
	var matches []EnrollmentRecord
	for _, rec := range s.enrollments {
		if !s.manualEnrollmentLocked(rec) || rec.Status != EnrollmentStatusPending || !selectorMatchesEnrollment(selector, rec) {
			continue
		}
		exists, labels := s.enrollmentDeviceLocked(rec.DeviceID)
		if !approveScopeAllowed(scope, rec, exists, labels) {
			return 0, ErrEnrollmentForbidden
		}
		matches = append(matches, rec)
	}
	if len(matches) == 0 || len(selector.DeviceIDs) > 0 && len(matches) != len(selector.DeviceIDs) {
		return 0, ErrEnrollmentStateChanged
	}
	if shortCode != "" && (len(matches) != 1 || matches[0].ShortCode != shortCode) {
		return 0, ErrEnrollmentStateChanged
	}
	var project Project
	if override != nil {
		if !scope.AllowsLabels(enrollmentLabelMap(override.Path)) {
			return 0, ErrEnrollmentForbidden
		}
		var ok bool
		project, ok = s.projects[override.ProjectID]
		if !ok || validateOrganizationPathShape(project, override.Path) != nil {
			return 0, ErrEnrollmentOrgInvalid
		}
		for i, label := range override.Path {
			key := s.labelKeys[label.Key]
			if label.Key != project.Dimensions[i] || key.Kind != LabelKindDimension ||
				!key.Controlled || !s.labelValues[label.Key][label.Value] {
				return 0, ErrEnrollmentOrgInvalid
			}
		}
		snapshot := s.organizationSnapshotLocked(scope, false)
		if snapshot.nodes[OrganizationNodeID(override.ProjectID, override.Path)] == nil {
			return 0, ErrEnrollmentOrgInvalid
		}
	}

	// Stage all credentials before any in-memory mutation, as PostgreSQL does
	// under the transaction.
	for i := range matches {
		if matches[i].DeviceToken != "" {
			continue
		}
		token, err := GenerateDeviceToken()
		if err != nil {
			return 0, err
		}
		matches[i].DeviceToken = token
	}
	now := time.Now()
	for _, rec := range matches {
		old := enrollmentTarget(rec)
		next := old
		if override != nil {
			next = EnrollmentOrganization{ProjectID: override.ProjectID, Path: append([]LabelValue(nil), override.Path...)}
			next.NodeID = OrganizationNodeID(next.ProjectID, next.Path)
			rec.TargetOrg = &next
			leaf := next.Path[len(next.Path)-1]
			rec.LabelKey, rec.LabelValue = leaf.Key, leaf.Value
			for _, label := range enrollmentRemovedLabels(old, next, project) {
				current := s.deviceLabels[rec.DeviceID][label.Key]
				if current.Value == label.Value && current.Source == enrollmentLabelSource {
					delete(s.deviceLabels[rec.DeviceID], label.Key)
				}
			}
		}
		if s.enrollments[rec.DeviceID].DeviceToken == "" || override != nil {
			key := EnrollmentInstallerKey{BatchLabel: rec.BatchLabel}
			s.upsertMockDeviceFromEnrollment(enrollmentRequest(rec), key, rec.DeviceToken)
			labels := s.deviceLabels[rec.DeviceID]
			if labels == nil {
				labels = make(map[string]DeviceLabel)
				s.deviceLabels[rec.DeviceID] = labels
			}
			for _, label := range next.Path {
				labels[label.Key] = DeviceLabel{DeviceID: rec.DeviceID, Key: label.Key, Value: label.Value,
					Source: enrollmentLabelSource, Locked: true, UpdatedAt: now}
			}
		}
		rec.Status, rec.ApprovedBy, rec.Reason = EnrollmentStatusActive, actor.Username, ""
		rec.ApprovedAt, rec.UpdatedAt = &now, now
		s.enrollments[rec.DeviceID] = rec
		s.enrollmentApprovalAudit = append(s.enrollmentApprovalAudit, enrollmentApprovalAudit{
			enrollmentID: rec.ID, deviceID: rec.DeviceID, actorID: actor.ID, actorName: actor.Username,
			oldOrg: old, newOrg: next, createdAt: now,
		})
	}
	return len(matches), nil
}
