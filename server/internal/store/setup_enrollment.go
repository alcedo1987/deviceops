package store

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/lib/pq"
)

func setupSafeText(v string, max int) bool {
	return len(v) <= max && utf8.ValidString(v) && !strings.ContainsFunc(v, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) })
}

func setupValidEnrollment(req EnrollmentRequest, now time.Time) bool {
	return validateEnrollmentRequest(req, now) == nil &&
		setupASCII(req.DeviceID, 1, 80, "-_.:") && setupHex(req.HardwareFingerprintHash, 64) &&
		setupASCII(req.Nonce, 1, 128, "-_") && setupASCII(req.ShortCode, 1, 32, "-") &&
		setupHex(req.InstallerKeyProof, 64) && setupPlatform(req.Platform) && setupSafeText(req.Hostname, 200) &&
		setupSafeText(req.OSArch, 64) && setupSafeText(req.AgentVersion, 64)
}

func (s *SetupStore) Enroll(ctx context.Context, in EnrollmentRequest) (EnrollmentResult, error) {
	req := normalizeEnrollmentRequest(in)
	id, ok := strings.CutPrefix(req.InstallerKeyID, "setup_")
	if !ok || !setupUUID(id) {
		return EnrollmentResult{}, ErrSetupUnavailable
	}
	tx, now, err := beginSetup(ctx, s.pg, true)
	if err != nil {
		return EnrollmentResult{}, err
	}
	defer tx.Rollback()
	if !setupValidEnrollment(req, now) {
		return EnrollmentResult{}, ErrSetupUnavailable
	}
	codeID, err := setupSessionCodeID(ctx, tx, id)
	if err != nil {
		return EnrollmentResult{}, err
	}
	code, err := loadSetupCode(ctx, tx, codeID, false)
	if err != nil {
		return EnrollmentResult{}, err
	}
	issuer, scope, err := setupIssuer(ctx, tx, code)
	if err != nil {
		return EnrollmentResult{}, err
	}
	code, err = loadSetupCode(ctx, tx, codeID, true)
	if err != nil {
		return EnrollmentResult{}, err
	}
	v, err := loadSetupSession(ctx, tx, id, true)
	if err != nil {
		return EnrollmentResult{}, err
	}
	if v.keyID != req.InstallerKeyID || v.Platform != req.Platform || v.revoked != nil || !now.Before(v.credentialDeadline) ||
		(v.Stage != "install" && v.Stage != "pending" && v.Stage != "complete") ||
		(code.RevokedAt != nil && v.ApprovedAt == nil) || !verifyInstallerKeyProof(s.installerSecret(id), req) {
		return EnrollmentResult{}, ErrSetupUnavailable
	}
	var placeholder bool
	err = tx.QueryRowContext(ctx, `SELECT true FROM fleet.enrollment_installer_keys WHERE id=$1
		AND key_origin='setup_session' AND revoked AND secret_cipher IS NULL FOR SHARE`, v.keyID).Scan(&placeholder)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrSetupUnavailable
	}
	if err != nil {
		return EnrollmentResult{}, err
	}
	rec, exists, err := pgGetEnrollmentByDeviceTx(ctx, tx, req.DeviceID)
	if err != nil {
		return EnrollmentResult{}, err
	}
	if exists {
		if rec.ID != v.enrollmentID || rec.InstallerKeyID != v.keyID || v.DeviceID != req.DeviceID || rec.Platform != req.Platform ||
			!hmac.Equal([]byte(rec.HardwareFingerprintHash), []byte(req.HardwareFingerprintHash)) ||
			(rec.Status != EnrollmentStatusActive && rec.Status != EnrollmentStatusPending) {
			return EnrollmentResult{}, ErrSetupUnavailable
		}
	} else {
		if v.enrollmentID != 0 || v.Stage != "install" {
			return EnrollmentResult{}, ErrSetupUnavailable
		}
		// Serialize with other management writers, and check physical identity
		// independently of the device ID derived from the session-specific key.
		var duplicate bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM fleet.device_enrollments
			WHERE hardware_fingerprint_hash=$1) OR EXISTS(SELECT 1 FROM fleet.devices WHERE id=$2)`,
			req.HardwareFingerprintHash, req.DeviceID).Scan(&duplicate)
		if err != nil {
			return EnrollmentResult{}, err
		}
		if duplicate {
			return EnrollmentResult{}, ErrSetupUnavailable
		}
	}
	if _, err = setupRevalidateKit(ctx, tx, code, v.Platform, scope); err != nil {
		return EnrollmentResult{}, err
	}
	if err = pgInsertEnrollmentNonceTx(ctx, tx, req.InstallerKeyID, req.Nonce, req.DeviceID, now); err != nil {
		var pgErr *pq.Error
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return EnrollmentResult{}, ErrEnrollmentReplay
		}
		return EnrollmentResult{}, err
	}
	if exists {
		if err = tx.Commit(); err != nil {
			return EnrollmentResult{}, err
		}
		if rec.Status == EnrollmentStatusActive {
			return activeEnrollmentResult(rec), nil
		}
		return pendingEnrollmentResult(rec), nil
	}
	target := EnrollmentOrganization{ProjectID: code.ProjectID, NodeID: code.OrgNodeID, Path: code.OrgPath}
	rec = EnrollmentRecord{DeviceID: req.DeviceID, HardwareFingerprintHash: req.HardwareFingerprintHash, InstallerKeyID: req.InstallerKeyID,
		Status: EnrollmentStatusPending, ShortCode: req.ShortCode, Hostname: req.Hostname, Platform: req.Platform,
		OSArch: req.OSArch, AgentVersion: req.AgentVersion, DecisionMode: EnrollmentDecisionApproval, FirstSeenAt: now, UpdatedAt: now, TargetOrg: &target}
	if code.ApprovalMode == "auto" {
		rec.DecisionMode = EnrollmentDecisionAuto
	}
	if err = pgInsertEnrollmentTx(ctx, tx, rec); err != nil {
		return EnrollmentResult{}, err
	}
	err = tx.QueryRowContext(ctx, `SELECT id FROM fleet.device_enrollments WHERE device_id=$1`, req.DeviceID).Scan(&rec.ID)
	if err != nil {
		return EnrollmentResult{}, err
	}
	pathJSON, err := json.Marshal(target.Path)
	if err != nil {
		return EnrollmentResult{}, err
	}
	leaf := target.Path[len(target.Path)-1]
	if _, err = tx.ExecContext(ctx, `UPDATE fleet.device_enrollments SET target_org_project_id=$2,target_org_labels=$3::jsonb,
		label_key=$4,label_value=$5 WHERE id=$1`, rec.ID, target.ProjectID, string(pathJSON), leaf.Key, leaf.Value); err != nil {
		return EnrollmentResult{}, err
	}
	rec.LabelKey, rec.LabelValue = leaf.Key, leaf.Value
	if _, err = tx.ExecContext(ctx, `UPDATE fleet.setup_install_sessions SET stage='pending',device_id=$2,enrollment_id=$3,
		updated_at=$4,version=version+1 WHERE install_session_id=$1`, v.SessionID, rec.DeviceID, rec.ID, now); err != nil {
		return EnrollmentResult{}, err
	}
	if err = setupAudit(ctx, tx, v.CodeID, v.SessionID, "", "enroll_pending", "ok", "install", "pending", v.Version+1, now); err != nil {
		return EnrollmentResult{}, err
	}
	v.Stage, v.Version = "pending", v.Version+1
	if code.ApprovalMode == "auto" {
		project, err := lockOrganizationPath(ctx, tx, target.ProjectID, target.Path)
		if err != nil {
			return EnrollmentResult{}, err
		}
		rec, err = setupApproveRegistration(ctx, tx, v, rec, issuer, target, project, "auto_approved", "", now)
		if err != nil {
			return EnrollmentResult{}, err
		}
	}
	if err = tx.Commit(); err != nil {
		return EnrollmentResult{}, err
	}
	if rec.Status == EnrollmentStatusActive {
		return activeEnrollmentResult(rec), nil
	}
	return pendingEnrollmentResult(rec), nil
}

func setupApproveRegistration(ctx context.Context, tx *sql.Tx, v storedSetupSession, rec EnrollmentRecord, actor User,
	target EnrollmentOrganization, project Project, event, reason string, now time.Time) (EnrollmentRecord, error) {
	token, err := GenerateDeviceToken()
	if err != nil {
		return rec, err
	}
	name := rec.Hostname
	if name == "" {
		name = rec.DeviceID
	}
	// Never use the historical upsert against an unrelated device. Reserve
	// the new identity first; the shared approval helper now owns that row.
	result, err := tx.ExecContext(ctx, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,
		stats,token,platform,os_arch,agent_version)
		VALUES($1,$2,$3,'', $4, $5,'','{}'::jsonb,$5,'{}'::jsonb,$6,$3,NULLIF($7,''),NULLIF($8,''))
		ON CONFLICT(id) DO NOTHING`, rec.DeviceID, name, rec.Platform, device.StatusOffline, now, token, rec.OSArch, rec.AgentVersion)
	if err != nil {
		return rec, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return rec, err
	}
	if count != 1 {
		return rec, ErrSetupConflict
	}
	rec.DeviceToken = token
	// The conflict-rejecting INSERT above guarantees this is a new device.
	// It cannot remove an existing effective membership or bump authz_version.
	if err = recordScopedEnrollmentApproval(ctx, tx, actor, rec, &target, project, now, nil); err != nil {
		return rec, err
	}
	if reason != "" {
		if _, err = tx.ExecContext(ctx, "UPDATE fleet.device_enrollments SET reason=$2 WHERE id=$1", rec.ID, reason); err != nil {
			return rec, err
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE fleet.setup_install_sessions SET approved_at=$2,version=version+1,updated_at=$2
		WHERE install_session_id=$1 AND approved_at IS NULL`, v.SessionID, now); err != nil {
		return rec, err
	}
	if err = setupAudit(ctx, tx, v.CodeID, v.SessionID, actor.ID, event, "ok", "pending", "pending", v.Version+1, now); err != nil {
		return rec, err
	}
	rec.Status, rec.ApprovedAt, rec.TargetOrg = EnrollmentStatusActive, &now, &target
	return rec, nil
}

type setupApprovalWork struct {
	item        SetupApprovalItem
	code        storedSetupCode
	session     storedSetupSession
	record      EnrollmentRecord
	issuerScope OrganizationScope
	target      EnrollmentOrganization
	project     Project
}

func (s *SetupStore) Approve(ctx context.Context, actorID string, in SetupApproval) (int, error) {
	if len(in.Items) < 1 || len(in.Items) > setupMaxBatch || (in.OverrideOrgNodeID != "" &&
		(len(in.Items) != 1 || !IsOrganizationNodeID(in.OverrideOrgNodeID))) {
		return 0, ErrSetupInvalid
	}
	reason, err := ValidateTerminalPolicyReason(in.Reason)
	if err != nil || reason == "" {
		return 0, ErrSetupInvalid
	}
	work := make([]setupApprovalWork, 0, len(in.Items))
	items := make(map[string]bool, len(in.Items))
	for _, item := range in.Items {
		if !setupUUID(item.SessionID) || item.ExpectedVersion < 1 || !setupASCII(item.DeviceShortCode, 1, 32, "-") || items[item.SessionID] {
			return 0, ErrSetupInvalid
		}
		items[item.SessionID] = true
		work = append(work, setupApprovalWork{item: item})
	}
	tx, now, err := beginSetup(ctx, s.pg, true)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	actor, scope, err := setupActor(ctx, tx, actorID, "setup.approve")
	if err != nil {
		return 0, err
	}
	codes := map[string]storedSetupCode{}
	for i := range work {
		item := &work[i]
		id, err := setupSessionCodeID(ctx, tx, item.item.SessionID)
		if err != nil {
			return 0, err
		}
		if _, ok := codes[id]; !ok {
			code, err := loadSetupCode(ctx, tx, id, false)
			if err != nil {
				return 0, err
			}
			codes[id] = code
		}
		item.code = codes[id]
		if !scope.AllowsPath(item.code.ProjectID, item.code.OrgPath) {
			return 0, ErrSetupUnavailable
		}
		_, item.issuerScope, err = setupIssuer(ctx, tx, item.code)
		if err != nil {
			return 0, err
		}
	}
	codeIDs := make([]string, 0, len(codes))
	for id := range codes {
		codeIDs = append(codeIDs, id)
	}
	slices.Sort(codeIDs)
	for _, id := range codeIDs {
		code, err := loadSetupCode(ctx, tx, id, true)
		if err != nil {
			return 0, err
		}
		codes[id] = code
	}
	slices.SortFunc(work, func(a, b setupApprovalWork) int { return strings.Compare(a.item.SessionID, b.item.SessionID) })
	for i := range work {
		item := &work[i]
		item.code = codes[item.code.CodeID]
		item.session, err = loadSetupSession(ctx, tx, item.item.SessionID, true)
		if err != nil {
			return 0, err
		}
		v := item.session
		if v.Stage != "pending" || v.ApprovedAt != nil || v.enrollmentID == 0 || v.DeviceID == "" || v.Version != item.item.ExpectedVersion ||
			item.code.ApprovalMode != "manual" || item.code.RevokedAt != nil || !setupSessionOpen(v, now) || !now.Before(v.credentialDeadline) {
			return 0, ErrSetupConflict
		}
	}
	slices.SortFunc(work, func(a, b setupApprovalWork) int { return strings.Compare(a.session.DeviceID, b.session.DeviceID) })
	for i := range work {
		item := &work[i]
		v := item.session
		rec, ok, err := pgGetEnrollmentByDeviceTx(ctx, tx, v.DeviceID)
		if err != nil {
			return 0, err
		}
		if !ok || rec.ID != v.enrollmentID || rec.InstallerKeyID != v.keyID || rec.Status != EnrollmentStatusPending ||
			!hmac.Equal([]byte(item.item.DeviceShortCode), []byte(rec.ShortCode)) {
			return 0, ErrSetupConflict
		}
		if err = lockEnrollmentTarget(ctx, tx, &rec); err != nil {
			return 0, err
		}
		item.record = rec
	}
	for _, item := range work {
		exists, _, err := lockEnrollmentDevice(ctx, tx, item.session.DeviceID)
		if err != nil {
			return 0, err
		}
		if err := authorizePendingEnrollment(ctx, tx, actorID, scope, item.record, exists); err != nil {
			if errors.Is(err, ErrEnrollmentForbidden) {
				return 0, ErrSetupForbidden
			}
			return 0, err
		}
		if exists {
			return 0, ErrSetupConflict
		}
	}
	for i := range work {
		item := &work[i]
		nodeID := item.code.OrgNodeID
		if in.OverrideOrgNodeID != "" {
			nodeID = in.OverrideOrgNodeID
		}
		item.target, item.project, err = setupOrganization(ctx, tx, nodeID, scope, true)
		if err != nil {
			return 0, err
		}
		// Cross-project corrections must not change a shared organization dimension.
		if item.target.ProjectID != item.code.ProjectID {
			old, other := enrollmentLabelMap(item.code.OrgPath), enrollmentLabelMap(item.target.Path)
			for key, value := range old {
				if want, present := other[key]; present && want != value {
					return 0, ErrSetupConflict
				}
			}
		}
	}
	for _, item := range work {
		kit, err := setupRevalidateKit(ctx, tx, item.code, item.session.Platform, item.issuerScope)
		if err != nil {
			return 0, err
		}
		if !kit.allowed(scope, item.target) {
			return 0, ErrSetupUnavailable
		}
	}
	for _, item := range work {
		if _, err := setupApproveRegistration(ctx, tx, item.session, item.record, actor, item.target, item.project, "approved", reason, now); err != nil {
			return 0, err
		}
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return len(work), nil
}

// Source classification and data-plane authentication do not depend on the
// availability or enablement of the public setup service.
func (s *PGStore) IsSetupInstallerKey(ctx context.Context, id string) (bool, error) {
	var found bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM fleet.enrollment_installer_keys
		WHERE id=$1 AND key_origin='setup_session')`, strings.TrimSpace(id)).Scan(&found)
	return found, err
}

func (s *PGStore) IsSetupDevice(ctx context.Context, id string) (bool, error) {
	var found bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM fleet.device_enrollments e JOIN fleet.enrollment_installer_keys k
		ON k.id=e.installer_key_id WHERE e.device_id=$1 AND k.key_origin='setup_session')`, id).Scan(&found)
	return found, err
}
func (s *PGStore) AuthorizeSetupDevice(ctx context.Context, id, token string) (bool, bool, error) {
	var registrationStatus, want, deviceToken string
	var linked bool
	err := s.db.QueryRowContext(ctx, `SELECT e.status,COALESCE(e.device_token,''),COALESCE(d.token,''),
		EXISTS(SELECT 1 FROM fleet.setup_install_sessions x WHERE x.enrollment_id=e.id AND x.device_id=e.device_id
			AND x.installer_key_id=e.installer_key_id AND x.approved_at IS NOT NULL)
		FROM fleet.device_enrollments e JOIN fleet.enrollment_installer_keys k ON k.id=e.installer_key_id AND k.key_origin='setup_session'
		LEFT JOIN fleet.devices d ON d.id=e.device_id WHERE e.device_id=$1`, id).Scan(&registrationStatus, &want, &deviceToken, &linked)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	valid := linked && registrationStatus == EnrollmentStatusActive && setupHex(token, 64) && hmac.Equal([]byte(token), []byte(want)) &&
		hmac.Equal([]byte(token), []byte(deviceToken))
	return true, valid, nil
}
func (s *PGStore) RecordSetupHeartbeat(ctx context.Context, id, token string, capability *device.DeviceCapability) error {
	tx, now, err := beginSetup(ctx, s, false)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var codeID, sessionID string
	err = tx.QueryRowContext(ctx, `SELECT c.code_id::text,c.install_session_id::text FROM fleet.setup_install_sessions c
		JOIN fleet.device_enrollments e ON e.id=c.enrollment_id AND e.device_id=c.device_id
		WHERE e.device_id=$1 AND c.approved_at IS NOT NULL`, id).Scan(&codeID, &sessionID)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrSetupForbidden
	}
	if err != nil {
		return err
	}
	if _, err = loadSetupCode(ctx, tx, codeID, true); err != nil {
		return err
	}
	v, err := loadSetupSession(ctx, tx, sessionID, true)
	if err != nil {
		return err
	}
	rec, ok, err := pgGetEnrollmentByDeviceTx(ctx, tx, id)
	if err != nil {
		return err
	}
	if !ok || rec.ID != v.enrollmentID || rec.InstallerKeyID != v.keyID || v.ApprovedAt == nil || rec.ApprovedAt == nil ||
		rec.Status != EnrollmentStatusActive || !setupHex(token, 64) || !hmac.Equal([]byte(token), []byte(rec.DeviceToken)) {
		return ErrSetupForbidden
	}
	now, err = setupClock(ctx, tx)
	if err != nil {
		return err
	}
	query := `UPDATE fleet.devices SET last_heartbeat=$2,status=CASE WHEN status=$3 THEN $4 ELSE status END`
	if capability != nil {
		raw, err := json.Marshal(capability)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, query+`, capabilities=$6, capabilities_received_at=$2 WHERE id=$1 AND token=$5`,
			id, now, device.StatusOffline, device.StatusOnline, token, raw)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrSetupForbidden
		}
	} else {
		res, err := tx.ExecContext(ctx, query+` WHERE id=$1 AND token=$5`, id, now, device.StatusOffline, device.StatusOnline, token)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrSetupForbidden
		}
	}
	if v.Stage == "pending" && v.FirstHeartbeatAt == nil {
		if !now.After(*v.ApprovedAt) {
			return ErrSetupConflict
		}
		if setupSessionOpen(v, now) {
			if _, err = tx.ExecContext(ctx, `UPDATE fleet.setup_install_sessions SET stage='complete',first_heartbeat_at=$2,
				updated_at=$2,version=version+1 WHERE install_session_id=$1`, v.SessionID, now); err != nil {
				return err
			}
			if err = setupAudit(ctx, tx, v.CodeID, v.SessionID, "", "first_heartbeat", "ok", "pending", "complete", v.Version+1, now); err != nil {
				return err
			}
		} else if err = setupExpireSession(ctx, tx, v, now, "expired"); err != nil {
			return err
		}
	}
	return tx.Commit()
}
