package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

var (
	ErrCommandAuthorityDenied  = errors.New("command issuer or action is not authorized")
	ErrCommandTargetHidden     = errors.New("command target is outside the issuer's device scope")
	ErrCommandTargetOffline    = errors.New("command target is offline")
	ErrCommandMaintenanceLogin = errors.New("a named local command maintenance login is required")
)

// CommandActor identifies a live human session. The store resolves the session
// and account generation itself before writing the outbox.
type CommandActor struct {
	UserID, SessionDigest, SessionID string
}

// CommandCapabilityCheck evaluates facts read under the device effect lock.
// It must not access the store or perform I/O.
type CommandCapabilityCheck func(*device.Device, device.Command) error

type commandAuthority struct {
	kind, actor, session, action string
	generation                   time.Time
	digest                       []byte
	version                      int64
	expires                      time.Time
	state                        string
	expired                      bool
}

type commandEnrollment struct {
	id       int64
	approved time.Time
	token    string
}

func readCommandEnrollment(ctx context.Context, q commandQueryer, id string) (commandEnrollment, error) {
	var out commandEnrollment
	err := q.QueryRowContext(ctx, `SELECT id, approved_at, device_token FROM fleet.device_enrollments
		WHERE device_id=$1 AND status='active' AND approved_at IS NOT NULL AND COALESCE(device_token,'')<>''`, id).
		Scan(&out.id, &out.approved, &out.token)
	return out, err
}

func (s *PGStore) CheckCommandDeviceToken(ctx context.Context, id, token string) error {
	enrollment, err := readCommandEnrollment(ctx, s.db, id)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !strictTokenMatches(enrollment.token, token)) {
		return ErrStrictEnrollmentInactive
	}
	return err
}

// RecordCommandHeartbeat refreshes liveness for an authenticated ordinary
// carrier. Enrollment revocation and telemetry refresh lock the same device.
func (s *PGStore) RecordCommandHeartbeat(ctx context.Context, id, token string, capabilities *device.DeviceCapability) error {
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockDeviceEffectRows(ctx, tx, []string{id}, false); err != nil {
		if errors.Is(err, ErrOTANotFound) {
			return ErrStrictEnrollmentInactive
		}
		return err
	}
	enrollment, err := readCommandEnrollment(ctx, tx, id)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !strictTokenMatches(enrollment.token, token)) {
		return ErrStrictEnrollmentInactive
	}
	if err != nil {
		return err
	}
	var encoded any
	if capabilities != nil {
		raw, err := json.Marshal(capabilities)
		if err != nil {
			return err
		}
		encoded = string(raw)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE fleet.devices SET last_heartbeat=clock_timestamp(),
		status=CASE WHEN status='offline' THEN 'online' ELSE status END,
		capabilities=COALESCE($2::jsonb,capabilities),
		capabilities_received_at=CASE WHEN $2::jsonb IS NULL THEN capabilities_received_at ELSE clock_timestamp() END
		WHERE id=$1`, id, encoded); err != nil {
		return err
	}
	return tx.Commit()
}

func readCommandActor(ctx context.Context, tx *sql.Tx, userID, digest, session string) (commandAuthority, error) {
	var out commandAuthority
	out.kind, out.actor = "human", userID
	err := tx.QueryRowContext(ctx, `SELECT u.created_at, t.session_id::text, t.expires_at
		FROM iam.users u JOIN iam.auth_tokens t ON t.user_id=u.id
		WHERE u.id=$1 AND u.rbac_disabled_at IS NULL AND u.principal_kind='human' AND u.service_target=''
		AND t.credential_version=1 AND t.share_scope IS NULL AND t.session_kind IN ('browser','cli','legacy_human')
		AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp()
		AND (($2<>'' AND t.token_hash=$2) OR ($3<>'' AND t.session_id::text=$3))`, userID, digest, session).
		Scan(&out.generation, &out.session, &out.expires)
	return out, err
}

// The DBA provisions individual login roles and a NOLOGIN maintenance group.
// A socket connection and direct, unprivileged login are both required.
// Group membership held by the ordinary app role disables this boundary.
const commandMaintenanceRoles = `r.rolcanlogin
	AND NOT (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls)
	AND (r.rolvaliduntil IS NULL OR r.rolvaliduntil>clock_timestamp())
	AND r.rolname<>'deviceops_app' AND octet_length(r.rolname)<=50
	AND g.rolname='deviceops_command_maintenance' AND NOT g.rolcanlogin
	AND NOT pg_has_role('deviceops_app',g.oid,'MEMBER')`

func readCommandMaintainer(ctx context.Context, tx *sql.Tx, actor string) (string, string, error) {
	query := `SELECT r.rolname,r.oid::text||':'||m.xmin::text FROM pg_roles r
		JOIN pg_auth_members m ON m.member=r.oid JOIN pg_roles g ON g.oid=m.roleid
		WHERE ` + commandMaintenanceRoles
	args := []any{}
	if actor == "" {
		query += ` AND r.rolname=session_user AND current_user=session_user AND inet_client_addr() IS NULL`
	} else {
		query += ` AND r.rolname=$1`
		args = append(args, actor)
	}
	var id, generation string
	err := tx.QueryRowContext(ctx, query, args...).Scan(&id, &generation)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrCommandMaintenanceLogin
	}
	return id, generation, err
}

// CheckCommandMaintenanceLogin protects local command selection and previews.
func (s *PGStore) CheckCommandMaintenanceLogin(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, _, err = readCommandMaintainer(ctx, tx, "")
	if err != nil {
		return err
	}
	return tx.Commit()
}

func commandActionMatches(kind, action, origin string) bool {
	switch kind {
	case device.CommandTypeReboot:
		return action == "device.reboot"
	case "download_ready", StrictDownload:
		return origin == "human" && (action == "release.create" || action == "release.lifecycle")
	case device.CommandTypeUpdateConfig:
		return origin == "maintenance" && action == "config.confirm"
	default:
		return false
	}
}

func requiresCommandOperation(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case device.CommandTypeReboot, "download_ready", StrictDownload, device.CommandTypeUpgradeApp,
		"install_software", "install_attended", device.CommandTypeUpgradeFirmware, device.CommandTypeCheckLocalApk:
		return true
	default:
		return false
	}
}

// Maintenance targets require a separate per-device NOLOGIN membership
// assigned by the DB administrator to the named socket login. The suffix
// hashes both the device ID and this enrollment's device instance so a retired
// device cannot leave a valid maintenance grant on its replacement.
func commandMaintenanceTarget(ctx context.Context, tx *sql.Tx, deviceID, actor string) (string, error) {
	var stamp string
	err := tx.QueryRowContext(ctx, `SELECT role.oid::text||':'||membership.xmin::text
		FROM fleet.devices d JOIN pg_roles role ON role.rolname='devops_maint_' ||
		    substring(encode(sha256(convert_to(d.id || ':' || d.instance_id::text,'UTF8')),'hex') FOR 48)
		JOIN pg_auth_members membership ON membership.roleid=role.oid
		JOIN pg_roles login ON login.oid=membership.member AND login.rolname=$2
		WHERE d.id=$1 AND NOT role.rolcanlogin AND NOT pg_has_role('deviceops_app',role.oid,'MEMBER')`, deviceID, actor).Scan(&stamp)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrCommandAuthorityDenied
	}
	return stamp, err
}

func commandDigest(cmd device.Command, auth commandAuthority, enrollment commandEnrollment, pieces ...string) [sha256.Size]byte {
	tokenHash := sha256.Sum256([]byte(enrollment.token))
	fields := []string{"command-authority-v2", auth.kind, auth.actor, auth.generation.UTC().Format(time.RFC3339Nano),
		auth.session, auth.action, cmd.CommandID, cmd.DeviceID, cmd.CommandType, cmd.PayloadJSON,
		strconv.FormatInt(cmd.TimeoutSeconds, 10), strconv.FormatInt(cmd.IssuedAt, 10),
		strconv.FormatInt(enrollment.id, 10), enrollment.approved.UTC().Format(time.RFC3339Nano), fmt.Sprintf("%x", tokenHash)}
	fields = append(fields, pieces...)
	data, _ := json.Marshal(fields)
	return sha256.Sum256(data)
}

// commandDeviceAuthority freezes only the grant sources that authorize these
// targets. The version is retained in the ledger and fences a placement whose
// existing enrollment metadata does not prove a bindable path.
func commandDeviceAuthority(ctx context.Context, tx *sql.Tx, cmd device.Command, auth *commandAuthority, enrollment commandEnrollment, maintainer string) ([sha256.Size]byte, error) {
	var empty [sha256.Size]byte
	var readOnly bool
	var emergencyVersion int64
	if err := tx.QueryRowContext(ctx, `SELECT authz_version,emergency_read_only,
		COALESCE((SELECT MAX(policy_version) FROM iam.rbac_audit WHERE operation='rbac.emergency_read_only.set'),0)
		FROM iam.rbac_authority WHERE id=1`).Scan(&auth.version, &readOnly, &emergencyVersion); err != nil {
		return empty, err
	}
	if readOnly {
		return empty, ErrCommandAuthorityDenied
	}
	if cmd.CommandType == device.CommandTypeReboot && auth.kind == "maintenance" {
		target, err := commandMaintenanceTarget(ctx, tx, cmd.DeviceID, auth.actor)
		if err != nil {
			return empty, err
		}
		maintainer += ":" + target
	}
	stamps := []string{maintainer, strconv.FormatInt(emergencyVersion, 10)}
	ids := []string{cmd.DeviceID}
	if cmd.CommandType == "download_ready" || cmd.CommandType == StrictDownload {
		var err error
		ids, err = commandReleaseTargets(ctx, tx, cmd, *auth)
		if err != nil {
			return empty, err
		}
	}
	slices.Sort(ids)
	targets, err := readRBACDeviceTargets(ctx, tx, ids)
	if err != nil {
		return empty, err
	}
	if len(targets) != len(ids) {
		return empty, ErrCommandTargetHidden
	}
	slices.SortFunc(targets, func(a, b rbacDeviceTarget) int { return strings.Compare(a.id, b.id) })

	var states []rbacActionState
	var bindings []rbacBinding
	if auth.kind == "human" {
		for _, action := range []string{"device.read", auth.action} {
			state, err := readRBACActionState(ctx, tx, auth.actor, action)
			if err != nil {
				return empty, err
			}
			states = append(states, state)
			bindings = append(bindings, state.bindings...)
		}
	}
	org, err := readRBACOrganization(ctx, tx, bindings, targets)
	if err != nil {
		return empty, err
	}
	for _, target := range targets {
		var projects, nodes []string
		for _, state := range states {
			var matched []rbacBinding
			for _, binding := range state.bindings {
				if !state.available || !rbacBindingsAllow([]rbacBinding{binding}, []rbacDeviceTarget{target}, org) {
					continue
				}
				matched = append(matched, binding)
				if binding.selector == "device_node" {
					projects = append(projects, binding.project)
					nodes = append(nodes, binding.node)
				}
			}
			if len(matched) == 0 {
				if state.action == "device.read" {
					return empty, ErrCommandTargetHidden
				}
				return empty, ErrCommandAuthorityDenied
			}
			digest := hashRBACProjection(auth.actor, state.action, matched, nil)
			stamps = append(stamps, fmt.Sprintf("%x", digest))
		}
		placement, proved, err := commandPlacementStamp(ctx, tx, target.id, projects, nodes)
		if err != nil {
			return empty, err
		}
		stamps = append(stamps, target.id, placement)
		if !proved {
			stamps = append(stamps, "unproven-placement", strconv.FormatInt(auth.version, 10))
		}
	}
	return commandDigest(cmd, *auth, enrollment, stamps...), nil
}

// The frozen schema timestamps device labels and registered paths. A device
// that moves out and back has new label timestamps, even when its action and
// selector IDs match again. Dictionary/project row generations also fence a
// related rule that temporarily lost its definition without changing labels.
func commandPlacementStamp(ctx context.Context, tx *sql.Tx, id string, projects, nodes []string) (string, bool, error) {
	var stamp string
	var proved bool
	err := tx.QueryRowContext(ctx, `
		WITH assignment AS (
			SELECT COALESCE(target_org_project_id,'') AS project_id,target_org_labels AS path
			FROM fleet.device_enrollments WHERE device_id=$1 AND status='active'
		), requested_paths AS (
			SELECT DISTINCT project_id,node_id FROM unnest($2::text[],$3::text[]) n(project_id,node_id)
		), relevant_projects AS (
			SELECT p.id,p.dimensions,p.created_at,p.xmin::text AS generation FROM fleet.projects p
			WHERE p.id IN (SELECT project_id FROM requested_paths UNION SELECT project_id FROM assignment)
		)
		SELECT jsonb_build_array(
			(SELECT jsonb_agg(jsonb_build_array(a.project_id,a.path)) FROM assignment a),
			(SELECT jsonb_agg(jsonb_build_array(p.id,p.generation,p.dimensions,EXTRACT(epoch FROM p.created_at)) ORDER BY p.id)
			 FROM relevant_projects p),
			(SELECT jsonb_agg(jsonb_build_array(o.project_id,o.node_id,EXTRACT(epoch FROM o.created_at)) ORDER BY o.project_id,o.node_id)
			 FROM fleet.project_organization_paths o
			 WHERE EXISTS(SELECT FROM requested_paths n WHERE n.project_id=o.project_id AND n.node_id=o.node_id)
			    OR EXISTS(SELECT FROM assignment a WHERE a.project_id=o.project_id AND a.path=o.path)),
			(SELECT jsonb_agg(jsonb_build_array(l.key,l.value,EXTRACT(epoch FROM l.updated_at),k.xmin::text,v.xmin::text) ORDER BY l.key)
			 FROM fleet.device_labels l LEFT JOIN fleet.label_keys k ON k.key=l.key
			 LEFT JOIN fleet.label_values v ON v.key=l.key AND v.value=l.value
			 WHERE l.device_id=$1 AND (k.kind='dimension' OR
				EXISTS(SELECT FROM relevant_projects p WHERE l.key=ANY(p.dimensions))))
		)::text,
		NOT EXISTS(SELECT FROM assignment a WHERE a.project_id<>''
			AND NOT EXISTS(SELECT FROM fleet.project_organization_paths o WHERE o.project_id=a.project_id AND o.path=a.path))
	`, id, pq.Array(projects), pq.Array(nodes)).Scan(&stamp, &proved)
	return stamp, proved, err
}

type commandReleasePayload struct {
	BatchID string `json:"batch_id"`
	FileID  string `json:"file_id"`
}

func releasePayloadForCommand(cmd device.Command) (commandReleasePayload, error) {
	var payload commandReleasePayload
	if err := json.Unmarshal([]byte(cmd.PayloadJSON), &payload); err != nil {
		return payload, ErrCommandAuthorityDenied
	}
	if _, err := uuid.Parse(payload.BatchID); err != nil {
		return payload, ErrCommandAuthorityDenied
	}
	if _, err := uuid.Parse(payload.FileID); err != nil {
		return payload, ErrCommandAuthorityDenied
	}
	return payload, nil
}

func commandReleaseTargets(ctx context.Context, tx *sql.Tx, cmd device.Command, auth commandAuthority) ([]string, error) {
	payload, err := releasePayloadForCommand(cmd)
	if err != nil {
		return nil, err
	}
	var taskID string
	var f File
	err = tx.QueryRowContext(ctx, `SELECT t.task_id::text,f.scope_mode,COALESCE(f.scope_key,''),COALESCE(f.scope_value,'')
		FROM delivery.release_batches b JOIN delivery.release_tasks t ON t.task_id=b.task_id
		JOIN delivery.release_batch_devices d ON d.batch_id=b.batch_id
		JOIN delivery.files f ON f.file_id=d.file_id
		WHERE b.batch_id=$1 AND d.device_id=$2 AND f.file_id=$3 AND t.file_id=f.file_id
		AND t.status NOT IN ('paused','cancelled','completed')
		AND b.status NOT IN ('paused','cancelled','completed')
		AND (d.status IN ('pending','retrying') OR ($4 AND d.status IN ('ready','downloading')))
        AND COALESCE(f.purpose,'')<>'ota_firmware'
		FOR SHARE OF t,b FOR UPDATE OF d`, payload.BatchID, cmd.DeviceID, payload.FileID, cmd.CommandType == StrictDownload && auth.state == "claimed").
		Scan(&taskID, &f.ScopeMode, &f.ScopeKey, &f.ScopeValue)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCommandAuthorityDenied
	}
	if err != nil {
		return nil, err
	}

	scope, err := ReadRBACNodeProjectionTx(ctx, tx, auth.actor, auth.action)
	if err != nil {
		return nil, err
	}
	if !FileCatalogScopeForRBAC(scope).Allows(f) {
		return nil, ErrCommandAuthorityDenied
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT d.device_id FROM delivery.release_batches b
		JOIN delivery.release_batch_devices d ON d.batch_id=b.batch_id WHERE b.task_id=$1
		AND ($2<> 'restricted' OR EXISTS(SELECT FROM fleet.device_labels l
			WHERE l.device_id=d.device_id AND l.key=$3 AND l.value=$4))`, taskID, f.ScopeMode, f.ScopeKey, f.ScopeValue)
	if err != nil {
		return nil, err
	}
	targets, err := otaReadIDs(rows)
	if err != nil {
		return nil, err
	}
	var count int
	err = tx.QueryRowContext(ctx, `SELECT count(DISTINCT d.device_id) FROM delivery.release_batches b
		JOIN delivery.release_batch_devices d ON d.batch_id=b.batch_id WHERE b.task_id=$1`, taskID).Scan(&count)
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 || len(targets) != count {
		return nil, ErrCommandAuthorityDenied
	}
	return targets, nil
}

// QueueAuthorizedCommand persists a human command and its authority atomically.
// Callers may use a context carrying their shared ScopeAuthority lease.
func (s *PGStore) QueueAuthorizedCommand(ctx context.Context, cmd device.Command, action string, actor CommandActor, check CommandCapabilityCheck) error {
	if requiresCommandOperation(cmd.CommandType) {
		return ErrOperationDenied
	}
	return s.queueCommandWithAuthority(ctx, cmd, action, &actor, check)
}

// QueueMaintenanceCommand derives the operator's name from the local database
// login, never from a supplied flag, OS environment variable or web session.
func (s *PGStore) QueueMaintenanceCommand(ctx context.Context, cmd device.Command, action string, check CommandCapabilityCheck) error {
	return s.queueCommandWithAuthority(ctx, cmd, action, nil, check)
}

func (s *PGStore) queueCommandWithAuthority(ctx context.Context, cmd device.Command, action string, actor *CommandActor, check CommandCapabilityCheck) error {
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.queueCommandWithAuthorityTx(ctx, tx, cmd, action, actor, check); err != nil {
		return err
	}
	return tx.Commit()
}

// queueCommandWithAuthorityTx is also used by the operation adapters. A
// controlled command is committed only after the caller has bound its permit.
func (s *PGStore) queueCommandWithAuthorityTx(ctx context.Context, tx *sql.Tx, cmd device.Command, action string, actor *CommandActor, check CommandCapabilityCheck) error {
	if _, err := uuid.Parse(cmd.CommandID); err != nil || cmd.Status != device.CommandStatusPending ||
		cmd.TimeoutSeconds < 1 || cmd.TimeoutSeconds > 86400 || device.IsTaskLabDevice(cmd.DeviceID) || check == nil {
		return ErrCommandAuthorityDenied
	}
	var err error

	var auth commandAuthority
	var maintenanceGeneration string
	if actor == nil {
		auth.kind = "maintenance"
		auth.actor, maintenanceGeneration, err = readCommandMaintainer(ctx, tx, "")
		if err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&auth.generation); err != nil {
			return err
		}
		auth.expires = auth.generation.Add(time.Duration(cmd.TimeoutSeconds) * time.Second)
	} else {
		auth, err = readCommandActor(ctx, tx, actor.UserID, actor.SessionDigest, actor.SessionID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrCommandAuthorityDenied
		}
		if err != nil {
			return err
		}
	}
	auth.action = action
	if !commandActionMatches(cmd.CommandType, action, auth.kind) {
		return ErrCommandAuthorityDenied
	}
	if err := lockDeviceEffectRows(ctx, tx, []string{cmd.DeviceID}, false); err != nil {
		if errors.Is(err, ErrOTANotFound) {
			return ErrCommandTargetHidden
		}
		return err
	}
	enrollment, enrollmentErr := readCommandEnrollment(ctx, tx, cmd.DeviceID)
	digest, err := commandDeviceAuthority(ctx, tx, cmd, &auth, enrollment, maintenanceGeneration)
	if err != nil {
		return err
	}
	if errors.Is(enrollmentErr, sql.ErrNoRows) {
		return ErrStrictEnrollmentInactive
	}
	if enrollmentErr != nil {
		return enrollmentErr
	}
	if err := commandDeviceAvailable(ctx, tx, cmd); err != nil {
		return err
	}
	dev, err := s.getDeviceForQuery(ctx, tx, cmd.DeviceID)
	if err != nil {
		return err
	}
	if cmd.CommandType != "download_ready" && dev.Status == device.StatusOffline {
		return ErrCommandTargetOffline
	}
	if err := check(dev, cmd); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ops.commands
		(id,command_id,device_id,command_type,payload_json,status,timeout_seconds,issued_at,created_by)
		VALUES ($1,$2,$3,$4,$5,'pending',$6,$7,$8)`, cmd.ID, cmd.CommandID, cmd.DeviceID, cmd.CommandType,
		cmd.PayloadJSON, cmd.TimeoutSeconds, time.UnixMilli(cmd.IssuedAt), auth.actor); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ops.command_authority
		(command_id,origin_kind,actor_user_id,actor_generation,session_id,action,authority_sha256,authz_version,expires_at)
		VALUES ($1,$2,$3,$4,NULLIF($5,'')::uuid,$6,$7,$8,
		    LEAST($9,clock_timestamp()+make_interval(secs=>$10)))`, cmd.CommandID, auth.kind, auth.actor,
		auth.generation, auth.session, auth.action, digest[:], auth.version, auth.expires, cmd.TimeoutSeconds); err != nil {
		return err
	}
	return nil
}

func commandDeviceAvailable(ctx context.Context, tx *sql.Tx, cmd device.Command) error {
	var fixture bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM delivery.terminal_ota_fixture_devices WHERE device_id=$1)`,
		cmd.DeviceID).Scan(&fixture); err != nil {
		return err
	}
	if fixture {
		return ErrCommandAuthorityDenied
	}
	return deviceEffectConflict(ctx, tx, cmd.DeviceID, deviceEffectLegacy)
}

type commandQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *PGStore) readCommandForDelivery(ctx context.Context, db commandQueryer, deviceID, commandID string) (*device.Command, error) {
	return s.scanCommand(db.QueryRowContext(ctx, `SELECT id,command_id,device_id,command_type,payload_json,status,timeout_seconds,
		issued_at,sent_at,executed_at,result_message,COALESCE(created_by,''),created_at,updated_at FROM ops.commands
		WHERE device_id=$1 AND command_id=$2 FOR UPDATE`, deviceID, commandID))
}

// CommandHasAuthority selects between the isolated strict enrollment command
// protocol and the named outbox. Named claims still revalidate under lock.
func (s *PGStore) CommandHasAuthority(ctx context.Context, id string) (bool, error) {
	var exists bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM ops.command_authority WHERE command_id=$1)`, id).Scan(&exists)
	return exists, err
}

func readSavedCommandAuthority(ctx context.Context, tx *sql.Tx, id string) (commandAuthority, error) {
	var auth commandAuthority
	err := tx.QueryRowContext(ctx, `SELECT origin_kind,actor_user_id,actor_generation,COALESCE(session_id::text,''),
		action,authority_sha256,authz_version,expires_at,settlement_state,expires_at<=clock_timestamp() FROM ops.command_authority
		WHERE command_id=$1`, id).Scan(&auth.kind, &auth.actor, &auth.generation, &auth.session, &auth.action,
		&auth.digest, &auth.version, &auth.expires, &auth.state, &auth.expired)
	return auth, err
}

func recheckQueuedCommand(ctx context.Context, tx *sql.Tx, cmd device.Command, saved commandAuthority, enrollment commandEnrollment) (bool, error) {
	if !commandActionMatches(cmd.CommandType, saved.action, saved.kind) || saved.expired {
		return false, nil
	}
	current := saved
	var maintenanceGeneration string
	if saved.kind == "human" {
		actor, err := readCommandActor(ctx, tx, saved.actor, "", saved.session)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if !actor.generation.Equal(saved.generation) {
			return false, nil
		}
	} else {
		_, generation, err := readCommandMaintainer(ctx, tx, saved.actor)
		if errors.Is(err, ErrCommandMaintenanceLogin) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		maintenanceGeneration = generation
	}
	digest, err := commandDeviceAuthority(ctx, tx, cmd, &current, enrollment, maintenanceGeneration)
	if errors.Is(err, ErrCommandTargetHidden) || errors.Is(err, ErrCommandAuthorityDenied) {
		return false, nil
	}
	return err == nil && bytes.Equal(digest[:], saved.digest), err
}

// InspectCommandDelivery is shared by hints and carriers. A successful claim
// leaves the replay queue before any bytes reach the transport. Send failures
// and process crashes retain the effect-unknown state for receipt settlement.
func (s *PGStore) InspectCommandDelivery(ctx context.Context, deviceID, token, commandID string, claim bool, check CommandCapabilityCheck) (*device.Command, error) {
	return s.inspectDelivery(ctx, deviceID, token, commandID, claim, check, false)
}
func (s *PGStore) inspectDelivery(ctx context.Context, deviceID, token, commandID string, claim bool, check CommandCapabilityCheck, download bool) (*device.Command, error) {
	if check == nil || device.IsTaskLabDevice(deviceID) {
		return nil, ErrCommandAuthorityDenied
	}
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var commandType string
	err = tx.QueryRowContext(ctx, `SELECT command_type FROM ops.commands WHERE device_id=$1 AND command_id=$2`,
		deviceID, commandID).Scan(&commandType)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if (commandType == StrictDownload) != download {
		return nil, ErrStrictCommandNotDeliverable
	}
	var operation operationRecord
	var verbs []OperationVerb
	switch commandType {
	case device.CommandTypeReboot:
		verbs = []OperationVerb{OperationRebootDevice, OperationRebootBatch}
	case "download_ready", StrictDownload:
		if err := lockReleaseOperationTaskForCommand(ctx, tx, commandID); err != nil && !errors.Is(err, ErrOperationDenied) {
			return nil, err
		}
		verbs = []OperationVerb{OperationReleaseStart, OperationReleaseResume}
	}
	targets := []string{deviceID}
	if len(verbs) != 0 {
		operation, err = lockBoundOperationTx(ctx, tx, "command_id", commandID, verbs...)
		if err != nil && !errors.Is(err, ErrOperationDenied) {
			return nil, err
		}
		if operation.ID != "" {
			targets = operation.snapshot.Spec.DeviceIDs
		}
	}
	if err := lockDeviceEffectRows(ctx, tx, targets, false); err != nil {
		return nil, err
	}
	enrollment, err := readCommandEnrollment(ctx, tx, deviceID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !strictTokenMatches(enrollment.token, token)) {
		return nil, ErrStrictEnrollmentInactive
	}
	if err != nil {
		return nil, err
	}
	cmd, err := s.readCommandForDelivery(ctx, tx, deviceID, commandID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	saved, err := readSavedCommandAuthority(ctx, tx, commandID)
	if errors.Is(err, sql.ErrNoRows) {
		if cmd.Status == device.CommandStatusSent || cmd.SentAt != nil {
			_, err = tx.ExecContext(ctx, `UPDATE ops.commands SET status='effect_unknown',updated_at=clock_timestamp()
				WHERE command_id=$1 AND status IN ('pending','sent')`, commandID)
		} else {
			err = rejectUnauthorizedCommand(ctx, tx, commandID, "COMMAND_AUTHORITY_MISSING")
		}
		if err == nil {
			err = tx.Commit()
		}
		return nil, err
	}
	if err != nil || saved.state != "pending" || cmd.Status != device.CommandStatusPending || cmd.SentAt != nil {
		return nil, err
	}
	if cmd.CommandType != commandType {
		return nil, ErrCommandAuthorityDenied
	}
	requiresOperation := requiresCommandOperation(cmd.CommandType) &&
		!(cmd.CommandType == device.CommandTypeReboot && saved.kind == "maintenance")
	if requiresOperation && operation.ID == "" {
		if err := rejectUnauthorizedCommand(ctx, tx, commandID, "OPERATION_PERMIT_MISSING"); err != nil {
			return nil, err
		}
		return nil, tx.Commit()
	}

	slot := ordinaryRebootSlot
	if requiresOperation && (cmd.CommandType == "download_ready" || cmd.CommandType == StrictDownload) {
		slot, err = releaseOperationCommandSlot(*cmd)
		if err != nil {
			return nil, err
		}
	}
	allowed, err := recheckQueuedCommand(ctx, tx, *cmd, saved, enrollment)
	if err != nil {
		return nil, err
	}
	reason := ""
	if !allowed {
		reason = "COMMAND_AUTHORITY_REVOKED"
	} else if err := commandDeviceAvailable(ctx, tx, *cmd); errors.Is(err, ErrCommandAuthorityDenied) {
		reason = "COMMAND_TARGET_BLOCKED"
	} else if errors.Is(err, ErrOTADeviceBusy) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if reason == "" {
		dev, err := s.getDeviceForQuery(ctx, tx, deviceID)
		if err != nil {
			return nil, err
		}
		if err := check(dev, *cmd); err != nil {
			var denied *capability.CommandDeniedError
			if !errors.As(err, &denied) {
				return nil, err
			}
			reason = denied.Decision.Reason
		}
	}
	if reason != "" {
		if requiresOperation {
			// Record a common authorization drift even when the legacy
			// command projection notices the revocation first.
			_, changed, err := productionOperationReview(s).claimPermitTx(ctx, tx, &operation, deviceID, slot, false)
			if err != nil {
				return nil, err
			}
			if changed {
				if err := advanceOperationEvents(ctx, tx); err != nil {
					return nil, err
				}
			}
		}
		if err := rejectUnauthorizedCommand(ctx, tx, commandID, reason); err != nil {
			return nil, err
		}
		return nil, tx.Commit()
	}
	if requiresOperation {
		allowed, changed, err := productionOperationReview(s).claimPermitTx(ctx, tx, &operation, deviceID, slot, claim)
		if err != nil {
			return nil, err
		}
		if changed {
			if err := advanceOperationEvents(ctx, tx); err != nil {
				return nil, err
			}
		}
		if !allowed {
			if err := rejectUnauthorizedCommand(ctx, tx, commandID, "OPERATION_PERMIT_DENIED"); err != nil {
				return nil, err
			}
			return nil, tx.Commit()
		}
	}
	if claim {
		result, err := tx.ExecContext(ctx, `UPDATE ops.command_authority SET settlement_state='claimed'
			WHERE command_id=$1 AND settlement_state='pending' AND expires_at>clock_timestamp()`, commandID)
		if err != nil {
			return nil, err
		}
		if affected, err := result.RowsAffected(); err != nil || affected != 1 {
			return nil, err
		}
		result, err = tx.ExecContext(ctx, `UPDATE ops.commands SET status='effect_unknown',updated_at=clock_timestamp()
			WHERE command_id=$1 AND status='pending' AND sent_at IS NULL`, commandID)
		if err != nil {
			return nil, err
		}
		if affected, err := result.RowsAffected(); err != nil || affected != 1 {
			return nil, err
		}
		if cmd.CommandType == "download_ready" || cmd.CommandType == StrictDownload {
			payload, err := releasePayloadForCommand(*cmd)
			if err != nil {
				return nil, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE delivery.release_batch_devices SET status='ready',
				ready_at=COALESCE(ready_at,clock_timestamp()),updated_at=clock_timestamp()
				WHERE batch_id=$1 AND device_id=$2 AND status IN ('pending','retrying')`,
				payload.BatchID, deviceID); err != nil {
				return nil, err
			}
		}

	}
	return cmd, tx.Commit()
}

func rejectUnauthorizedCommand(ctx context.Context, tx *sql.Tx, id, reason string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE ops.commands SET status='rejected',result_message=$2,
		executed_at=clock_timestamp(),updated_at=clock_timestamp()
		WHERE command_id=$1 AND status='pending' AND sent_at IS NULL`, id, reason); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE ops.command_authority SET settlement_state='revoked',settled_at=clock_timestamp()
		WHERE command_id=$1 AND settlement_state='pending'`, id)
	return err
}

// RecordCommandDelivery marks an acknowledged send only after reservation.
// A receipt may have already settled the command by the time Send returns.
func (s *PGStore) RecordCommandDelivery(ctx context.Context, id string, sent bool) error {
	if !sent {
		_, err := s.db.ExecContext(ctx, `UPDATE ops.command_authority SET settlement_state='effect_unknown'
			WHERE command_id=$1 AND settlement_state='claimed'`, id)
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE ops.commands SET sent_at=clock_timestamp(),updated_at=clock_timestamp()
		WHERE command_id=$1 AND status='effect_unknown' AND sent_at IS NULL`, id)
	return err
}

// SettleAuthorizedCommand checks current device credentials but deliberately
// does not require the issuer to retain permissions after a possible effect.
func (s *PGStore) SettleAuthorizedCommand(ctx context.Context, deviceID, token, id, status, message string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrStrictCommandNotOwned
	}

	switch status {
	case device.CommandStatusCompleted, device.CommandStatusFailed, device.CommandStatusRejected, device.CommandStatusTimeout:
	default:
		return ErrStrictCommandNotDeliverable
	}
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	operation, err := lockBoundOperationTx(ctx, tx, "command_id", id, OperationRebootDevice, OperationRebootBatch)
	if err != nil && !errors.Is(err, ErrOperationDenied) {
		return err
	}
	if err := lockDeviceEffectRows(ctx, tx, []string{deviceID}, false); err != nil {
		return err
	}
	enrollment, err := readCommandEnrollment(ctx, tx, deviceID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !strictTokenMatches(enrollment.token, token)) {
		return ErrStrictEnrollmentInactive
	}
	if err != nil {
		return err
	}
	cmd, err := s.readCommandForDelivery(ctx, tx, deviceID, id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrStrictCommandNotOwned
	}
	if err != nil {
		return err
	}
	saved, err := readSavedCommandAuthority(ctx, tx, id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if cmd.CommandType == StrictDownload {
		return ErrStrictCommandNotDeliverable
	}
	if cmd.Status == status && cmd.ResultMessage == message && (saved.state == "settled" || saved.kind == "") {
		return nil
	}
	if !strictCommandCanSettle(cmd.Status) ||
		(saved.kind != "" && saved.state != "claimed" && saved.state != "effect_unknown") {
		return ErrStrictCommandNotDispatched
	}
	if _, err := tx.ExecContext(ctx, `UPDATE ops.commands SET status=$2,result_message=$3,executed_at=clock_timestamp(),
		updated_at=clock_timestamp() WHERE command_id=$1`, id, status, message); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE ops.command_authority SET settlement_state='settled',settled_at=clock_timestamp()
		WHERE command_id=$1 AND settlement_state IN ('claimed','effect_unknown')`, id); err != nil {
		return err
	}
	if operation.ID != "" {
		if cmd.CommandType != device.CommandTypeReboot {
			return ErrOperationDenied
		}
		result := "failed"
		if status == device.CommandStatusCompleted {
			result = "succeeded"
		}
		if status == device.CommandStatusTimeout {
			result = "unknown"
		}
		changed, err := settleOperationPermitTx(ctx, tx, &operation, deviceID, ordinaryRebootSlot, result)
		if err != nil {
			return err
		}
		if changed {
			if err := advanceOperationEvents(ctx, tx); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}
