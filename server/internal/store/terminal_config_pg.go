package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

type configScanner interface{ Scan(...any) error }

func configHash(value any) ([]byte, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(encoded)
	return sum[:], nil
}

func configDigest(value []byte) bool { return len(value) == sha256.Size }

func configID(id string, length int) bool {
	return id != "" && len(id) <= length && utf8.ValidString(id) &&
		strings.TrimSpace(id) == id && !strings.ContainsFunc(id, unicode.IsControl)
}

func configReason(reason string) bool {
	return configID(reason, 1120) && utf8.RuneCountInString(reason) <= 280
}

func configRevision(version uint64) bool { return version > 0 && version <= math.MaxInt64 }

func TerminalConfigTargetKey(spec TerminalConfigPreviewSpec) []byte {
	name := "deviceops/config-target/v1\x00runtime"
	if spec.Kind == TerminalConfigBusinessKind && spec.Binding != nil {
		b := spec.Binding
		path := b.Root + "/" + b.RelativePath
		if b.Platform == "windows" {
			path = strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
		}
		name = "deviceops/config-target/v1\x00business\x00" + b.Platform + "\x00" + path
	}
	sum := sha256.Sum256([]byte(name))
	return sum[:]
}

func configParameter(p TerminalConfigParameter) bool {
	if !configRevision(p.DefinitionRevision) || p.Integer != nil || p.Flag != nil {
		return false
	}
	switch p.Key {
	case "agent_log_level":
		return p.Number == nil && p.Text != nil && slices.Contains([]string{"debug", "info", "warn", "error"}, *p.Text)
	case "heartbeat_interval_sec":
		return p.Text == nil && p.Number != nil && *p.Number >= 10 && *p.Number <= 600 && math.Trunc(*p.Number) == *p.Number
	}
	return false
}

func configParameters(target TerminalConfigPreviewTarget) bool {
	if len(target.Parameters) < 1 || len(target.Parameters) > 2 || len(target.BaselineParameters) != len(target.Parameters) {
		return false
	}
	baseline := make(map[string]uint64, 2)
	for _, param := range target.BaselineParameters {
		if !configParameter(param) || baseline[param.Key] != 0 {
			return false
		}
		baseline[param.Key] = param.DefinitionRevision
	}
	for _, param := range target.Parameters {
		if !configParameter(param) || baseline[param.Key] != param.DefinitionRevision {
			return false
		}
		delete(baseline, param.Key)
	}
	return true
}

func validConfigBusinessBinding(b *TerminalConfigBinding) bool {
	if b == nil || !canonicalAccountUUID(b.ProfileID) || !configRevision(b.ProfileRevision) ||
		!capability.TerminalConfigBusinessPlatform(b.Platform) ||
		string(capability.NormalizePlatform(b.Platform)) != b.Platform ||
		!ValidTerminalConfigPolicyTarget(b.Platform, b.Root, b.RelativePath, b.ServiceID) {
		return false
	}
	switch b.Action {
	case "reboot_required":
		return b.ServiceID == ""
	case "hot_reload", "service_restart":
		return b.ServiceID != ""
	default:
		return false
	}
}

func validateConfigPreviewSpec(spec TerminalConfigPreviewSpec) error {
	if len(spec.Targets) == 0 || len(spec.Targets) > TerminalConfigTargetLimit {
		return ErrTerminalConfigInvalid
	}
	ready := slices.ContainsFunc(spec.Targets, func(row TerminalConfigPreviewTarget) bool { return row.State == "QUEUED" })
	switch spec.Kind {
	case TerminalConfigRuntimeKind:
		if spec.Binding != nil || spec.ArtifactID != "" || len(spec.ArtifactSHA256) != 0 ||
			(spec.TemplateID == "" && spec.TemplateRevision != 0) ||
			(spec.TemplateID != "" && (!canonicalAccountUUID(spec.TemplateID) || !configRevision(spec.TemplateRevision))) {
			return ErrTerminalConfigInvalid
		}
	case TerminalConfigBusinessKind:
		b := spec.Binding
		if spec.TemplateID != "" || spec.TemplateRevision != 0 ||
			((ready || spec.ArtifactID != "" || len(spec.ArtifactSHA256) != 0) &&
				(!canonicalAccountUUID(spec.ArtifactID) || !configDigest(spec.ArtifactSHA256))) {
			return ErrTerminalConfigInvalid
		}
		if b == nil && !ready {
			break
		}
		if !validConfigBusinessBinding(b) {
			return ErrTerminalConfigInvalid
		}
	default:
		return ErrTerminalConfigInvalid
	}
	seen := make(map[string]bool, len(spec.Targets))
	for _, target := range spec.Targets {
		if !configID(target.DeviceID, 100) || seen[target.DeviceID] || len(target.SkippedKeys) > 64 ||
			(target.Reason != "" && !configReason(target.Reason)) {
			return ErrTerminalConfigInvalid
		}
		seen[target.DeviceID] = true
		keys := map[string]bool{}
		for _, key := range target.SkippedKeys {
			if !ValidTerminalParameterKey(key) || keys[key] || spec.Kind != TerminalConfigRuntimeKind {
				return ErrTerminalConfigInvalid
			}
			keys[key] = true
		}
		switch target.State {
		case "QUEUED":
			if !configDigest(target.BaselineSHA256) || !configDigest(target.TargetSHA256) {
				return ErrTerminalConfigInvalid
			}
			if spec.Kind == TerminalConfigRuntimeKind && !configParameters(target) ||
				spec.Kind == TerminalConfigBusinessKind && (!bytes.Equal(target.TargetSHA256, spec.ArtifactSHA256) ||
					len(target.Parameters) > 0 || len(target.BaselineParameters) > 0) {
				return ErrTerminalConfigInvalid
			}
		case "SKIPPED_SCOPE", "SKIPPED_UNSUPPORTED", "EXPIRED":
			if len(target.Parameters) > 0 || len(target.BaselineParameters) > 0 ||
				len(target.BaselineSHA256) > 0 || len(target.TargetSHA256) > 0 {
				return ErrTerminalConfigInvalid
			}
		default:
			return ErrTerminalConfigInvalid
		}
	}
	return nil
}

func configAuthority(ctx context.Context, tx *sql.Tx, actor TerminalConfigActor, action string) (User, OrganizationScope, error) {
	if !configID(actor.UserID, 50) || !configDigest(actor.SessionDigest) {
		return User{}, OrganizationScope{}, ErrTerminalConfigForbidden
	}
	var valid bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM iam.auth_tokens
		WHERE token_hash=$1 AND user_id=$2 AND credential_version=1 AND share_scope IS NULL
		  AND session_kind='browser' AND revoked_at IS NULL AND expires_at>clock_timestamp())`,
		hex.EncodeToString(actor.SessionDigest), actor.UserID).Scan(&valid); err != nil {
		return User{}, OrganizationScope{}, err
	}
	if !valid {
		return User{}, OrganizationScope{}, ErrTerminalConfigForbidden
	}
	user, scope, err := readDomainRBACActor(ctx, tx, actor.UserID, action, false)
	if errors.Is(err, ErrEnrollmentForbidden) {
		return User{}, OrganizationScope{}, ErrTerminalConfigForbidden
	}
	return user, scope, err
}

func configPreviewAuthorityHash(ctx context.Context, tx *sql.Tx, userID string, devices []string) ([]byte, error) {
	authority, err := configOperationAuthority(ctx, tx, userID, "preview", devices)
	if err != nil {
		return nil, err
	}
	return configHash(struct {
		Format string
		RBAC   []byte
	}{"terminal-config-preview-authority-v1", authority})
}

type configDevice struct {
	Platform             string
	Agent                string
	Labels               map[string]string
	Enrolled             bool
	Project              string
	Path                 json.RawMessage
	Manifest             []string
	CapabilityAt         *time.Time
	ScopeSHA256          []byte
	LegacyWinScopeSHA256 []byte
}

const configDeviceFrom = ` FROM fleet.devices d LEFT JOIN fleet.device_enrollments e ON e.device_id=d.id AND e.status='active'
	CROSS JOIN LATERAL (SELECT COALESCE((SELECT jsonb_object_agg(l.key,l.value)
	    FROM fleet.device_labels l WHERE l.device_id=d.id),'{}'::jsonb) AS values) labels`

// New Windows snapshots use "windows". Older snapshots may have used "win"
// after inventory arrived. Recompute both with the same current enrollment,
// organization and device labels. No other platform gets the fallback.
const configScopeInputs = `e.id,COALESCE(e.target_org_project_id,''),
	COALESCE(e.target_org_labels,'null'::jsonb),labels.values`

const configDeviceAuthority = `sha256(convert_to(jsonb_build_array(
	CASE WHEN d.platform='win' THEN 'windows' ELSE COALESCE(d.platform,'') END,` + configScopeInputs + `)::text,'UTF8'))`

const configLegacyWinAuthority = `CASE WHEN d.platform IN ('windows','win') THEN
	sha256(convert_to(jsonb_build_array('win'::text,` + configScopeInputs + `)::text,'UTF8')) END`

func readConfigDevice(ctx context.Context, tx *sql.Tx, id string) (configDevice, error) {
	var info configDevice
	var labels, caps, path []byte
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(d.platform,''),COALESCE(d.agent_version,''),d.capabilities,
		d.capabilities_received_at,labels.values,e.id IS NOT NULL,COALESCE(e.target_org_project_id,''),
		COALESCE(e.target_org_labels,'null'::jsonb),`+configDeviceAuthority+`,`+configLegacyWinAuthority+configDeviceFrom+` WHERE d.id=$1`,
		id).Scan(&info.Platform, &info.Agent, &caps, &info.CapabilityAt, &labels, &info.Enrolled,
		&info.Project, &path, &info.ScopeSHA256, &info.LegacyWinScopeSHA256)
	if errors.Is(err, sql.ErrNoRows) {
		return info, ErrTerminalConfigNotFound
	}
	if err != nil {
		return info, err
	}
	if !configDigest(info.ScopeSHA256) {
		return info, ErrTerminalConfigConflict
	}
	info.Platform = string(capability.NormalizePlatform(info.Platform))
	if err := json.Unmarshal(labels, &info.Labels); err != nil {
		return info, err
	}
	var manifest device.DeviceCapability
	if len(caps) > 0 && json.Unmarshal(caps, &manifest) == nil {
		info.Manifest = manifest.SupportedFeatures
	}
	info.Path = path
	return info, nil
}

func (info configDevice) matchesScope(frozen []byte) bool {
	return configDigest(frozen) && (bytes.Equal(info.ScopeSHA256, frozen) ||
		bytes.Equal(info.LegacyWinScopeSHA256, frozen))
}

func configCapability(info configDevice, kind string, now time.Time) bool {
	action := capability.ActionConfigRuntime
	if kind == TerminalConfigBusinessKind {
		action = capability.ActionConfigBusinessFile
	}
	facts := capability.Facts{Platform: info.Platform, SupportedFeatures: info.Manifest, CapabilitiesReceivedAt: info.CapabilityAt}
	return info.Enrolled && capability.MustNewEvaluator(capability.DefaultMaxAge).Evaluate(action, facts, now).Eligible
}

func configBusinessArtifact(ctx context.Context, tx *sql.Tx, scope OrganizationScope, fileScope RBACNodeProjection,
	labels map[string]string, spec TerminalConfigPreviewSpec, now time.Time, validateArtifact func(*File, string) error) error {
	f, err := scanFile(tx.QueryRowContext(ctx, `SELECT `+fileColumns+` FROM delivery.files WHERE file_id=$1`, spec.ArtifactID))
	if errors.Is(err, sql.ErrNoRows) {
		return ErrTerminalConfigNotFound
	}
	if err != nil {
		return err
	}
	catalog := FileCatalogScopeForRBAC(RBACNodeProjection{Global: scope.Global, Nodes: scope.Nodes})
	if !catalog.Allows(*f) || !FileCatalogScopeForRBAC(fileScope).Allows(*f) ||
		(f.CatalogMode() == FileRestricted && labels[f.ScopeKey] != f.ScopeValue) {
		return ErrTerminalConfigNotFound
	}
	actual, err := hex.DecodeString(f.SHA256)
	if err != nil || !bytes.Equal(actual, spec.ArtifactSHA256) || f.SetupOnly ||
		f.Purpose != FilePurposeBusinessConfig || f.FileSize < 1 || f.FileSize > 256*1024 ||
		(f.StorageMode != FileStorageConfigPrivate && f.StorageMode != "local") || (f.ExpiresAt != nil && !f.ExpiresAt.After(now)) ||
		(f.Platform != "" && f.Platform != spec.Binding.Platform) {
		return ErrTerminalConfigConflict
	}
	if validateArtifact != nil {
		return validateArtifact(f, spec.Binding.RelativePath)
	}
	return nil
}

func configVersionAtLeast(actual, required string) bool {
	if required == "" {
		return true
	}
	have, ok := terminalVersion(strings.TrimPrefix(actual, "v"))
	minimum, known := terminalVersion(required)
	return ok && known && slices.Compare(have[:], minimum[:]) >= 0
}

func configRuntimePolicy(ctx context.Context, tx *sql.Tx, info configDevice, spec TerminalConfigPreviewSpec, row TerminalConfigPreviewTarget) error {
	if spec.TemplateID != "" {
		item, err := readTerminalPolicyPG(ctx, tx, TerminalPolicyTemplates, spec.TemplateID, false)
		if errors.Is(err, ErrTerminalPolicyNotFound) {
			return ErrTerminalConfigConflict
		}
		if err != nil {
			return err
		}
		t := item.(*TerminalParameterTemplate)
		if !t.Enabled || uint64(t.Revision) != spec.TemplateRevision || !slices.Contains(t.Platforms, info.Platform) ||
			!configVersionAtLeast(info.Agent, t.MinAgentVersion) {
			return ErrTerminalConfigConflict
		}
	}
	for _, param := range row.Parameters {
		item, err := readTerminalPolicyPG(ctx, tx, TerminalPolicyParams, param.Key, false)
		if errors.Is(err, ErrTerminalPolicyNotFound) {
			return ErrTerminalConfigConflict
		}
		if err != nil {
			return err
		}
		d := item.(*TerminalParameterDefinition)
		if !d.Enabled || uint64(d.Revision) != param.DefinitionRevision || !slices.Contains(d.Platforms, info.Platform) ||
			!configVersionAtLeast(info.Agent, d.MinAgentVersion) {
			return ErrTerminalConfigConflict
		}
		var value any
		switch {
		case param.Text != nil:
			value = *param.Text
		case param.Number != nil:
			value = *param.Number
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return ErrTerminalConfigInvalid
		}
		if _, err := normalizedParameterValue(d, raw); err != nil {
			return ErrTerminalConfigConflict
		}
	}
	return nil
}

func (s *PGStore) validateConfigTarget(ctx context.Context, tx *sql.Tx, actor TerminalConfigActor, scope OrganizationScope,
	spec TerminalConfigPreviewSpec, row TerminalConfigPreviewTarget, info configDevice, now time.Time, validateArtifact func(*File, string) error) error {
	return s.validateConfigDispatchTarget(ctx, tx, actor, scope, spec, row, info, now, true, validateArtifact)
}

func (s *PGStore) validateConfigDispatchTarget(ctx context.Context, tx *sql.Tx, actor TerminalConfigActor, scope OrganizationScope,
	spec TerminalConfigPreviewSpec, row TerminalConfigPreviewTarget, info configDevice, now time.Time, needsArtifact bool,
	validateArtifact func(*File, string) error) error {
	if row.Platform != info.Platform || !configCapability(info, spec.Kind, now) {
		return ErrTerminalConfigConflict
	}
	if spec.Kind == TerminalConfigRuntimeKind {
		return configRuntimePolicy(ctx, tx, info, spec, row)
	}
	b := spec.Binding
	if !validConfigBusinessBinding(b) || info.Platform != b.Platform {
		return ErrTerminalConfigConflict
	}
	profile, err := s.ApplicableAppConfigProfileTx(ctx, tx, actor.UserID, row.DeviceID, b.ProfileID)
	if errors.Is(err, ErrTerminalPolicyNotFound) || errors.Is(err, ErrTerminalPolicyDeviceNotFound) {
		return ErrTerminalConfigNotFound
	}
	if err != nil {
		return err
	}
	if uint64(profile.Revision) != b.ProfileRevision || profile.Root != b.Root || !slices.Contains(profile.Paths, b.RelativePath) ||
		(b.ServiceID != "" && !slices.Contains(profile.Services, b.ServiceID)) {
		return ErrTerminalConfigConflict
	}
	if !needsArtifact {
		return nil // A rollback only restores the endpoint's bound original.
	}
	fileScope, err := ReadRBACNodeProjectionTx(ctx, tx, actor.UserID, "file.read")
	if err != nil {
		return err
	}
	return configBusinessArtifact(ctx, tx, scope, fileScope, info.Labels, spec, now, validateArtifact)
}

const configPreviewColumns = `id::text,request_sha256,snapshot,expires_at,used_at,COALESCE(task_id::text,'')`

func scanConfigPreview(row configScanner) (TerminalConfigPreview, error) {
	var result TerminalConfigPreview
	var snapshot []byte
	err := row.Scan(&result.ID, &result.RequestSHA256, &snapshot, &result.ExpiresAt, &result.UsedAt, &result.TaskID)
	if errors.Is(err, sql.ErrNoRows) {
		return result, ErrTerminalConfigNotFound
	}
	if err == nil {
		err = json.Unmarshal(snapshot, &result.Spec)
	}
	return result, err
}

// The management caller holds shared ScopeAuthority for this short write.
// Live mTLS inspection is performed before entering that authority window.
func (s *PGStore) CreateTerminalConfigPreview(ctx context.Context, actor TerminalConfigActor, spec TerminalConfigPreviewSpec) (TerminalConfigPreview, error) {
	var empty TerminalConfigPreview
	if err := validateConfigPreviewSpec(spec); err != nil {
		return empty, err
	}
	tx, err := beginDomainScopeTx(ctx, s.db, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	user, scope, err := configAuthority(ctx, tx, actor, "config.preview")
	if err != nil {
		return empty, err
	}
	spec.AuthoritySHA256, err = configPreviewAuthorityHash(ctx, tx, user.ID, configPreviewDeviceIDs(spec))
	if err != nil {
		return empty, err
	}
	spec.Targets = slices.Clone(spec.Targets)
	sort.Slice(spec.Targets, func(i, j int) bool { return spec.Targets[i].DeviceID < spec.Targets[j].DeviceID })
	now := time.Now()
	for i := range spec.Targets {
		row := &spec.Targets[i]
		info, err := readConfigDevice(ctx, tx, row.DeviceID)
		if err != nil {
			return empty, err
		}
		if row.State == "QUEUED" {
			if err := s.validateConfigTarget(ctx, tx, actor, scope, spec, *row, info, now, nil); err != nil {
				return empty, err
			}
		}
		row.Platform = info.Platform
		row.ScopeSHA256 = info.ScopeSHA256
	}
	wire, err := json.Marshal(spec)
	if err != nil {
		return empty, err
	}
	sum := sha256.Sum256(wire)
	result, err := scanConfigPreview(tx.QueryRowContext(ctx, `INSERT INTO ops.terminal_config_previews
		(id,actor_id,session_digest,request_sha256,snapshot,expires_at,created_at)
		VALUES($1,$2,$3,$4,$5::jsonb,statement_timestamp()+interval '5 minutes',statement_timestamp())
		RETURNING `+configPreviewColumns, uuid.NewString(), actor.UserID, actor.SessionDigest, sum[:], string(wire)))
	if err != nil {
		return empty, err
	}
	return result, tx.Commit()
}

func (s *PGStore) GetTerminalConfigPreview(ctx context.Context, actor TerminalConfigActor, id string) (TerminalConfigPreview, error) {
	var empty TerminalConfigPreview
	if !canonicalAccountUUID(id) {
		return empty, ErrTerminalConfigNotFound
	}
	tx, err := beginDomainScopeTx(ctx, s.db, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	user, _, err := configAuthority(ctx, tx, actor, "config.preview.read")
	if err != nil {
		return empty, err
	}
	result, err := scanConfigPreview(tx.QueryRowContext(ctx, `SELECT `+configPreviewColumns+` FROM ops.terminal_config_previews
		WHERE id=$1 AND actor_id=$2 AND session_digest=$3`, id, actor.UserID, actor.SessionDigest))
	if err != nil {
		return empty, err
	}
	deviceIDs := configPreviewDeviceIDs(result.Spec)
	if _, err := configRBACAction(ctx, tx, user.ID, "config.preview.read", deviceIDs); err != nil {
		return empty, err
	}
	hash, err := configPreviewAuthorityHash(ctx, tx, user.ID, deviceIDs)
	if err != nil {
		return empty, err
	}
	if !bytes.Equal(hash, result.Spec.AuthoritySHA256) {
		return empty, ErrTerminalConfigNotFound
	}
	for _, row := range result.Spec.Targets {
		info, err := readConfigDevice(ctx, tx, row.DeviceID)
		if err != nil {
			return empty, err
		}
		if !info.matchesScope(row.ScopeSHA256) {
			return empty, ErrTerminalConfigNotFound
		}
	}
	return result, tx.Commit()
}

func configMutationError(err error) error {
	var pg *pq.Error
	if errors.As(err, &pg) && (pg.Code == "23505" || pg.Code == "23503" || pg.Code == "23514") {
		return ErrTerminalConfigConflict
	}
	return err
}

func recordConfigAudit(ctx context.Context, tx *sql.Tx, task, deviceID, attempt, actorKind, actorID, action, reason, before, after string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO ops.terminal_config_audit
		(task_id,device_id,attempt_id,actor_kind,actor_id,action,reason,before_state,after_state)
		VALUES($1,NULLIF($2,''),NULLIF($3,'')::uuid,$4,$5,$6,$7,$8,$9)`,
		task, deviceID, attempt, actorKind, actorID, action, reason, before, after)
	return err
}

func configIdempotencyLock(ctx context.Context, tx *sql.Tx, actorID, key string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('deviceops terminal config idempotency'),hashtext($1))`,
		actorID+"/"+key)
	return err
}

func (s *PGStore) ConfirmTerminalConfigPreview(ctx context.Context, actor TerminalConfigActor, in TerminalConfigConfirmInput) (TerminalConfigTask, error) {
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return TerminalConfigTask{}, err
	}
	defer tx.Rollback()
	task, err := s.confirmTerminalConfigPreviewTx(ctx, tx, actor, in, "")
	if err != nil {
		return TerminalConfigTask{}, err
	}
	return task, tx.Commit()
}

func (s *PGStore) confirmTerminalConfigPreviewTx(ctx context.Context, tx *sql.Tx, actor TerminalConfigActor,
	in TerminalConfigConfirmInput, reviewRequest string) (TerminalConfigTask, error) {
	var empty TerminalConfigTask
	if !canonicalAccountUUID(in.PreviewID) || !canonicalAccountUUID(in.IdempotencyKey) ||
		!configDigest(in.PreviewSHA256) || !configReason(in.Reason) {
		return empty, ErrTerminalConfigInvalid
	}
	requestHash, err := configHash(struct {
		Preview string
		Digest  []byte
		Reason  string
	}{in.PreviewID, in.PreviewSHA256, in.Reason})
	if err != nil {
		return empty, err
	}
	user, scope, err := configAuthority(ctx, tx, actor, "config.confirm")
	if err != nil {
		return empty, err
	}
	if err := configIdempotencyLock(ctx, tx, actor.UserID, in.IdempotencyKey); err != nil {
		return empty, err
	}
	var id string
	var previous []byte
	err = tx.QueryRowContext(ctx, `SELECT id::text,request_sha256 FROM ops.terminal_config_tasks WHERE actor_id=$1 AND idempotency_key=$2`,
		actor.UserID, in.IdempotencyKey).Scan(&id, &previous)
	if err == nil {
		task, readErr := readConfigTaskView(ctx, tx, scope, id)
		if readErr != nil {
			return empty, readErr
		}
		if task.Kind == TerminalConfigBusinessKind && reviewRequest == "" {
			return empty, ErrOperationDenied
		}
		if !bytes.Equal(previous, requestHash) {
			return empty, ErrTerminalConfigConflict
		}
		return task, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return empty, err
	}
	discovered, err := scanConfigPreview(tx.QueryRowContext(ctx, `SELECT `+configPreviewColumns+`
		FROM ops.terminal_config_previews WHERE id=$1 AND actor_id=$2 AND session_digest=$3`,
		in.PreviewID, actor.UserID, actor.SessionDigest))
	if err != nil {
		return empty, err
	}
	if discovered.Spec.Kind == TerminalConfigBusinessKind && reviewRequest == "" {
		return empty, ErrOperationDenied
	}
	if err := configDeviceEffectLock(ctx, tx, configPreviewDeviceIDs(discovered.Spec)); err != nil {
		return empty, err
	}
	preview, err := scanConfigPreview(tx.QueryRowContext(ctx, `SELECT `+configPreviewColumns+`
		FROM ops.terminal_config_previews WHERE id=$1 AND actor_id=$2 AND session_digest=$3 FOR UPDATE`,
		in.PreviewID, actor.UserID, actor.SessionDigest))
	if err != nil {
		return empty, err
	}
	if preview.UsedAt != nil || !bytes.Equal(preview.RequestSHA256, in.PreviewSHA256) {
		return empty, ErrTerminalConfigConflict
	}
	spec := preview.Spec
	if spec.Kind == TerminalConfigBusinessKind {
		if reviewRequest == "" {
			return empty, ErrOperationDenied
		}
		var linked bool
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(operation_request_id=$2,false) FROM ops.terminal_config_previews WHERE id=$1`,
			preview.ID, reviewRequest).Scan(&linked); err != nil {
			return empty, err
		}
		if !linked {
			return empty, ErrOperationDenied
		}
	} else if reviewRequest != "" {
		return empty, ErrOperationInvalid
	}
	if !slices.Equal(configPreviewDeviceIDs(spec), configPreviewDeviceIDs(discovered.Spec)) {
		return empty, ErrTerminalConfigConflict
	}
	if err := validateConfigPreviewSpec(spec); err != nil {
		return empty, err
	}
	deviceIDs := configPreviewDeviceIDs(spec)
	hash, err := configPreviewAuthorityHash(ctx, tx, user.ID, deviceIDs)
	if err != nil {
		return empty, err
	}
	if !bytes.Equal(hash, spec.AuthoritySHA256) {
		return empty, ErrTerminalConfigNotFound
	}
	dispatchAuthority, err := configOperationAuthority(ctx, tx, user.ID, "apply", deviceIDs)
	if err != nil {
		return empty, err
	}
	now := time.Now()
	if !preview.ExpiresAt.After(now) {
		return empty, ErrTerminalConfigConflict
	}
	queued := 0
	for _, row := range spec.Targets {
		info, err := readConfigDevice(ctx, tx, row.DeviceID)
		if err != nil {
			return empty, err
		}
		if !info.matchesScope(row.ScopeSHA256) {
			return empty, ErrTerminalConfigNotFound
		}
		if row.State == "QUEUED" {
			if err := configDeviceEffectAvailable(ctx, tx, row.DeviceID); err != nil {
				return empty, err
			}
			if err := s.validateConfigTarget(ctx, tx, actor, scope, spec, row, info, now, in.ValidateArtifact); err != nil {
				return empty, err
			}
			queued++
		}
	}
	if queued == 0 {
		return empty, ErrTerminalConfigConflict
	}
	targetKey := TerminalConfigTargetKey(spec)
	for _, row := range spec.Targets {
		if row.State == "QUEUED" {
			if err := lockConfigTarget(ctx, tx, row.DeviceID, targetKey); err != nil {
				return empty, err
			}
		}
	}
	id = uuid.NewString()
	common := spec
	common.Targets = nil
	raw, err := json.Marshal(common)
	if err != nil {
		return empty, err
	}
	var profileID string
	var profileRevision any
	if spec.Binding != nil {
		profileID, profileRevision = spec.Binding.ProfileID, spec.Binding.ProfileRevision
	}
	var templateRevision any
	if spec.TemplateID != "" {
		templateRevision = spec.TemplateRevision
	}
	res, err := tx.ExecContext(ctx, `WITH tick AS (SELECT clock_timestamp() AS stamp)
		UPDATE ops.terminal_config_previews SET used_at=tick.stamp,task_id=$2 FROM tick
		WHERE id=$1 AND actor_id=$3 AND session_digest=$4 AND used_at IS NULL AND expires_at>tick.stamp`,
		preview.ID, id, actor.UserID, actor.SessionDigest)
	if err != nil {
		return empty, err
	}
	if affected, err := res.RowsAffected(); err != nil || affected != 1 {
		if err != nil {
			return empty, err
		}
		return empty, ErrTerminalConfigConflict
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO ops.terminal_config_tasks
		(id,origin_preview_id,actor_id,idempotency_key,request_sha256,kind,profile_id,profile_revision,template_id,template_revision,spec,reason)
		VALUES($1,$2,$3,$4,$5,$6,NULLIF($7,'')::uuid,$8,NULLIF($9,'')::uuid,$10,$11::jsonb,$12)`,
		id, preview.ID, actor.UserID, in.IdempotencyKey, requestHash, spec.Kind, profileID, profileRevision, spec.TemplateID, templateRevision, string(raw), in.Reason)
	if err != nil {
		return empty, configMutationError(err)
	}

	for _, row := range spec.Targets {
		raw, err := json.Marshal(row)
		if err != nil {
			return empty, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO ops.terminal_config_targets
			(task_id,device_id,scope_snapshot,baseline_sha256,target_sha256,state)
			VALUES($1,$2,$3::jsonb,$4,$5,$6)`, id, row.DeviceID, string(raw), row.BaselineSHA256, row.TargetSHA256, row.State)
		if err != nil {
			return empty, configMutationError(err)
		}
		var attempt string
		if row.State == "QUEUED" {
			attempt = uuid.NewString()
			if err := insertConfigAttempt(ctx, tx, attempt, id, row.DeviceID, targetKey, "apply", "", actor, in.IdempotencyKey, requestHash); err != nil {
				return empty, err
			}
			if err := freezeConfigAttemptAuthority(ctx, tx, attempt, dispatchAuthority); err != nil {
				return empty, err
			}
			if reviewRequest != "" {
				if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_domain_bindings(request_id,kind,config_attempt_id)
					VALUES($1,'config_file_deploy',$2)`, reviewRequest, attempt); err != nil {
					return empty, err
				}
			}
		}
		if err := recordConfigAudit(ctx, tx, id, row.DeviceID, attempt, "human", actor.UserID, "confirmed", in.Reason, "", row.State); err != nil {
			return empty, err
		}
	}
	if reviewRequest != "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_domain_bindings(request_id,kind,config_task_id)
			VALUES($1,'config_file_deploy',$2)`, reviewRequest, id); err != nil {
			return empty, err
		}
	}
	task, err := readConfigTaskView(ctx, tx, scope, id)
	if err != nil {
		return empty, err
	}
	return task, nil
}

func insertConfigAttempt(ctx context.Context, tx *sql.Tx, attempt, task, deviceID string, targetKey []byte, op, original string,
	actor TerminalConfigActor, idempotency string, requestHash []byte) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO ops.terminal_config_attempts
		(id,task_id,device_id,target_key,op,command_id,original_command_id,actor_id,session_digest,idempotency_key,
		 request_sha256,state,deadline_at,created_at,updated_at)
		VALUES($1,$2,$3,$4,$5,$6,NULLIF($7,'')::uuid,$8,$9,$10,$11,'QUEUED',statement_timestamp()+interval '5 minutes',
		 statement_timestamp(),statement_timestamp())`, attempt, task, deviceID, targetKey, op, uuid.NewString(), original,
		actor.UserID, actor.SessionDigest, idempotency, requestHash)
	return configMutationError(err)
}

var configVisibility = `($1 OR EXISTS(SELECT 1` + configDeviceFrom + ` WHERE d.id=t.device_id
	AND t.scope_snapshot->>'scope_sha256' IN (encode(` + configDeviceAuthority + `,'base64'),
		encode(` + configLegacyWinAuthority + `,'base64'))
	AND ` + rbacNodePredicate("t.device_id", 2) + `))`

var configTaskView = `WITH states AS (
	SELECT t.task_id,t.state,count(*) n FROM ops.terminal_config_targets t WHERE ` + configVisibility + ` GROUP BY t.task_id,t.state
), visible AS (
	SELECT task_id,sum(n)::integer AS total,jsonb_object_agg(state,n) AS counts FROM states GROUP BY task_id
) SELECT c.id::text,c.actor_id,c.kind,c.reason,c.created_at,c.spec,v.total,v.counts
	FROM ops.terminal_config_tasks c JOIN visible v ON v.task_id=c.id `

func scanConfigTask(row configScanner) (TerminalConfigTask, error) {
	var out TerminalConfigTask
	var spec, counts []byte
	err := row.Scan(&out.ID, &out.ActorID, &out.Kind, &out.Reason, &out.CreatedAt, &spec, &out.TotalTargets, &counts)
	if errors.Is(err, sql.ErrNoRows) {
		return out, ErrTerminalConfigNotFound
	}
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(spec, &out.Spec); err != nil {
		return out, err
	}
	if err := json.Unmarshal(counts, &out.Counts); err != nil {
		return out, err
	}
	out.State = "MIXED"
	if len(out.Counts) == 1 {
		for state := range out.Counts {
			out.State = state
		}
	}
	return out, nil
}

func readConfigTaskView(ctx context.Context, tx *sql.Tx, scope OrganizationScope, id string) (TerminalConfigTask, error) {
	nodes, err := marshalRBACSelectors(scope.Nodes)
	if err != nil {
		return TerminalConfigTask{}, err
	}
	return scanConfigTask(tx.QueryRowContext(ctx, configTaskView+`WHERE c.id=$3`, scope.Global, nodes, id))
}

func configPaging(q TerminalConfigListQuery) (int, int64, error) {
	if q.Page == 0 {
		q.Page = 1
	}
	if q.PageSize == 0 {
		q.PageSize = 20
	}
	if q.Page < 1 || (q.PageSize != 10 && q.PageSize != 20 && q.PageSize != 50) ||
		(q.Kind != "" && q.Kind != TerminalConfigRuntimeKind && q.Kind != TerminalConfigBusinessKind) ||
		(q.State != "" && !configID(q.State, 40)) {
		return 0, 0, ErrTerminalConfigInvalid
	}
	if int64(q.Page-1) > math.MaxInt64/int64(q.PageSize) {
		return 0, 0, ErrTerminalConfigInvalid
	}
	return q.PageSize, int64(q.Page-1) * int64(q.PageSize), nil
}

func (s *PGStore) GetTerminalConfigTask(ctx context.Context, actor TerminalConfigActor, id string) (TerminalConfigTask, error) {
	var empty TerminalConfigTask
	if !canonicalAccountUUID(id) {
		return empty, ErrTerminalConfigNotFound
	}
	tx, err := beginDomainScopeTx(ctx, s.db, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	_, scope, err := configAuthority(ctx, tx, actor, "config.read")
	if err != nil {
		return empty, err
	}
	task, err := readConfigTaskView(ctx, tx, scope, id)
	if err != nil {
		return empty, err
	}
	return task, tx.Commit()
}

func (s *PGStore) ListTerminalConfigTasks(ctx context.Context, actor TerminalConfigActor, q TerminalConfigListQuery) (TerminalConfigTaskPage, error) {
	out := TerminalConfigTaskPage{Items: []TerminalConfigTask{}}
	limit, offset, err := configPaging(q)
	if err != nil {
		return out, err
	}
	tx, err := beginDomainScopeTx(ctx, s.db, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	_, scope, err := configAuthority(ctx, tx, actor, "config.read")
	if err != nil {
		return out, err
	}
	base := configTaskView + `WHERE ($3='' OR c.kind=$3) AND ($4='' OR
	  CASE WHEN $4='MIXED' THEN (SELECT count(*) FROM jsonb_object_keys(v.counts))>1 ELSE v.counts ? $4 END)`
	nodes, err := marshalRBACSelectors(scope.Nodes)
	if err != nil {
		return out, err
	}
	args := []any{scope.Global, nodes, q.Kind, q.State}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (`+base+`) visible_tasks`, args...).Scan(&out.Total); err != nil {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, base+` ORDER BY c.created_at DESC,c.id DESC LIMIT $5 OFFSET $6`, append(args, limit, offset)...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		task, err := scanConfigTask(rows)
		if err != nil {
			return out, err
		}
		out.Items = append(out.Items, task)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	return out, tx.Commit()
}

const configTargetColumns = `t.task_id::text,t.device_id,t.scope_snapshot,t.baseline_sha256,t.target_sha256,t.backup_sha256,
	t.state,t.row_version,t.updated_at,t.rollback_until,COALESCE(at.id::text,''),COALESCE(ap.command_id::text,''),
	COALESCE(r.phase,''),COALESCE(r.error_code,''),r.observed_sha256,COALESCE(ap.command_id=lw.command_id,false)`

const configTargetJoins = ` FROM ops.terminal_config_targets t
	LEFT JOIN LATERAL(SELECT a.id,a.command_id FROM ops.terminal_config_attempts a
	  WHERE a.task_id=t.task_id AND a.device_id=t.device_id ORDER BY a.created_at DESC,a.id DESC LIMIT 1) at ON true
	LEFT JOIN LATERAL(SELECT a.command_id,a.target_key FROM ops.terminal_config_attempts a
	  WHERE a.task_id=t.task_id AND a.device_id=t.device_id AND a.op='apply' ORDER BY a.created_at DESC,a.id DESC LIMIT 1) ap ON true
	LEFT JOIN LATERAL(SELECT command_id FROM ops.terminal_config_attempts
	  WHERE device_id=t.device_id AND target_key=ap.target_key AND ` + configPossibleWrite + `
	  ORDER BY created_at DESC,id DESC LIMIT 1) lw ON true
	LEFT JOIN LATERAL(SELECT phase,error_code,observed_sha256 FROM ops.terminal_config_receipts x
	  WHERE x.attempt_id=at.id ORDER BY seq DESC LIMIT 1) r ON true `

func scanConfigTarget(row configScanner) (TerminalConfigTarget, error) {
	var out TerminalConfigTarget
	var raw []byte
	var isLatestWrite bool
	err := row.Scan(&out.TaskID, &out.DeviceID, &raw, &out.BaselineSHA256, &out.TargetSHA256, &out.BackupSHA256, &out.State,
		&out.RowVersion, &out.UpdatedAt, &out.RollbackUntil, &out.AttemptID, &out.OriginalCommandID, &out.Phase, &out.ErrorCode, &out.ObservedSHA256, &isLatestWrite)
	if errors.Is(err, sql.ErrNoRows) {
		return out, ErrTerminalConfigNotFound
	}
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(raw, &out.Spec); err != nil {
		return out, err
	}
	out.Reason = out.Spec.Reason
	out.CanRollback = isLatestWrite && configCanRollback(out, time.Now())
	return out, nil
}

func configCanRollback(out TerminalConfigTarget, now time.Time) bool {
	return configBusinessApplied(out.State) && out.RollbackUntil != nil && out.RollbackUntil.After(now) &&
		configDigest(out.BackupSHA256) && out.OriginalCommandID != ""
}

func configBusinessApplied(state string) bool {
	return state == "RELOADED" || state == "APPLIED_PENDING_REBOOT" || state == "RELOAD_FAILED"
}

func (s *PGStore) ListTerminalConfigTargets(ctx context.Context, actor TerminalConfigActor, id string, q TerminalConfigListQuery) (TerminalConfigTargetPage, error) {
	out := TerminalConfigTargetPage{Items: []TerminalConfigTarget{}}
	if !canonicalAccountUUID(id) {
		return out, ErrTerminalConfigNotFound
	}
	limit, offset, err := configPaging(q)
	if err != nil {
		return out, err
	}
	tx, err := beginDomainScopeTx(ctx, s.db, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	_, scope, err := configAuthority(ctx, tx, actor, "config.read")
	if err != nil {
		return out, err
	}
	if _, err := readConfigTaskView(ctx, tx, scope, id); err != nil {
		return out, err
	}
	filter := ` WHERE ` + configVisibility + ` AND t.task_id=$3 AND ($4='' OR t.state=$4)`
	nodes, err := marshalRBACSelectors(scope.Nodes)
	if err != nil {
		return out, err
	}
	args := []any{scope.Global, nodes, id, q.State}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM ops.terminal_config_targets t`+filter, args...).Scan(&out.Total); err != nil {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+configTargetColumns+configTargetJoins+filter+` ORDER BY t.device_id COLLATE "C" LIMIT $5 OFFSET $6`,
		append(args, limit, offset)...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		item, err := scanConfigTarget(rows)
		if err != nil {
			return out, err
		}
		out.Items = append(out.Items, item)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	for i := range out.Items {
		item := &out.Items[i]
		if !item.CanRollback {
			continue
		}
		rollback, err := ReadRBACActionAuthorityTx(ctx, tx, actor.UserID, "config.rollback", []string{item.DeviceID})
		if err != nil {
			return out, err
		}
		device, err := ReadRBACActionAuthorityTx(ctx, tx, actor.UserID, "device.read", []string{item.DeviceID})
		if err != nil {
			return out, err
		}
		item.CanRollback = rollback.Allowed && device.Allowed
	}
	return out, tx.Commit()
}

func (s *PGStore) ListTerminalConfigAudit(ctx context.Context, actor TerminalConfigActor, id string, q TerminalConfigListQuery) (TerminalConfigAuditPage, error) {
	out := TerminalConfigAuditPage{Items: []TerminalConfigAudit{}}
	if !canonicalAccountUUID(id) {
		return out, ErrTerminalConfigNotFound
	}
	limit, offset, err := configPaging(q)
	if err != nil {
		return out, err
	}
	tx, err := beginDomainScopeTx(ctx, s.db, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	_, scope, err := configAuthority(ctx, tx, actor, "config.read")
	if err != nil {
		return out, err
	}
	if _, err := readConfigTaskView(ctx, tx, scope, id); err != nil {
		return out, err
	}
	filter := ` FROM ops.terminal_config_audit a LEFT JOIN ops.terminal_config_targets t
	  ON t.task_id=a.task_id AND t.device_id=a.device_id WHERE ` + configVisibility + ` AND a.task_id=$3`
	nodes, err := marshalRBACSelectors(scope.Nodes)
	if err != nil {
		return out, err
	}
	args := []any{scope.Global, nodes, id}
	if err := tx.QueryRowContext(ctx, `SELECT count(*)`+filter, args...).Scan(&out.Total); err != nil {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT a.audit_id,a.task_id::text,COALESCE(a.device_id,''),COALESCE(a.attempt_id::text,''),
	  a.actor_kind,a.actor_id,a.action,a.reason,a.before_state,a.after_state,a.occurred_at`+filter+
		` ORDER BY a.audit_id DESC LIMIT $4 OFFSET $5`, append(args, limit, offset)...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var item TerminalConfigAudit
		if err := rows.Scan(&item.ID, &item.TaskID, &item.DeviceID, &item.AttemptID, &item.ActorKind, &item.ActorID, &item.Action,
			&item.Reason, &item.BeforeState, &item.AfterState, &item.OccurredAt); err != nil {
			return out, err
		}
		out.Items = append(out.Items, item)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	return out, tx.Commit()
}
