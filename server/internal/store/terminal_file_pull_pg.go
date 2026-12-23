package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

type terminalFilePGTx struct {
	*sql.Tx
	ctx    context.Context
	store  *PGStore
	audits *[]terminalFileAuditWrite
}

func terminalFilePGRun[T any](ctx context.Context, s *PGStore, readOnly bool, run func(terminalFilePGTx) (T, error)) (T, error) {
	var empty T
	options := &sql.TxOptions{ReadOnly: readOnly}
	if readOnly {
		options.Isolation = sql.LevelRepeatableRead
	}
	tx, err := s.db.BeginTx(ctx, options)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	var events []terminalFileAuditWrite
	t := terminalFilePGTx{Tx: tx, ctx: ctx, store: s, audits: &events}
	out, err := run(t)
	if err != nil {
		return empty, err
	}
	for _, event := range events {
		if err := t.appendAudit(event); err != nil {
			return empty, err
		}
	}
	if err := tx.Commit(); err != nil {
		return empty, err
	}
	return out, nil
}

func terminalFilePGWrite(ctx context.Context, s *PGStore, run func(terminalFilePGTx) error) error {
	_, err := terminalFilePGRun(ctx, s, false, func(t terminalFilePGTx) (struct{}, error) { return struct{}{}, run(t) })
	return err
}

func (t terminalFilePGTx) now() (time.Time, error) {
	var now time.Time
	err := t.QueryRowContext(t.ctx, "SELECT clock_timestamp()").Scan(&now)
	return now.UTC(), err
}

func (t terminalFilePGTx) actorForAction(actorID, action string, lock bool) (User, OrganizationScope, error) {
	actor, scope, err := readDomainRBACActor(t.ctx, t.Tx, actorID, action, lock)
	if errors.Is(err, ErrEnrollmentForbidden) {
		err = ErrTerminalPolicyForbidden
	}
	return actor, scope, err
}

func (t terminalFilePGTx) actor(actorID string, write, lock bool) (User, OrganizationScope, error) {
	action := rbacRequestAction(t.ctx, "terminal_file")
	if action == "" {
		action = "terminal_file.read"
		if write {
			action = "terminal_file.create"
		}
	}
	return t.actorForAction(actorID, action, lock)
}

type terminalFileDevice struct {
	name   string
	labels map[string]string
}

func (t terminalFilePGTx) device(id string, scope OrganizationScope, lock bool) (terminalFileDevice, error) {
	var out terminalFileDevice
	var err error
	if lock {
		var exists bool
		exists, out.labels, err = lockEnrollmentDevice(t.ctx, t.Tx, id)
		if err != nil {
			return out, err
		}
		if !exists {
			return out, ErrTerminalPolicyDeviceNotFound
		}
		allowed, err := scope.allowsDevice(t.ctx, t.Tx, id)
		if err != nil {
			return out, err
		}
		if !allowed {
			return out, ErrTerminalPolicyDeviceNotFound
		}
		err = t.QueryRowContext(t.ctx, "SELECT name FROM fleet.devices WHERE id=$1", id).Scan(&out.name)
		return out, err
	}
	var raw []byte
	err = t.QueryRowContext(t.ctx, `SELECT d.name,COALESCE((SELECT jsonb_object_agg(l.key,l.value)
		FROM fleet.device_labels l WHERE l.device_id=d.id),'{}'::jsonb) FROM fleet.devices d WHERE d.id=$1`, id).Scan(&out.name, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return out, ErrTerminalPolicyDeviceNotFound
	}
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(raw, &out.labels); err != nil {
		return out, err
	}
	allowed, err := scope.allowsDevice(t.ctx, t.Tx, id)
	if err != nil {
		return out, err
	}
	if !allowed {
		return out, ErrTerminalPolicyDeviceNotFound
	}
	return out, nil
}

func (t terminalFilePGTx) requireDeviceInventory(actorID, id string) error {
	inventory, err := ReadRBACActionAuthorityTx(t.ctx, t.Tx, actorID, "device.read", []string{id})
	if err != nil {
		return err
	}
	if !inventory.Allowed {
		return ErrTerminalPolicyDeviceNotFound
	}
	return nil
}

func (t terminalFilePGTx) activeEnrollment(id string) error {
	var active bool
	err := t.QueryRowContext(t.ctx, `SELECT status='active' AND coalesce(device_token,'')<>''
		FROM fleet.device_enrollments WHERE device_id=$1 FOR SHARE`, id).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !active) {
		return ErrStrictEnrollmentInactive
	}
	return err
}

func (t terminalFilePGTx) policy(actorID, deviceID, policyID string, lock bool) (*TerminalFilePullPolicy, error) {
	out, err := t.store.ApplicableFilePullPolicyTx(t.ctx, t.Tx, actorID, deviceID, policyID)
	if err != nil || !lock {
		return out, err
	}
	if _, err = lockTerminalPolicyBinding(t.ctx, t.Tx, out.OrgNodeID); err != nil {
		if errors.Is(err, ErrTerminalPolicyOrgChanged) {
			err = ErrTerminalFilePolicyChanged
		}
		return nil, err
	}
	var revision int64
	err = t.QueryRowContext(t.ctx, `SELECT revision FROM ops.terminal_file_pull_policies
		WHERE id=$1 AND enabled AND deleted_at IS NULL FOR SHARE`, policyID).Scan(&revision)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && revision != out.Revision) {
		return nil, ErrTerminalFilePolicyChanged
	}
	return out, err
}

const terminalFileListingColumns = `listing_id::text,command_id::text,actor_id,device_id,policy_id::text,policy_revision,
	status,q,created_at,dispatch_deadline_at,expires_at,dispatched_at,coalesce(stream_generation::text,''),truncated,coalesce(error_code,'')`

func scanTerminalFileListing(row rowScanner) (TerminalFileListing, error) {
	var v TerminalFileListing
	err := row.Scan(&v.ListingID, &v.CommandID, &v.ActorID, &v.DeviceID, &v.PolicyID, &v.PolicyRevision,
		&v.Status, &v.Query, &v.CreatedAt, &v.DeadlineAt, &v.ExpiresAt, &v.DispatchedAt, &v.StreamGeneration, &v.Truncated, &v.ErrorCode)
	v.Entries = []TerminalFileEntry{}
	return v, err
}
func (t terminalFilePGTx) listing(id string, lock bool) (TerminalFileListing, error) {
	query := "SELECT " + terminalFileListingColumns + " FROM ops.terminal_file_listings WHERE listing_id=$1"
	if lock {
		query += " FOR UPDATE"
	}
	out, err := scanTerminalFileListing(t.QueryRowContext(t.ctx, query, id))
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrTerminalFileListingNotFound
	}
	return out, err
}

const terminalFileJobColumns = `p.pull_id::text,p.command_id::text,p.listing_id::text,p.device_id,p.actor_id,p.actor_display,
	p.policy_id::text,p.policy_revision,p.policy_name_snapshot,p.encoding,p.reason,p.stage,p.stage_version,p.last_receipt_seq,p.max_bytes,
	p.expected_size_bytes,p.expected_sha256,p.artifact_size_bytes,p.artifact_sha256,p.manifest,COALESCE(p.object_key::text,''),
	COALESCE(p.object_identity,''),COALESCE(p.error_code,''),p.created_at,p.deadline_at,p.retention_hours,p.dispatched_at,p.packing_at,
	p.uploading_at,p.ready_at,p.failed_at,p.expired_at,p.expires_at,p.deleted_at`

func scanTerminalFileJob(row rowScanner) (TerminalFilePullJob, error) {
	var v TerminalFilePullJob
	var manifest []byte
	err := row.Scan(&v.PullID, &v.CommandID, &v.ListingID, &v.DeviceID, &v.ActorID, &v.Actor,
		&v.PolicyID, &v.PolicyRevision, &v.PolicyName, &v.Encoding, &v.Reason, &v.Stage, &v.StageVersion, &v.LastReceiptSeq, &v.MaxBytes,
		&v.ExpectedSizeBytes, &v.ExpectedSHA256, &v.ArtifactSizeBytes, &v.ArtifactSHA256, &manifest, &v.ObjectKey,
		&v.ObjectIdentity, &v.ErrorCode, &v.CreatedAt, &v.DeadlineAt, &v.RetentionHours, &v.DispatchedAt, &v.PackingAt,
		&v.UploadingAt, &v.ReadyAt, &v.FailedAt, &v.ExpiredAt, &v.ExpiresAt, &v.DeletedAt)
	if err == nil && len(manifest) > 0 {
		err = json.Unmarshal(manifest, &v.Manifest)
	}
	return v, err
}
func (t terminalFilePGTx) job(id string, lock bool) (TerminalFilePullJob, error) {
	query := "SELECT " + terminalFileJobColumns + " FROM ops.terminal_file_pull_jobs p WHERE p.pull_id=$1"
	if lock {
		query += " FOR UPDATE OF p"
	}
	out, err := scanTerminalFileJob(t.QueryRowContext(t.ctx, query, id))
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrTerminalFilePullNotFound
	}
	return out, err
}

func (t terminalFilePGTx) entries(kind, id string) ([]TerminalFileEntry, error) {
	query := `SELECT entry_id,name,size_bytes,modified_at FROM ops.terminal_file_listing_entries WHERE listing_id=$1 ORDER BY name COLLATE "C",entry_id`
	if kind == "pull" {
		query = `SELECT entry_id,name,size_bytes,modified_at FROM ops.terminal_file_pull_job_entries WHERE pull_id=$1 ORDER BY entry_id`
	}
	rows, err := t.QueryContext(t.ctx, query, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TerminalFileEntry{}
	for rows.Next() {
		var e TerminalFileEntry
		if err := rows.Scan(&e.EntryID, &e.Name, &e.SizeBytes, &e.ModifiedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
func (t terminalFilePGTx) insertEntries(kind, id string, entries []TerminalFileEntry) error {
	query := `INSERT INTO ops.terminal_file_listing_entries(listing_id,entry_id,name,size_bytes,modified_at) VALUES($1,$2,$3,$4,$5)`
	if kind == "pull" {
		query = `INSERT INTO ops.terminal_file_pull_job_entries(pull_id,entry_id,name,size_bytes,modified_at) VALUES($1,$2,$3,$4,$5)`
	}
	for _, e := range entries {
		if _, err := t.ExecContext(t.ctx, query, id, e.EntryID, e.Name, e.SizeBytes, e.ModifiedAt); err != nil {
			return err
		}
	}
	return nil
}

type terminalFileAuditWrite struct {
	listingID, pullID, deviceID, actorType, actorID, action, policyID, before, after, reason string
	revision                                                                                 int64
}

func listingAudit(l TerminalFileListing, actorType, actor, action, before, after, reason string) terminalFileAuditWrite {
	return terminalFileAuditWrite{listingID: l.ListingID, deviceID: l.DeviceID, actorType: actorType, actorID: actor, action: action,
		policyID: l.PolicyID, before: before, after: after, reason: reason, revision: l.PolicyRevision}
}
func pullAudit(j TerminalFilePullJob, actorType, actor, action, before, after, reason string) terminalFileAuditWrite {
	return terminalFileAuditWrite{listingID: j.ListingID, pullID: j.PullID, deviceID: j.DeviceID, actorType: actorType, actorID: actor, action: action,
		policyID: j.PolicyID, before: before, after: after, reason: reason, revision: j.PolicyRevision}
}
func (t terminalFilePGTx) audit(a terminalFileAuditWrite) error {
	*t.audits = append(*t.audits, a)
	return nil
}

func (t terminalFilePGTx) appendAudit(a terminalFileAuditWrite) error {
	_, err := t.ExecContext(t.ctx, `INSERT INTO ops.terminal_file_pull_audit(listing_id,pull_id,source_device_id,actor_type,actor_id,
		action,policy_id,policy_revision,stage_before,stage_after,reason_summary)
		VALUES(NULLIF($1,'')::uuid,NULLIF($2,'')::uuid,$3,$4,$5,$6,$7,$8,NULLIF($9,''),NULLIF($10,''),NULLIF($11,''))`,
		a.listingID, a.pullID, a.deviceID, a.actorType, a.actorID, a.action, a.policyID, a.revision, a.before, a.after, a.reason)
	return err
}

func terminalFileProvenance(policy *TerminalFilePullPolicy) string {
	b, _ := json.Marshal(map[string]any{"policy_node_id": policy.OrgNodeID})
	return string(b)
}
func (t terminalFilePGTx) idempotency(actor, op, key string, request [32]byte) (string, error) {
	if key == "" {
		return "", nil
	}
	digest := sha256.Sum256([]byte(key))
	var id string
	var old []byte
	err := t.QueryRowContext(t.ctx, `SELECT object_id::text,request_digest FROM ops.terminal_file_pull_idempotency
		WHERE actor_id=$1 AND operation=$2 AND idempotency_key_digest=$3`, actor, op, digest[:]).Scan(&id, &old)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !bytes.Equal(old, request[:]) {
		return "", ErrTerminalFileIdempotencyConflict
	}
	return id, nil
}
func (t terminalFilePGTx) saveIdempotency(actor, op, key, id string, request [32]byte, now time.Time) error {
	if key == "" {
		return nil
	}
	digest := sha256.Sum256([]byte(key))
	_, err := t.ExecContext(t.ctx, `INSERT INTO ops.terminal_file_pull_idempotency(actor_id,operation,idempotency_key_digest,request_digest,object_id,created_at,expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7)`, actor, op, digest[:], request[:], id, now, now.Add(24*time.Hour))
	return err
}

func terminalFileListingRequest(req TerminalFileListingRequest) error {
	if !terminalFileID(req.PolicyID) || !terminalFileSafeText(req.Query, 100) || terminalFileKey(req.IdempotencyKey, false) != nil {
		return ErrTerminalFileInvalidTarget
	}
	for _, r := range req.Query {
		if !unicode.IsLetter(r) && !unicode.IsNumber(r) && !unicode.IsMark(r) && !strings.ContainsRune(" *?._-()", r) {
			return ErrTerminalFileInvalidTarget
		}
	}
	return nil
}

func (s *PGStore) CreateTerminalFileListing(ctx context.Context, req TerminalFileListingRequest) (TerminalFileListing, error) {
	req.Query = strings.TrimSpace(req.Query)
	if err := terminalFileListingRequest(req); err != nil {
		return TerminalFileListing{}, err
	}
	return terminalFilePGRun(ctx, s, false, func(t terminalFilePGTx) (TerminalFileListing, error) {
		var out TerminalFileListing
		actor, scope, err := t.actor(req.ActorID, true, true)
		if err != nil {
			return out, err
		}
		if _, err := t.device(req.DeviceID, scope, false); err != nil {
			return out, err
		}
		if err := t.requireDeviceInventory(actor.ID, req.DeviceID); err != nil {
			return out, err
		}
		digest := terminalFileRequestDigest(req.DeviceID, req.PolicyID, req.Query)
		existing, err := t.idempotency(actor.ID, "listing", req.IdempotencyKey, digest)
		if err != nil {
			return out, err
		}
		if existing != "" {
			return t.listing(existing, false)
		}
		if req.Preflight != nil {
			if err := req.Preflight(); err != nil {
				return out, err
			}
		}
		if err := t.activeEnrollment(req.DeviceID); err != nil {
			return out, err
		}
		if _, err := t.device(req.DeviceID, scope, true); err != nil {
			return out, err
		}
		p, err := t.policy(actor.ID, req.DeviceID, req.PolicyID, true)
		if err != nil {
			return out, err
		}
		now, err := t.now()
		if err != nil {
			return out, err
		}
		prev, err := scanTerminalFileListing(t.QueryRowContext(ctx, "SELECT "+terminalFileListingColumns+
			" FROM ops.terminal_file_listings WHERE device_id=$1 AND status IN('queued','reading') FOR UPDATE", req.DeviceID))
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return out, err
		}
		if err == nil {
			if prev.DeadlineAt.After(now) && (prev.ActorID != actor.ID || prev.PolicyID != req.PolicyID) {
				return out, ErrTerminalFileQuotaExceeded
			}
			if err := t.expireListing(prev, now); err != nil {
				return out, err
			}
		}
		out = TerminalFileListing{ListingID: uuid.NewString(), CommandID: uuid.NewString(), ActorID: actor.ID, DeviceID: req.DeviceID,
			PolicyID: p.ID, PolicyRevision: p.Revision, Status: "queued", Query: req.Query, CreatedAt: now,
			DeadlineAt: now.Add(TerminalFileListingLifetime), ExpiresAt: now.Add(TerminalFileListingLifetime), Entries: []TerminalFileEntry{}}
		if _, err = t.ExecContext(ctx, `INSERT INTO ops.terminal_file_listings(listing_id,command_id,actor_id,device_id,policy_id,policy_revision,
			scope_provenance,status,q,created_at,dispatch_deadline_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$8,$9,$10,$10)`,
			out.ListingID, out.CommandID, out.ActorID, out.DeviceID, out.PolicyID, out.PolicyRevision, terminalFileProvenance(p), out.Query, now, out.DeadlineAt); err != nil {
			return out, terminalFileUniqueQuota(err)
		}
		if err = t.queue(out.CommandID, "list", out.ListingID, "", out.DeviceID, now); err != nil {
			return out, err
		}
		if err = t.saveIdempotency(actor.ID, "listing", req.IdempotencyKey, out.ListingID, digest, now); err != nil {
			return out, err
		}
		return out, t.audit(listingAudit(out, "human", actor.ID, "listing_requested", "", "queued", ""))
	})
}

func (t terminalFilePGTx) queue(cmd, kind, listing, pull, device string, at time.Time) error {
	_, err := t.ExecContext(t.ctx, `INSERT INTO ops.terminal_file_pull_dispatch(command_id,kind,listing_id,pull_id,device_id,queued_at,state)
		VALUES($1,$2,NULLIF($3,'')::uuid,NULLIF($4,'')::uuid,$5,$6,'queued')`, cmd, kind, listing, pull, device, at)
	return err
}
func terminalFileUniqueQuota(err error) error {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "23505" {
		switch pqErr.Constraint {
		case "uq_terminal_file_active_listing_device", "uq_terminal_file_active_pull_device":
			return ErrTerminalFileQuotaExceeded
		case "terminal_file_pull_jobs_listing_id_key":
			return ErrTerminalFileInvalidState
		}
	}
	return err
}

func (s *PGStore) GetTerminalFileListing(ctx context.Context, actorID, deviceID, listingID string) (TerminalFileListing, error) {
	if !terminalFileID(listingID) {
		return TerminalFileListing{}, ErrTerminalFileListingNotFound
	}
	return terminalFilePGRun(ctx, s, true, func(t terminalFilePGTx) (TerminalFileListing, error) {
		var out TerminalFileListing
		_, scope, err := t.actorForAction(actorID, RBACActionTerminalFileListingRead, false)
		if err != nil {
			return out, err
		}
		if _, err = t.device(deviceID, scope, false); err != nil {
			if errors.Is(err, ErrTerminalPolicyDeviceNotFound) {
				err = ErrTerminalFileListingNotFound
			}
			return out, err
		}
		out, err = t.listing(listingID, false)
		if err != nil {
			return out, err
		}
		if out.ActorID != actorID || out.DeviceID != deviceID {
			return out, ErrTerminalFileListingNotFound
		}
		now, err := t.now()
		if err != nil {
			return out, err
		}
		if terminalFileListingStale(out, now) {
			return out, ErrTerminalFileListingExpired
		}
		policies, err := applicableFilePullPoliciesTx(ctx, t.Tx, actorID, RBACActionTerminalFileListingRead, deviceID, out.PolicyID)
		if err != nil {
			return out, err
		}
		if len(policies) != 1 || policies[0].Revision != out.PolicyRevision {
			return out, ErrTerminalFilePolicyChanged
		}
		if out.Status == "ready" {
			out.Entries, err = t.entries("list", out.ListingID)
		}
		return out, err
	})
}

func terminalFileListingStale(v TerminalFileListing, now time.Time) bool {
	return v.Status == "expired" || !v.ExpiresAt.After(now) || ((v.Status == "queued" || v.Status == "reading") && !v.DeadlineAt.After(now))
}

func (s *PGStore) CreateTerminalFilePull(ctx context.Context, req TerminalFilePullRequest) (TerminalFilePullJob, error) {
	req, err := normalizedTerminalFilePull(req)
	if err != nil {
		return TerminalFilePullJob{}, err
	}
	return terminalFilePGRun(ctx, s, false, func(t terminalFilePGTx) (TerminalFilePullJob, error) {
		var out TerminalFilePullJob
		actor, scope, err := t.actor(req.ActorID, true, true)
		if err != nil {
			return out, err
		}
		if _, err = t.device(req.DeviceID, scope, false); err != nil {
			return out, err
		}
		if err := t.requireDeviceInventory(actor.ID, req.DeviceID); err != nil {
			return out, err
		}
		digest := terminalFileRequestDigest(req.DeviceID, req.PolicyID, req.ListingID, req.EntryIDs, req.ZIP, req.Reason)
		existing, err := t.idempotency(actor.ID, "pull", req.IdempotencyKey, digest)
		if err != nil {
			return out, err
		}
		if existing != "" {
			return t.job(existing, false)
		}
		snapshot, err := t.listing(req.ListingID, false)
		if err != nil {
			return out, err
		}
		if snapshot.ActorID != actor.ID || snapshot.DeviceID != req.DeviceID {
			return out, ErrTerminalFileListingNotFound
		}
		if snapshot.PolicyID != req.PolicyID {
			return out, ErrTerminalFilePolicyChanged
		}
		if req.Preflight != nil {
			if err := req.Preflight(); err != nil {
				return out, err
			}
		}
		if err := t.activeEnrollment(req.DeviceID); err != nil {
			return out, err
		}
		dev, err := t.device(req.DeviceID, scope, true)
		if err != nil {
			return out, err
		}
		p, err := t.policy(actor.ID, req.DeviceID, req.PolicyID, true)
		if errors.Is(err, ErrTerminalPolicyNotFound) {
			err = ErrTerminalFilePolicyChanged
		}
		if err != nil {
			return out, err
		}
		listing, err := t.listing(req.ListingID, true)
		if err != nil {
			return out, err
		}
		if listing.ActorID != actor.ID || listing.DeviceID != req.DeviceID {
			return out, ErrTerminalFileListingNotFound
		}
		now, err := t.now()
		if err != nil {
			return out, err
		}
		if terminalFileListingStale(listing, now) {
			return out, ErrTerminalFileListingExpired
		}
		if listing.Status != "ready" {
			return out, ErrTerminalFileInvalidState
		}
		if listing.PolicyID != p.ID || listing.PolicyRevision != p.Revision {
			return out, ErrTerminalFilePolicyChanged
		}
		entries, err := t.entries("list", listing.ListingID)
		if err != nil {
			return out, err
		}
		maxBytes := terminalFilePolicyBytes(p)
		chosen, err := terminalFileSelectEntries(entries, req.EntryIDs, maxBytes)
		if err != nil {
			return out, err
		}
		// Lock stale jobs in pull order after the listing, as in the expiry worker.
		rows, err := t.QueryContext(ctx, "SELECT "+terminalFileJobColumns+` FROM ops.terminal_file_pull_jobs p
			WHERE (p.device_id=$1 OR p.actor_id=$2) AND p.deleted_at IS NULL
			AND p.stage IN ('sent','packing','uploading') AND (p.deadline_at<=$3 OR EXISTS(
			 SELECT FROM ops.terminal_file_pull_grants g WHERE g.pull_id=p.pull_id
			 AND g.state IN ('issued','in_use') AND g.expires_at<=$3))
			ORDER BY p.pull_id FOR UPDATE OF p`, req.DeviceID, actor.ID, now)
		if err != nil {
			return out, err
		}
		var staleJobs []TerminalFilePullJob
		for rows.Next() {
			stale, err := scanTerminalFileJob(rows)
			if err != nil {
				rows.Close()
				return out, err
			}
			staleJobs = append(staleJobs, stale)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
		for _, stale := range staleJobs {
			if err := t.expireJob(stale, now); err != nil {
				return out, err
			}
		}
		var quota bool
		err = t.QueryRowContext(ctx, `SELECT (SELECT count(*)>=2 FROM ops.terminal_file_pull_jobs
			WHERE actor_id=$1 AND stage IN('sent','packing','uploading') AND deleted_at IS NULL)
			OR EXISTS(SELECT FROM ops.terminal_file_pull_jobs WHERE device_id=$2 AND stage IN('sent','packing','uploading') AND deleted_at IS NULL)`,
			actor.ID, req.DeviceID).Scan(&quota)
		if err != nil {
			return out, err
		}
		if quota {
			return out, ErrTerminalFileQuotaExceeded
		}
		out = TerminalFilePullJob{PullID: uuid.NewString(), CommandID: uuid.NewString(), ListingID: listing.ListingID, DeviceID: req.DeviceID,
			DeviceName: dev.name, ActorID: actor.ID, Actor: actor.Username, PolicyID: p.ID, PolicyRevision: p.Revision, PolicyName: p.Name,
			Encoding: "raw", Reason: req.Reason, Stage: "sent", StageVersion: 1, MaxBytes: maxBytes, CreatedAt: now,
			DeadlineAt: now.Add(TerminalFileJobLifetime), RetentionHours: p.RetentionHours}
		if req.ZIP {
			out.Encoding = "zip"
		}
		_, err = t.ExecContext(ctx, `INSERT INTO ops.terminal_file_pull_jobs(pull_id,command_id,listing_id,device_id,actor_id,actor_display,policy_id,
			policy_revision,org_provenance,policy_name_snapshot,encoding,reason,stage,stage_version,max_bytes,created_at,deadline_at,retention_hours)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'sent',1,$13,$14,$15,$16)`,
			out.PullID, out.CommandID, out.ListingID, out.DeviceID, out.ActorID, out.Actor, out.PolicyID, out.PolicyRevision, terminalFileProvenance(p),
			out.PolicyName, out.Encoding, out.Reason, maxBytes, now, out.DeadlineAt, out.RetentionHours)
		if err != nil {
			return out, terminalFileUniqueQuota(err)
		}
		if err = t.insertEntries("pull", out.PullID, chosen); err != nil {
			return out, err
		}
		if err = t.queue(out.CommandID, "pull", "", out.PullID, out.DeviceID, now); err != nil {
			return out, err
		}
		if err = t.saveIdempotency(actor.ID, "pull", req.IdempotencyKey, out.PullID, digest, now); err != nil {
			return out, err
		}
		return out, t.audit(pullAudit(out, "human", actor.ID, "pull_requested", "", "sent", out.Reason))
	})
}

func terminalFileProjectJob(j TerminalFilePullJob, dev terminalFileDevice, actor User, org string, now time.Time) TerminalFilePullJob {
	j.DeviceName, j.AuthorizedOrg = dev.name, org
	if terminalFileActive(j.Stage) && !j.DeadlineAt.After(now) || j.Stage == "ready" && (j.ExpiresAt == nil || !j.ExpiresAt.After(now)) {
		j.Stage = "expired"
		j.StageVersion++
		if j.ExpiredAt == nil {
			j.ExpiredAt = &j.DeadlineAt
			if j.ReadyAt != nil && j.ExpiresAt != nil {
				j.ExpiredAt = j.ExpiresAt
			}
		}
	}
	if len(j.ArtifactSHA256) == 32 {
		j.SHA256 = hex.EncodeToString(j.ArtifactSHA256)
	}
	if terminalFileWritable(actor) {
		j.PreviewAllowed = j.Stage == "ready"
		j.DownloadAllowed = j.PreviewAllowed
		j.DeleteAllowed = j.Stage == "ready" || j.Stage == "failed" || j.Stage == "expired"
	}
	return j
}

func (t terminalFilePGTx) projectJobCapabilities(actorID string, jobs []TerminalFilePullJob) error {
	if len(jobs) == 0 {
		return nil
	}
	const contentAction, deleteAction = "terminal_file.content.read", "terminal_file.delete"
	content, err := ReadRBACNodeProjectionTx(t.ctx, t.Tx, actorID, contentAction)
	if err != nil {
		return err
	}
	deletion, err := ReadRBACNodeProjectionTx(t.ctx, t.Tx, actorID, deleteAction)
	if err != nil {
		return err
	}
	contentScope := OrganizationScope{Global: content.Global, Nodes: content.Nodes}
	deleteScope := OrganizationScope{Global: deletion.Global, Nodes: deletion.Nodes}
	inventory, err := ReadRBACNodeProjectionTx(t.ctx, t.Tx, actorID, "device.read")
	if err != nil {
		return err
	}
	inventoryScope := OrganizationScope{Global: inventory.Global, Nodes: inventory.Nodes}
	for i := range jobs {
		job := &jobs[i]
		if job.Stage == "ready" && content.Allowed() {
			job.PreviewAllowed, err = contentScope.allowsDevice(t.ctx, t.Tx, job.DeviceID)
			if err != nil {
				return err
			}
			job.DownloadAllowed = job.PreviewAllowed
		}
		if (job.Stage == "ready" || job.Stage == "failed" || job.Stage == "expired") && deletion.Allowed() && inventory.Allowed() {
			visible, err := inventoryScope.allowsDevice(t.ctx, t.Tx, job.DeviceID)
			if err != nil {
				return err
			}
			if visible {
				job.DeleteAllowed, err = deleteScope.allowsDevice(t.ctx, t.Tx, job.DeviceID)
				if err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func terminalFileOrgProjection(labels map[string]string, scope OrganizationScope, projects map[string]Project,
	dimensions map[string]organizationDimension, filter string) (string, bool) {
	ids := make([]string, 0, len(projects))
	for id := range projects {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var display string
	var match bool
	for _, id := range ids {
		p := projects[id]
		path := make([]LabelValue, 0, len(p.Dimensions))
		for _, k := range p.Dimensions {
			part := LabelValue{Key: k, Value: labels[k]}
			if !organizationPathAllowed(dimensions, []LabelValue{part}) {
				break
			}
			path = append(path, part)
		}
		if validateOrganizationPathShape(p, path) != nil || !scope.AllowsPath(p.ID, path) {
			continue
		}
		if display == "" {
			names := []string{p.DisplayName}
			for _, part := range path {
				names = append(names, part.Value)
			}
			display = strings.Join(names, " / ")
		}
		for n := 0; n <= len(path); n++ {
			if OrganizationNodeID(id, path[:n]) == filter {
				match = true
			}
		}
	}
	return display, filter == "" || match
}
func (t terminalFilePGTx) orgFacts() (map[string]Project, map[string]organizationDimension, error) {
	projects, err := readOrganizationProjects(t.ctx, t.Tx)
	if err != nil {
		return nil, nil, err
	}
	dims, err := readOrganizationDimensions(t.ctx, t.Tx)
	return projects, dims, err
}

func normalizedTerminalFilePullQuery(q TerminalFilePullQuery) (TerminalFilePullQuery, error) {
	p, err := normalizeTerminalPolicyQuery(TerminalPolicyQuery{Page: q.Page, PageSize: q.PageSize, Search: q.Search})
	if err != nil || q.OrgNodeID != "" && !IsOrganizationNodeID(q.OrgNodeID) || q.Stage != "" && !terminalFileValidStage(q.Stage) {
		return q, ErrTerminalFileInvalidTarget
	}
	q.Page, q.PageSize = p.Page, p.PageSize
	return q, nil
}

func terminalFileJobMatches(j TerminalFilePullJob, q TerminalFilePullQuery) bool {
	if q.DeviceID != "" && j.DeviceID != q.DeviceID || q.Stage != "" && j.Stage != q.Stage {
		return false
	}
	search := strings.ToLower(q.Search)
	// Reasons and actor display are authorized record metadata; search never
	// uses a historical organization value, object key, or local filename.
	for _, v := range []string{j.PullID, j.DeviceID, j.DeviceName, j.PolicyName, j.Actor, j.Reason, j.AuthorizedOrg} {
		if strings.Contains(strings.ToLower(v), search) {
			return true
		}
	}
	return false
}

func (s *PGStore) ListTerminalFilePulls(ctx context.Context, actorID string, q TerminalFilePullQuery) (TerminalFilePullPage, error) {
	q, err := normalizedTerminalFilePullQuery(q)
	if err != nil {
		return TerminalFilePullPage{}, err
	}
	return terminalFilePGRun(ctx, s, true, func(t terminalFilePGTx) (TerminalFilePullPage, error) {
		out := TerminalFilePullPage{Items: []TerminalFilePullJob{}, Page: q.Page, PageSize: q.PageSize}
		_, scope, err := t.actor(actorID, false, false)
		if err != nil {
			return out, err
		}
		out.ServerNow, err = t.now()
		if err != nil {
			return out, err
		}
		projects, dims, err := t.orgFacts()
		if err != nil {
			return out, err
		}
		nodes, err := marshalRBACSelectors(scope.Nodes)
		if err != nil {
			return out, err
		}
		rows, err := t.QueryContext(ctx, "SELECT "+terminalFileJobColumns+`,d.name,
			COALESCE((SELECT jsonb_object_agg(l.key,l.value) FROM fleet.device_labels l WHERE l.device_id=d.id),'{}'::jsonb)
			FROM ops.terminal_file_pull_jobs p JOIN fleet.devices d ON d.id=p.device_id
			WHERE p.deleted_at IS NULL AND ($1::text='' OR p.device_id=$1)
			AND ($2::boolean OR `+rbacNodePredicate("d.id", 3)+`)
			ORDER BY p.created_at DESC,p.pull_id DESC`, q.DeviceID, scope.Global, nodes)
		if err != nil {
			return out, err
		}
		defer rows.Close()
		activeQuery := q
		activeQuery.Stage = ""
		for rows.Next() {
			var dev terminalFileDevice
			var raw []byte
			job, err := scanTerminalFileJob(terminalFileExtraScan{row: rows, extra: []any{&dev.name, &raw}})
			if err != nil {
				return out, err
			}
			if err = json.Unmarshal(raw, &dev.labels); err != nil {
				return out, err
			}
			org, match := terminalFileOrgProjection(dev.labels, scope, projects, dims, q.OrgNodeID)
			if !match {
				continue
			}
			job = terminalFileProjectJob(job, dev, User{}, org, out.ServerNow)
			out.HasActive = out.HasActive || (terminalFileActive(job.Stage) && terminalFileJobMatches(job, activeQuery))
			if !terminalFileJobMatches(job, q) {
				continue
			}
			out.Total++
			if out.Total > (q.Page-1)*q.PageSize && len(out.Items) < q.PageSize {
				out.Items = append(out.Items, job)
			}
		}
		if err := rows.Err(); err != nil {
			return out, err
		}
		if err := rows.Close(); err != nil {
			return out, err
		}
		return out, t.projectJobCapabilities(actorID, out.Items)
	})
}

type terminalFileExtraScan struct {
	row   rowScanner
	extra []any
}

func (s terminalFileExtraScan) Scan(dst ...any) error { return s.row.Scan(append(dst, s.extra...)...) }

func (s *PGStore) GetTerminalFilePull(ctx context.Context, actorID, pullID string) (TerminalFilePullJob, error) {
	if !terminalFileID(pullID) {
		return TerminalFilePullJob{}, ErrTerminalFilePullNotFound
	}
	return terminalFilePGRun(ctx, s, true, func(t terminalFilePGTx) (TerminalFilePullJob, error) {
		_, scope, err := t.actor(actorID, false, false)
		if err != nil {
			return TerminalFilePullJob{}, err
		}
		job, err := t.job(pullID, false)
		if err != nil {
			return job, err
		}
		if job.DeletedAt != nil {
			return job, ErrTerminalFilePullNotFound
		}
		dev, err := t.device(job.DeviceID, scope, false)
		if errors.Is(err, ErrTerminalPolicyDeviceNotFound) {
			err = ErrTerminalFilePullNotFound
		}
		if err != nil {
			return job, err
		}
		now, err := t.now()
		if err != nil {
			return job, err
		}
		projects, dims, err := t.orgFacts()
		if err != nil {
			return job, err
		}
		org, _ := terminalFileOrgProjection(dev.labels, scope, projects, dims, "")
		items := []TerminalFilePullJob{terminalFileProjectJob(job, dev, User{}, org, now)}
		if err := t.projectJobCapabilities(actorID, items); err != nil {
			return TerminalFilePullJob{}, err
		}
		return items[0], nil
	})
}

func (s *PGStore) ListTerminalFilePullAudit(ctx context.Context, actorID, pullID string, page, pageSize int) (TerminalFileAuditPage, error) {
	q, err := normalizedTerminalFilePullQuery(TerminalFilePullQuery{Page: page, PageSize: pageSize})
	if err != nil {
		return TerminalFileAuditPage{}, err
	}
	if !terminalFileID(pullID) {
		return TerminalFileAuditPage{}, ErrTerminalFilePullNotFound
	}
	return terminalFilePGRun(ctx, s, true, func(t terminalFilePGTx) (TerminalFileAuditPage, error) {
		out := TerminalFileAuditPage{Items: []TerminalFileAuditEvent{}, Page: q.Page, PageSize: q.PageSize}
		_, scope, err := t.actor(actorID, false, false)
		if err != nil {
			return out, err
		}
		job, err := t.job(pullID, false)
		if err != nil {
			return out, err
		}
		if _, err = t.device(job.DeviceID, scope, false); err != nil {
			if !errors.Is(err, ErrTerminalPolicyDeviceNotFound) {
				return out, err
			}
			if !scope.Global {
				return out, ErrTerminalFilePullNotFound
			}
		}
		if err = t.QueryRowContext(ctx, `SELECT count(*) FROM ops.terminal_file_pull_audit WHERE pull_id=$1`, pullID).Scan(&out.Total); err != nil {
			return out, err
		}
		rows, err := t.QueryContext(ctx, `SELECT event_id,occurred_at,action,actor_type,coalesce(stage_before,''),coalesce(stage_after,''),
			coalesce(reason_summary,'') FROM ops.terminal_file_pull_audit WHERE pull_id=$1 ORDER BY event_id
			LIMIT $2 OFFSET $3`, pullID, q.PageSize, (q.Page-1)*q.PageSize)
		if err != nil {
			return out, err
		}
		defer rows.Close()
		for rows.Next() {
			var e TerminalFileAuditEvent
			if err := rows.Scan(&e.EventID, &e.OccurredAt, &e.Action, &e.ActorType, &e.StageBefore, &e.StageAfter, &e.ReasonSummary); err != nil {
				return out, err
			}
			out.Items = append(out.Items, e)
		}
		return out, rows.Err()
	})
}
