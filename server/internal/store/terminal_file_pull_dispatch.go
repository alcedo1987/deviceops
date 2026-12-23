package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/google/uuid"
)

type terminalFileDispatch struct {
	commandID, kind, listingID, pullID, deviceID, state, generation string
	reservedAt                                                      *time.Time
}

const terminalFileDispatchColumns = `command_id::text,kind,coalesce(listing_id::text,''),coalesce(pull_id::text,''),device_id,state,
	coalesce(stream_generation::text,''),reserved_at`

func scanTerminalFileDispatch(row rowScanner) (terminalFileDispatch, error) {
	var d terminalFileDispatch
	err := row.Scan(&d.commandID, &d.kind, &d.listingID, &d.pullID, &d.deviceID, &d.state, &d.generation, &d.reservedAt)
	return d, err
}
func (t terminalFilePGTx) dispatch(commandID string, lock bool) (terminalFileDispatch, error) {
	query := "SELECT " + terminalFileDispatchColumns + " FROM ops.terminal_file_pull_dispatch WHERE command_id=$1"
	if lock {
		query += " FOR UPDATE"
	}
	d, err := scanTerminalFileDispatch(t.QueryRowContext(t.ctx, query, commandID))
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrTerminalFileDispatchConflict
	}
	return d, err
}

type terminalFileGrant struct {
	grantID, pullID, attemptID, deviceID, state string
	digest                                      []byte
	maxBytes                                    int64
	expiresAt                                   time.Time
	claimedAt                                   *time.Time
}

func (t terminalFilePGTx) grant(pullID string, lock bool) (terminalFileGrant, error) {
	var g terminalFileGrant
	query := `SELECT grant_id::text,pull_id::text,attempt_id::text,device_id,state,credential_digest,max_bytes,expires_at,claimed_at
		FROM ops.terminal_file_pull_grants WHERE pull_id=$1`
	if lock {
		query += " FOR UPDATE"
	}
	err := t.QueryRowContext(t.ctx, query, pullID).Scan(&g.grantID, &g.pullID, &g.attemptID, &g.deviceID, &g.state, &g.digest, &g.maxBytes, &g.expiresAt, &g.claimedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrInvalidUploadGrant
	}
	return g, err
}

func terminalFileFreshGrant(pullID, deviceID string, maxBytes int64, now, deadline time.Time) (terminalFileGrant, string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return terminalFileGrant{}, "", err
	}
	credential := base64.RawURLEncoding.EncodeToString(raw[:])
	digest := sha256.Sum256([]byte(credential))
	return terminalFileGrant{grantID: uuid.NewString(), pullID: pullID, attemptID: uuid.NewString(), deviceID: deviceID, state: "issued",
		digest: digest[:], maxBytes: maxBytes, expiresAt: minTerminalTime(deadline, now.Add(TerminalFileGrantLifetime))}, credential, nil
}
func minTerminalTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func wireTerminalPolicy(p *TerminalFilePullPolicy, maxBytes int64) *v1.TerminalFilePolicyBinding {
	return &v1.TerminalFilePolicyBinding{PolicyId: p.ID, PolicyRevision: uint64(p.Revision), Root: p.Path,
		Extensions: slices.Clone(p.Extensions), MaxBytes: uint64(maxBytes)}
}
func wireTerminalListing(v TerminalFileListing, p *TerminalFilePullPolicy) *v1.Command {
	return &v1.Command{CommandId: v.CommandID, DeviceId: v.DeviceID, CommandType: "terminal_file_list",
		IssuedAt: v.CreatedAt.UnixMilli(), TimeoutSeconds: int64(TerminalFileListingLifetime / time.Second),
		TerminalFile: &v1.TerminalFileCommand{Version: 1, Action: &v1.TerminalFileCommand_List{List: &v1.TerminalFileListCommand{
			ListingId: v.ListingID, Policy: wireTerminalPolicy(p, terminalFilePolicyBytes(p)), Query: v.Query, MaxEntries: 200,
			DeadlineUnixMs: v.DeadlineAt.UnixMilli(), EntryExpiresUnixMs: v.ExpiresAt.UnixMilli(),
		}}},
	}
}
func wireTerminalPull(v TerminalFilePullJob, p *TerminalFilePullPolicy, entries []TerminalFileEntry, g terminalFileGrant, credential string) *v1.Command {
	mode := v1.TerminalFileEncoding_TERMINAL_FILE_ENCODING_RAW
	if v.Encoding == "zip" {
		mode = v1.TerminalFileEncoding_TERMINAL_FILE_ENCODING_ZIP
	}
	ids := make([]string, len(entries))
	for i, e := range entries {
		ids[i] = e.EntryID
	}
	return &v1.Command{CommandId: v.CommandID, DeviceId: v.DeviceID, CommandType: "terminal_file_pull",
		IssuedAt: v.CreatedAt.UnixMilli(), TimeoutSeconds: int64(TerminalFileJobLifetime / time.Second),
		TerminalFile: &v1.TerminalFileCommand{Version: 1, Action: &v1.TerminalFileCommand_Pull{Pull: &v1.TerminalFilePullCommand{
			PullId: v.PullID, ListingId: v.ListingID, Policy: wireTerminalPolicy(p, v.MaxBytes), EntryIds: ids, Encoding: mode,
			Upload: &v1.TerminalFileUploadGrant{Credential: credential, ExpiresUnixMs: g.expiresAt.UnixMilli(),
				MaxBytes: uint64(g.maxBytes), AttemptId: g.attemptID}, DeadlineUnixMs: v.DeadlineAt.UnixMilli(),
		}}}}
}

func (t terminalFilePGTx) lockedDispatchParents(d terminalFileDispatch) (TerminalFileListing, TerminalFilePullJob, error) {
	if d.kind == "list" {
		list, err := t.listing(d.listingID, true)
		return list, TerminalFilePullJob{}, err
	}
	job, err := t.job(d.pullID, false)
	if err != nil {
		return TerminalFileListing{}, job, err
	}
	list, err := t.listing(job.ListingID, true)
	if err != nil && !errors.Is(err, ErrTerminalFileListingNotFound) {
		return TerminalFileListing{}, job, err
	}
	job, err = t.job(d.pullID, true)
	return list, job, err
}
func (t terminalFilePGTx) dispatchAuthority(d terminalFileDispatch) (*TerminalFilePullPolicy, error) {
	var actorID, policyID string
	var revision int64
	if d.kind == "list" {
		v, err := t.listing(d.listingID, false)
		if err != nil {
			return nil, err
		}
		actorID, policyID, revision = v.ActorID, v.PolicyID, v.PolicyRevision
	} else {
		v, err := t.job(d.pullID, false)
		if err != nil {
			return nil, err
		}
		actorID, policyID, revision = v.ActorID, v.PolicyID, v.PolicyRevision
	}
	_, scope, err := t.actorForAction(actorID, "terminal_file.create", true)
	if err != nil {
		return nil, err
	}
	authority, err := ReadRBACActionAuthorityTx(t.ctx, t.Tx, actorID, "device.read", []string{d.deviceID})
	if err != nil {
		return nil, err
	}
	if !authority.Allowed {
		return nil, ErrTerminalPolicyForbidden
	}
	if err = t.activeEnrollment(d.deviceID); err != nil {
		return nil, err
	}
	if _, err = t.device(d.deviceID, scope, true); err != nil {
		return nil, err
	}
	policy, err := t.policy(actorID, d.deviceID, policyID, true)
	if err != nil {
		return nil, err
	}
	if policy.Revision != revision {
		return nil, ErrTerminalFilePolicyChanged
	}
	return policy, nil
}
func terminalFileAuthorityChanged(err error) bool {
	return errors.Is(err, ErrTerminalPolicyForbidden) || errors.Is(err, ErrTerminalPolicyDeviceNotFound) ||
		errors.Is(err, ErrTerminalPolicyNotFound) || errors.Is(err, ErrTerminalFilePolicyChanged)
}

func (s *PGStore) ReserveTerminalFileCommand(ctx context.Context, deviceID, generation string) (*v1.Command, error) {
	if !terminalFileID(generation) {
		return nil, ErrTerminalFileInvalidTarget
	}
	return terminalFilePGRun(ctx, s, false, func(t terminalFilePGTx) (*v1.Command, error) {
		d, err := scanTerminalFileDispatch(t.QueryRowContext(ctx, "SELECT "+terminalFileDispatchColumns+
			" FROM ops.terminal_file_pull_dispatch WHERE device_id=$1 AND state='queued' ORDER BY queued_at,command_id LIMIT 1", deviceID))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		policy, authorityErr := t.dispatchAuthority(d)
		if authorityErr != nil && !terminalFileAuthorityChanged(authorityErr) {
			return nil, authorityErr
		}
		list, job, err := t.lockedDispatchParents(d)
		if err != nil {
			return nil, err
		}
		d, err = t.dispatch(d.commandID, true)
		if err != nil {
			return nil, err
		}
		if d.state != "queued" {
			return nil, nil
		}
		now, err := t.now()
		if err != nil {
			return nil, err
		}
		if d.kind == "list" && terminalFileListingStale(list, now) {
			return nil, t.expireListing(list, now)
		}
		if d.kind == "pull" && (!terminalFileActive(job.Stage) || !job.DeadlineAt.After(now)) {
			return nil, t.expireJob(job, now)
		}
		if authorityErr != nil {
			return nil, t.blockDispatch(d, list, job, now, "AUTHORITY_CHANGED")
		}
		if d.kind == "pull" && (list.Status != "ready" || terminalFileListingStale(list, now)) {
			return nil, t.blockDispatch(d, list, job, now, "LISTING_EXPIRED")
		}
		if _, err = t.ExecContext(ctx, `UPDATE ops.terminal_file_pull_dispatch SET state='reserved',reserved_at=$2,stream_generation=$3
			WHERE command_id=$1 AND state='queued'`, d.commandID, now, generation); err != nil {
			return nil, err
		}
		if d.kind == "list" {
			list.ExpiresAt = now.Add(TerminalFileEntryLifetime)
			if _, err = t.ExecContext(ctx, `UPDATE ops.terminal_file_listings SET status='reading',expires_at=$2 WHERE listing_id=$1`, list.ListingID, list.ExpiresAt); err != nil {
				return nil, err
			}
			if err = t.audit(listingAudit(list, "system", "dispatch", "dispatch_reserved", list.Status, "reading", "")); err != nil {
				return nil, err
			}
			return wireTerminalListing(list, policy), nil
		}
		entries, err := t.entries("pull", job.PullID)
		if err != nil {
			return nil, err
		}
		if len(entries) == 0 {
			return nil, ErrTerminalFileInvalidState
		}
		grant, credential, err := terminalFileFreshGrant(job.PullID, deviceID, job.MaxBytes, now, job.DeadlineAt)
		if err != nil {
			return nil, err
		}
		if _, err = t.ExecContext(ctx, `INSERT INTO ops.terminal_file_pull_grants(grant_id,pull_id,attempt_id,device_id,max_bytes,credential_digest,
			issued_at,expires_at,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'issued')`,
			grant.grantID, grant.pullID, grant.attemptID, grant.deviceID, grant.maxBytes, grant.digest, now, grant.expiresAt); err != nil {
			return nil, err
		}
		if err = t.audit(pullAudit(job, "system", "dispatch", "dispatch_reserved", job.Stage, job.Stage, "")); err != nil {
			return nil, err
		}
		return wireTerminalPull(job, policy, entries, grant, credential), nil
	})
}

func (t terminalFilePGTx) blockDispatch(d terminalFileDispatch, list TerminalFileListing, job TerminalFilePullJob, now time.Time, reason string) error {
	if _, err := t.ExecContext(t.ctx, `UPDATE ops.terminal_file_pull_dispatch SET state='blocked' WHERE command_id=$1`, d.commandID); err != nil {
		return err
	}
	if d.kind == "list" {
		if _, err := t.ExecContext(t.ctx, `UPDATE ops.terminal_file_listings SET status='failed',error_code=$2
			WHERE listing_id=$1 AND status IN ('queued','reading')`, list.ListingID, reason); err != nil {
			return err
		}
		return t.audit(listingAudit(list, "system", "dispatch", "dispatch_blocked", list.Status, "failed", reason))
	}
	if err := t.failJob(job, now, reason); err != nil {
		return err
	}
	return t.audit(pullAudit(job, "system", "dispatch", "dispatch_blocked", job.Stage, "failed", reason))
}

func (s *PGStore) FinishTerminalFileDelivery(ctx context.Context, deviceID, generation, commandID, outcome string) error {
	if !terminalFileID(commandID) || !terminalFileID(generation) || (outcome != "sent" && outcome != "delivery_uncertain" && outcome != "blocked") {
		return ErrTerminalFileInvalidTarget
	}
	return terminalFilePGWrite(ctx, s, func(t terminalFilePGTx) error {
		d, err := t.dispatch(commandID, false)
		if err != nil {
			return err
		}
		list, job, err := t.lockedDispatchParents(d)
		if err != nil {
			return err
		}
		d, err = t.dispatch(commandID, true)
		if err != nil {
			return err
		}
		if d.deviceID != deviceID {
			return ErrTerminalFileDispatchTarget
		}
		if d.generation != generation || d.state != "reserved" {
			return ErrTerminalFileDispatchConflict
		}
		now, err := t.now()
		if err != nil {
			return err
		}
		if outcome == "blocked" {
			return t.blockDispatch(d, list, job, now, "DELIVERY_BLOCKED")
		}
		if _, err = t.ExecContext(ctx, `UPDATE ops.terminal_file_pull_dispatch SET state=$2 WHERE command_id=$1`, commandID, outcome); err != nil {
			return err
		}
		action := outcome
		if outcome == "sent" {
			action = "dispatched"
			if err = t.recordDispatched(d, now); err != nil {
				return err
			}
		}
		if d.kind == "list" {
			return t.audit(listingAudit(list, "system", "dispatch", action, list.Status, list.Status, ""))
		}
		return t.audit(pullAudit(job, "system", "dispatch", action, job.Stage, job.Stage, ""))
	})
}

func (t terminalFilePGTx) recordDispatched(d terminalFileDispatch, now time.Time) error {
	if d.kind == "list" {
		_, err := t.ExecContext(t.ctx, `UPDATE ops.terminal_file_listings SET dispatched_at=coalesce(dispatched_at,$2),stream_generation=$3
			WHERE listing_id=$1`, d.listingID, now, d.generation)
		return err
	}
	_, err := t.ExecContext(t.ctx, `UPDATE ops.terminal_file_pull_jobs SET dispatched_at=coalesce(dispatched_at,$2)
		WHERE pull_id=$1`, d.pullID, now)
	return err
}

func wireTerminalEntries(entries []TerminalFileEntry) []*v1.TerminalFileEntry {
	out := make([]*v1.TerminalFileEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, &v1.TerminalFileEntry{EntryId: e.EntryID, Name: e.Name, SizeBytes: uint64(e.SizeBytes), ModifiedAtUnixMs: e.ModifiedAt.UnixMilli()})
	}
	return out
}
func storeTerminalEntries(entries []*v1.TerminalFileEntry) []TerminalFileEntry {
	out := make([]TerminalFileEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, TerminalFileEntry{EntryID: e.GetEntryId(), Name: e.GetName(), SizeBytes: int64(e.GetSizeBytes()), ModifiedAt: time.UnixMilli(e.GetModifiedAtUnixMs()).UTC()})
	}
	return out
}
func terminalFilePriorReceipt(job TerminalFilePullJob, g terminalFileGrant) *v1.TerminalFileReceipt {
	if job.LastReceiptSeq == 0 {
		return nil
	}
	p := &v1.TerminalFilePullReceipt{PullId: job.PullID, PolicyId: job.PolicyID, PolicyRevision: uint64(job.PolicyRevision), AttemptId: g.attemptID,
		Phase: v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_PACKING}
	switch {
	case job.Stage == "failed" || job.Stage == "expired":
		p.Phase = v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_FAILED
	case job.LastReceiptSeq >= 3:
		p.Phase = v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_ACKNOWLEDGED
	case job.ExpectedSizeBytes != nil:
		p.Phase = v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_PREPARED
		p.Bytes, p.Sha256, p.Manifest = uint64(*job.ExpectedSizeBytes), job.ExpectedSHA256, wireTerminalEntries(job.Manifest)
	}
	return &v1.TerminalFileReceipt{Version: 1, Seq: uint32(job.LastReceiptSeq), Result: &v1.TerminalFileReceipt_Pull{Pull: p}}
}

func terminalFileManifestMatches(frozen, current []TerminalFileEntry) bool {
	if len(frozen) != len(current) {
		return false
	}
	for _, e := range current {
		i := slices.IndexFunc(frozen, func(v TerminalFileEntry) bool { return v.EntryID == e.EntryID })
		if i < 0 || frozen[i].Name != e.Name || frozen[i].SizeBytes != e.SizeBytes || !frozen[i].ModifiedAt.Equal(e.ModifiedAt) {
			return false
		}
	}
	return true
}
func terminalFileReceiptError(e v1.TerminalFileError) string {
	if e == v1.TerminalFileError_TERMINAL_FILE_ERROR_UNSPECIFIED {
		return ""
	}
	return strings.TrimPrefix(e.String(), "TERMINAL_FILE_ERROR_")
}

func (s *PGStore) RecordTerminalFileReceipt(ctx context.Context, deviceID, generation string, result *v1.CommandResult,
	digest [32]byte, validate TerminalFileReceiptValidator) error {
	if result.GetDeviceId() != deviceID {
		return ErrTerminalFileDispatchTarget
	}
	if !terminalFileID(result.GetCommandId()) || !terminalFileID(generation) || validate == nil {
		return ErrTerminalFileInvalidTarget
	}
	return terminalFilePGWrite(ctx, s, func(t terminalFilePGTx) error {
		d, err := t.dispatch(result.GetCommandId(), false)
		if err != nil {
			return err
		}
		if d.deviceID != deviceID {
			return ErrTerminalFileDispatchTarget
		}
		if d.generation != generation {
			return ErrTerminalFileDispatchConflict
		}
		policy, err := t.dispatchAuthority(d)
		if err != nil {
			if terminalFileAuthorityChanged(err) {
				return ErrTerminalFileDispatchConflict
			}
			return err
		}
		list, job, err := t.lockedDispatchParents(d)
		if err != nil {
			return err
		}
		var grant terminalFileGrant
		if d.kind == "pull" {
			grant, err = t.grant(job.PullID, true)
			if err != nil {
				return err
			}
		}
		d, err = t.dispatch(d.commandID, true)
		if err != nil {
			return err
		}
		if d.generation != generation || (d.state != "reserved" && d.state != "sent" && d.state != "delivery_uncertain") {
			return ErrTerminalFileDispatchConflict
		}
		now, err := t.now()
		if err != nil {
			return err
		}
		seq := result.GetTerminalFile().GetSeq()
		var stored []byte
		err = t.QueryRowContext(ctx, `SELECT typed_digest FROM ops.terminal_file_pull_receipts WHERE command_id=$1 AND seq=$2`, d.commandID, seq).Scan(&stored)
		if err == nil {
			if bytes.Equal(stored, digest[:]) {
				return nil
			}
			return ErrTerminalFileDispatchConflict
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if d.kind == "list" {
			if list.Status != "reading" || !list.DeadlineAt.After(now) {
				return ErrTerminalFileDispatchConflict
			}
			if err = validate(wireTerminalListing(list, policy), nil, result); err != nil {
				return err
			}
			if err = t.applyListingReceipt(list, result.GetTerminalFile().GetListing()); err != nil {
				return err
			}
		} else {
			r := result.GetTerminalFile().GetPull()
			ack := r.GetPhase() == v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_ACKNOWLEDGED
			if job.DeletedAt != nil || !job.DeadlineAt.After(now) || (!terminalFileActive(job.Stage) && !(ack && job.Stage == "ready")) {
				return ErrTerminalFileDispatchConflict
			}
			entries, err := t.entries("pull", job.PullID)
			if err != nil {
				return err
			}
			if err = validate(wireTerminalPull(job, policy, entries, grant, ""), terminalFilePriorReceipt(job, grant), result); err != nil {
				return err
			}
			if err = t.applyPullReceipt(job, entries, r, int(seq), now); err != nil {
				return err
			}
		}
		if err = t.recordDispatched(d, now); err != nil {
			return err
		}
		_, err = t.ExecContext(ctx, `INSERT INTO ops.terminal_file_pull_receipts(command_id,seq,typed_digest) VALUES($1,$2,$3)`, d.commandID, seq, digest[:])
		return err
	})
}

func (t terminalFilePGTx) applyListingReceipt(list TerminalFileListing, r *v1.TerminalFileListingReceipt) error {
	if r == nil || len(r.GetEntries()) > 200 {
		return ErrTerminalFileDispatchConflict
	}
	code := terminalFileReceiptError(r.GetError())
	stage := "ready"
	if code != "" {
		stage = "failed"
	}
	if _, err := t.ExecContext(t.ctx, `UPDATE ops.terminal_file_listings SET status=$2,truncated=$3,error_code=NULLIF($4,'')
		WHERE listing_id=$1`, list.ListingID, stage, r.GetTruncated(), code); err != nil {
		return err
	}
	if err := t.insertEntries("list", list.ListingID, storeTerminalEntries(r.GetEntries())); err != nil {
		return err
	}
	return t.audit(listingAudit(list, "device", list.DeviceID, "listing_"+stage, list.Status, stage, code))
}
func (t terminalFilePGTx) applyPullReceipt(job TerminalFilePullJob, frozen []TerminalFileEntry, r *v1.TerminalFilePullReceipt, seq int, now time.Time) error {
	var action, stage, reason string
	switch r.GetPhase() {
	case v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_PACKING:
		if job.Stage != "sent" {
			return ErrTerminalFileDispatchConflict
		}
		action, stage = "packing", "packing"
		_, err := t.ExecContext(t.ctx, `UPDATE ops.terminal_file_pull_jobs SET stage='packing',packing_at=$2,stage_version=stage_version+1
			WHERE pull_id=$1`, job.PullID, now)
		if err != nil {
			return err
		}
	case v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_PREPARED:
		if job.Stage != "packing" || job.ExpectedSizeBytes != nil {
			return ErrTerminalFileDispatchConflict
		}
		manifest := storeTerminalEntries(r.GetManifest())
		if !terminalFileManifestMatches(frozen, manifest) {
			return ErrTerminalFileEntryChanged
		}
		raw, err := json.Marshal(manifest)
		if err != nil {
			return err
		}
		action, stage = "upload_prepared", "packing"
		_, err = t.ExecContext(t.ctx, `UPDATE ops.terminal_file_pull_jobs SET expected_size_bytes=$2,expected_sha256=$3,manifest=$4::jsonb,
			stage_version=stage_version+1 WHERE pull_id=$1`, job.PullID, r.GetBytes(), r.GetSha256(), string(raw))
		if err != nil {
			return err
		}
	case v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_ACKNOWLEDGED:
		if job.Stage != "ready" {
			return ErrTerminalFileDispatchConflict
		}
		action, stage = "upload_acknowledged", "ready"
	case v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_FAILED:
		action, stage, reason = "failed", "failed", terminalFileReceiptError(r.GetError())
		if err := t.failJobWithoutAudit(job, now, reason); err != nil {
			return err
		}
	default:
		return ErrTerminalFileDispatchConflict
	}
	if _, err := t.ExecContext(t.ctx, `UPDATE ops.terminal_file_pull_jobs SET last_receipt_seq=$2 WHERE pull_id=$1`, job.PullID, seq); err != nil {
		return err
	}
	return t.audit(pullAudit(job, "device", job.DeviceID, action, job.Stage, stage, reason))
}
